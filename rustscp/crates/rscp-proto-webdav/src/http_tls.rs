//! Certificates that the user trusts by their fingerprint, for the WebDAV crate and for the S3
//! crate, which includes this file by its path.
//!
//! The fingerprint is compared as soon as a connection is made, before any request is sent there.
//! The answer to a request would come too late: the request contains the password.

use crate::http_io::{causes, describe, send_error};
use hyper_util::client::legacy::connect::Connection;
use reqwest::tls::TlsInfo;
use reqwest::{redirect, ClientBuilder, Url};
use rscp_core::{
    certificate_fingerprint, CertificatePins, CoreError, CoreResult, ProxyConfig, SessionConfig,
};
use std::error::Error;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;
use tower_layer::Layer;
use tower_service::Service;

type BoxError = Box<dyn Error + Send + Sync>;

/// The certificate of a server is none of those that the user trusts.
#[derive(Debug)]
pub(crate) struct PinMismatch {
    /// Fingerprint of the certificate, if it could be seen.
    shown: Option<String>,
}

impl fmt::Display for PinMismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.shown {
            Some(shown) => write!(
                f,
                "The certificate of the server is not trusted, and its fingerprint is not the \
                 expected one. Its SHA-256 fingerprint is {shown}"
            ),
            None => f.write_str(
                "The certificate of the server cannot be compared with the expected fingerprint, \
                 because the connection is not encrypted or goes through an HTTP proxy",
            ),
        }
    }
}

impl Error for PinMismatch {}

/// The fingerprints that all clients of a session have to compare. `None` if the system checks the
/// certificates: as in the original, a fingerprint matters only where the system trusts none.
/// `builder` has the settings of the session.
pub(crate) async fn needed_pins(
    config: &SessionConfig,
    url: &str,
    limit: Duration,
    builder: impl Fn() -> CoreResult<ClientBuilder>,
) -> CoreResult<Option<Arc<CertificatePins>>> {
    if config.accept_invalid_certs || !url.starts_with("https://") {
        return Ok(None);
    }
    let Some(pins) = CertificatePins::from_config(config) else {
        return Ok(None);
    };
    let url = without_login(url)?;
    match try_connecting(builder()?, &url, limit).await {
        Ok(()) => return Ok(None),
        Err(e) if e.is_timeout() => return Err(send_error(e)),
        // It can be the certificate. If it is not, the first request will tell the same.
        Err(_) => {}
    }
    if matches!(config.proxy, ProxyConfig::HttpConnect { .. }) {
        let lenient = builder()?.danger_accept_invalid_certs(true);
        try_connecting(lenient, &url, limit).await.map_err(send_error)?;
        return Err(CoreError::InvalidConfig(
            "The certificate of the server is not trusted, and its fingerprint cannot be checked \
             through an HTTP proxy. Use a SOCKS5 proxy instead"
                .into(),
        ));
    }
    Ok(Some(pins))
}

/// The address of an S3 server can contain a login, which would be sent.
fn without_login(url: &str) -> CoreResult<Url> {
    let mut url = Url::parse(url)
        .map_err(|e| CoreError::InvalidConfig(format!("Invalid address of the server: {e}")))?;
    let _ = url.set_username("");
    let _ = url.set_password(None);
    Ok(url)
}

/// Adds the fingerprint of the certificate to the `error` of a request, if the system has refused
/// that certificate, so that the user can compare it and take it over. Only then connects again.
/// `url` and `builder` are those given to `needed_pins`, which has returned `None`.
pub(crate) async fn with_fingerprint(
    error: CoreError,
    url: &str,
    limit: Duration,
    builder: impl Fn() -> CoreResult<ClientBuilder>,
) -> CoreError {
    match error {
        CoreError::ConnectionLost(reason) if is_refused_by_system(&reason) => {
            match untrusted_certificate(url, limit, builder).await {
                // Neither connecting nor logging in again would help.
                Some(shown) => CoreError::Protocol(format!(
                    "{reason}. SHA-256 fingerprint of the certificate: {shown}"
                )),
                None => CoreError::ConnectionLost(reason),
            }
        }
        error => error,
    }
}

/// Whether the error comes from the security library of Windows. Its codes are negative, unlike
/// those of the network. The HTTP client passes on only the text.
fn is_refused_by_system(reason: &str) -> bool {
    reason.contains("(os error -")
}

/// Fingerprint of the certificate of a server that the system does not trust. `None` also if the
/// system trusts it, so that something else was wrong, or another server.
async fn untrusted_certificate(
    url: &str,
    limit: Duration,
    builder: impl Fn() -> CoreResult<ClientBuilder>,
) -> Option<String> {
    let url = without_login(url).ok()?;
    let refusal = try_connecting(builder().ok()?, &url, limit).await.err()?;
    if !is_refused_by_system(&describe(&refusal)) {
        return None;
    }
    // Without any trusted certificate, this looks at the one of the server and sends nothing.
    let looking = pinned(builder().ok()?, Arc::default());
    let refusal = try_connecting(looking, &url, limit).await.err()?;
    let mismatch = causes(&refusal).find_map(|cause| cause.downcast_ref::<PinMismatch>())?;
    mismatch.shown.clone()
}

/// Sends a request without a login, only to see whether a connection can be made.
async fn try_connecting(builder: ClientBuilder, url: &Url, limit: Duration) -> reqwest::Result<()> {
    let client = builder.redirect(redirect::Policy::none()).build()?;
    match client.head(url.clone()).timeout(limit).send().await {
        Err(e) if e.is_connect() || e.is_timeout() => Err(e),
        // The answer does not matter.
        _ => Ok(()),
    }
}

/// Its clients connect only to servers with one of the certificates.
pub(crate) fn pinned(builder: ClientBuilder, pins: Arc<CertificatePins>) -> ClientBuilder {
    builder
        // `PinService` decides instead of the system.
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .connector_layer(PinLayer(pins))
}

#[derive(Clone)]
struct PinLayer(Arc<CertificatePins>);

impl<S> Layer<S> for PinLayer {
    type Service = PinService<S>;

    fn layer(&self, connector: S) -> Self::Service {
        PinService {
            connector,
            pins: self.0.clone(),
        }
    }
}

/// Makes the connections of the HTTP client, and gives it only those to a trusted server.
#[derive(Clone)]
struct PinService<S> {
    connector: S,
    pins: Arc<CertificatePins>,
}

impl<S, T> Service<T> for PinService<S>
where
    S: Service<T, Error = BoxError>,
    S::Response: Connection,
    S::Future: Send + 'static,
{
    type Response = S::Response;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<S::Response, BoxError>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoxError>> {
        self.connector.poll_ready(cx)
    }

    fn call(&mut self, target: T) -> Self::Future {
        let connecting = self.connector.call(target);
        let pins = self.pins.clone();
        Box::pin(async move {
            let connection = connecting.await?;
            let mut extras = Default::default();
            connection.connected().get_extras(&mut extras);
            match extras.get::<TlsInfo>().and_then(TlsInfo::peer_certificate) {
                Some(certificate) if pins.matches(certificate) => Ok(connection),
                certificate => Err(PinMismatch {
                    shown: certificate.map(certificate_fingerprint),
                }
                .into()),
            }
        })
    }
}
