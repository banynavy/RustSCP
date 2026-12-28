mod http_io;
mod http_tls;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http_io::{
    error_text, send_error, send_watched, BodyWatch, DownloadBody, UploadWriter, ANSWER_LIMIT,
    TLS_BUFFER_TIME,
};
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use rscp_core::local::safe_rename::{refuse_copy_onto_itself, rename_in_steps, RenameSteps};
use rscp_core::{
    join_remote_path, normalize_remote_path, server_identity, AuthMethod, CoreError, CoreResult,
    EntryKind, FsCapabilities, Protocol, ProxyConfig, RemoteEntry, RemoteFileSystem, SessionConfig,
};
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::RwLock;
use tokio_util::io::{ReaderStream, StreamReader};

fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// How long the server may work on a `MOVE` or `COPY`, which can mean to copy a large directory.
const RELOCATION_LIMIT: Duration = Duration::from_secs(60 * 60);

/// Property by which the modification time of a file can be set.
#[derive(Debug, Clone, Copy, PartialEq)]
enum TimeProperty {
    /// The one that is also listed. The original knows only this one.
    GetLastModified,
    /// Seconds since 1970, for example for rclone.
    LastModified,
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum TimeSupport {
    Unknown,
    By(TimeProperty),
    Refused,
}

pub struct WebDavFileSystem {
    protocol: Protocol,
    client: Client,
    /// For `MOVE` and `COPY`. Waits for the answer, and never uses an idle connection, which the
    /// server could be closing: it would not be known whether it has received the request.
    relocation_client: Client,
    /// For `PUT`. Does not follow redirects: some of them turn the upload into a download, whose
    /// success would be taken for the success of the upload.
    upload_client: Client,
    base_url: String,
    base_path: String,
    metadata_timeout: Duration,
    /// How long the server may refuse to take any more of an upload.
    stall_limit: Duration,
    /// How long the server may take to answer once it has all of an upload.
    answer_limit: Duration,
    /// What was found out about setting modification times.
    time_support: Mutex<TimeSupport>,
    auth: AuthHeader,
    identity: String,
    cwd: RwLock<String>,
}

#[derive(Clone)]
enum AuthHeader {
    None,
    Basic { user: String, pass: String },
    Bearer(String),
}

impl WebDavFileSystem {
    pub async fn connect(config: &SessionConfig) -> CoreResult<Self> {
        let scheme = match config.protocol {
            Protocol::WebDav => "http",
            Protocol::WebDavs => "https",
            other => {
                return Err(CoreError::InvalidConfig(format!(
                    "WebDavFileSystem cannot handle {other}"
                )));
            }
        };
        let timeout_secs = config.timeout_secs.max(10);
        let metadata_timeout = Duration::from_secs(config.timeout_secs.max(30));
        let builder = || {
            let builder = Client::builder()
                .connect_timeout(Duration::from_secs(timeout_secs))
                .danger_accept_invalid_certs(config.accept_invalid_certs);
            apply_proxy(builder, &config.proxy)
        };

        let raw_base = config.webdav_base_path.as_deref().unwrap_or("").trim();
        let base_path = if raw_base.is_empty() || raw_base == "/" {
            String::new()
        } else {
            let norm = normalize_remote_path(raw_base);
            if norm == "/" {
                String::new()
            } else {
                norm
            }
        };
        let default_port = config.protocol.default_port();
        let url_host = format_url_host(&config.host);
        let host_part = if config.port == default_port || config.port == 0 {
            url_host
        } else {
            format!("{url_host}:{}", config.port)
        };
        let base_url = format!("{scheme}://{host_part}{base_path}");

        let pins = http_tls::needed_pins(config, &base_url, metadata_timeout, builder).await?;
        let builder = || {
            builder().map(|builder| match &pins {
                Some(pins) => http_tls::pinned(builder, pins.clone()),
                None => builder,
            })
        };
        let client = builder()?
            .build()
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        let upload_client = builder()?
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        let relocation_client = builder()?
            .timeout(RELOCATION_LIMIT)
            .pool_max_idle_per_host(0)
            .build()
            .map_err(|e| CoreError::Protocol(e.to_string()))?;

        let auth = match &config.auth {
            AuthMethod::Anonymous => AuthHeader::None,
            AuthMethod::Password(pw) => AuthHeader::Basic {
                user: config.username.clone(),
                pass: pw.clone(),
            },
            AuthMethod::BearerToken(tok) => AuthHeader::Bearer(tok.clone()),
            _ => {
                return Err(CoreError::InvalidConfig(
                    "WebDAV supports Anonymous, Basic Password, or Bearer Token auth".into(),
                ));
            }
        };

        let initial = config
            .initial_remote_dir
            .as_deref()
            .map(str::trim)
            .filter(|d| !d.is_empty())
            .map(normalize_remote_path)
            .unwrap_or_else(|| "/".to_string());

        let fs = Self {
            protocol: config.protocol,
            client,
            relocation_client,
            upload_client,
            base_url,
            base_path,
            metadata_timeout,
            stall_limit: match scheme {
                "https" => metadata_timeout + TLS_BUFFER_TIME,
                _ => metadata_timeout,
            },
            answer_limit: ANSWER_LIMIT,
            time_support: Mutex::new(TimeSupport::Unknown),
            auth,
            identity: server_identity(config),
            cwd: RwLock::new(initial.clone()),
        };

        // Verify connectivity via PROPFIND Depth: 0
        match fs.propfind(&initial, "0").await {
            // Some servers answer so to a wrong password, and only for a refused login the user is
            // asked for it again. Later, it concerns only one file.
            Err(CoreError::PermissionDenied(reason)) => Err(CoreError::AuthFailed(reason)),
            Err(e) if pins.is_none() => {
                let (url, limit) = (&fs.base_url, metadata_timeout);
                Err(Box::pin(http_tls::with_fingerprint(e, url, limit, builder)).await)
            }
            Err(e) => Err(e),
            Ok(_) => Ok(fs),
        }
    }

    fn apply_auth(&self, req: RequestBuilder) -> RequestBuilder {
        match &self.auth {
            AuthHeader::None => req,
            AuthHeader::Basic { user, pass } => req.basic_auth(user, Some(pass)),
            AuthHeader::Bearer(tok) => req.bearer_auth(tok),
        }
    }

    async fn resolve(&self, path: &str) -> String {
        if path.is_empty() || path == "." {
            return self.cwd.read().await.clone();
        }
        if path.starts_with('/') {
            normalize_remote_path(path)
        } else {
            let cwd = self.cwd.read().await.clone();
            join_remote_path(&cwd, path)
        }
    }

    fn full_url(&self, remote_path: &str) -> String {
        let norm = normalize_remote_path(remote_path);
        let encoded: String = norm
            .split('/')
            .map(|seg| {
                url::form_urlencoded::byte_serialize(seg.as_bytes())
                    .collect::<String>()
                    .replace('+', "%20")
            })
            .collect::<Vec<_>>()
            .join("/");
        format!("{}{}", self.base_url.trim_end_matches('/'), encoded)
    }

    async fn propfind(&self, remote_path: &str, depth: &str) -> CoreResult<Vec<RemoteEntry>> {
        let url = self.full_url(remote_path);
        let method = Method::from_bytes(b"PROPFIND").expect("valid PROPFIND method");
        let body = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:propfind xmlns:D="DAV:">
  <D:prop>
    <D:getcontentlength/>
    <D:getlastmodified/>
    <D:resourcetype/>
  </D:prop>
</D:propfind>"#;

        let resp = self
            .apply_auth(
                self.client
                    .request(method, &url)
                    .timeout(self.metadata_timeout)
                    .header("Depth", depth)
                    .header("Content-Type", "application/xml; charset=utf-8")
                    .body(body),
            )
            .send()
            .await
            .map_err(send_error)?;
        let status = resp.status();
        tracing::debug!(path = %remote_path, depth, %status, "The WebDAV server has answered");

        match status {
            StatusCode::NOT_FOUND => {
                return Err(CoreError::NotFound(remote_path.to_string()));
            }
            s if !s.is_success() => {
                return Err(refused(&format!("PROPFIND of '{remote_path}'"), s.to_string()));
            }
            _ => {}
        }

        let xml = resp.text().await.map_err(send_error)?;
        let items = parse_propfind_xml_with_base(&xml, remote_path, &self.base_path)?;
        // Even an empty directory is listed itself. This is something else, such as a login page.
        if items.is_empty() {
            return Err(CoreError::Protocol(format!("Empty WebDAV reply about {remote_path}")));
        }
        Ok(items)
    }

    /// `MOVE` or `COPY`. Without `overwrite`, an existing target is `AlreadyExists`; with it, the
    /// server deletes the target first, a directory with everything in it (RFC 4918, 9.8.4, 9.9.3).
    async fn send_to(
        &self,
        name: &str,
        from: &str,
        to: &str,
        overwrite: bool,
    ) -> Result<(), RelocationError> {
        let unanswered = |reason: String| {
            RelocationError::Unanswered(format!(
                "The answer to {name} of '{from}' to '{to}' was lost ({reason}). The server may have \
                 completed the operation, or may still be working on it. Check both paths before \
                 trying again"
            ))
        };
        let method = Method::from_bytes(name.as_bytes()).expect("valid method");
        let resp = self
            .apply_auth(
                self.relocation_client
                    .request(method, self.full_url(from))
                    .header("Destination", self.full_url(to))
                    .header("Overwrite", if overwrite { "T" } else { "F" }),
            )
            .send()
            .await
            .map_err(|e| {
                if e.is_connect() || e.is_builder() || e.is_redirect() {
                    send_error(e).into()
                } else {
                    unanswered(e.to_string())
                }
            })?;
        let failure = match resp.status() {
            StatusCode::PRECONDITION_FAILED if !overwrite => {
                return Err(CoreError::AlreadyExists(to.to_string()).into());
            }
            // A proxy has stopped waiting for the server.
            status @ StatusCode::GATEWAY_TIMEOUT => {
                return Err(unanswered(format!("HTTP {status}")));
            }
            // Tells which files could not be processed.
            StatusCode::MULTI_STATUS => {
                let xml = resp.text().await.map_err(|e| unanswered(e.to_string()))?;
                failed_status(&xml)
            }
            status => (!status.is_success()).then(|| status.to_string()),
        };
        match failure {
            Some(status) => Err(refused(name, status).into()),
            None => Ok(()),
        }
    }

    /// Asks the server to set the modification time of a file. Returns why it refuses to do that by
    /// this property. An error does not tell anything about other files.
    async fn send_time(
        &self,
        path: &str,
        property: TimeProperty,
        secs: u64,
    ) -> CoreResult<Option<String>> {
        let (name, value) = match property {
            TimeProperty::GetLastModified => {
                let time = DateTime::<Utc>::from(UNIX_EPOCH + Duration::from_secs(secs));
                ("getlastmodified", time.format("%a, %d %b %Y %H:%M:%S GMT").to_string())
            }
            TimeProperty::LastModified => ("lastmodified", secs.to_string()),
        };
        let body = format!(
            r#"<?xml version="1.0" encoding="utf-8" ?>
<D:propertyupdate xmlns:D="DAV:">
  <D:set><D:prop><D:{name}>{value}</D:{name}></D:prop></D:set>
</D:propertyupdate>"#
        );
        let method = Method::from_bytes(b"PROPPATCH").expect("PROPPATCH");
        // A redirect could turn it into a download, as with an upload.
        let request = self.upload_client.request(method, self.full_url(path));
        let resp = self
            .apply_auth(
                request
                    .timeout(self.metadata_timeout)
                    .header("Content-Type", "application/xml; charset=utf-8")
                    .body(body),
            )
            .send()
            .await
            .map_err(send_error)?;
        let refusal = match resp.status() {
            StatusCode::NOT_FOUND => return Err(CoreError::NotFound(path.to_string())),
            StatusCode::MULTI_STATUS => failed_status(&resp.text().await.map_err(send_error)?),
            status => (!status.is_success()).then(|| status.to_string()),
        };
        let Some(status) = refusal else {
            return Ok(None);
        };
        let is_other_reason = match status.get(..3).unwrap_or_default() {
            // 401 means here that this login may not do it. It was good enough for the upload.
            "408" | "423" | "429" => true,
            // The server does not know the method.
            "501" => false,
            code => code.starts_with('5'),
        };
        if is_other_reason {
            return Err(refused(&format!("PROPPATCH of '{path}'"), status));
        }
        Ok(Some(status))
    }

    /// `total` is the size of the content, if it is known.
    async fn open_writer(
        &self,
        path: &str,
        offset: u64,
        total: Option<u64>,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        if offset > 0 {
            // `PUT` replaces the whole file.
            let reason = "WebDAV cannot continue an upload";
            return Err(CoreError::UnsupportedCapability(reason.into()));
        }
        let target = self.resolve(path).await;
        let (writer, mut reader) = tokio::io::duplex(256 * 1024);
        let (mut done_tx, done_rx) = tokio::sync::oneshot::channel();
        let committed = Arc::new(AtomicBool::new(false));
        let mut request = self.apply_auth(self.upload_client.put(self.full_url(&target)));
        if let Some(total) = total {
            request = request.header(reqwest::header::CONTENT_LENGTH, total);
        }
        let (stall_limit, answer_limit) = (self.stall_limit, self.answer_limit);

        let is_committed = committed.clone();
        tokio::spawn(async move {
            let sent = async {
                if total == Some(0) {
                    // The HTTP client would not ask for the body, and so not notice its end.
                    let _ = reader.read(&mut [0u8]).await;
                    if !is_committed.load(Ordering::Acquire) {
                        return Err(CoreError::Cancelled);
                    }
                    let watch = BodyWatch::without_body();
                    return upload(request, &watch, stall_limit, answer_limit, &target).await;
                }
                let watch = BodyWatch::new();
                let body = reqwest::Body::wrap_stream(CommitGuardStream {
                    inner: ReaderStream::new(reader),
                    committed: is_committed,
                    aborted_sent: false,
                    watch: watch.clone(),
                    left: total,
                    held: None,
                });
                upload(request.body(body), &watch, stall_limit, answer_limit, &target).await
            };
            let result = tokio::select! {
                // The transfer has failed or was cancelled. This closes the connection.
                _ = done_tx.closed() => return,
                result = sent => result,
            };
            let _ = done_tx.send(result);
        });

        let writer = UploadWriter::new(writer, committed, done_rx);
        Ok(Box::new(match total {
            Some(total) => writer.expecting(total),
            None => writer,
        }))
    }

    fn steps(&self) -> DavSteps<'_> {
        DavSteps {
            fs: self,
            unanswered: false,
        }
    }

    pub async fn lock_resource(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        let method = Method::from_bytes(b"LOCK").expect("LOCK");
        let body = r#"<?xml version="1.0" encoding="utf-8" ?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
</D:lockinfo>"#;
        let resp = self
            .apply_auth(
                self.client
                    .request(method, self.full_url(&target))
                    .timeout(self.metadata_timeout)
                    .header("Content-Type", "application/xml")
                    .body(body),
            )
            .send()
            .await
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(refused("LOCK", resp.status().to_string()));
        }
        let token = resp
            .headers()
            .get("Lock-Token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        Ok(token)
    }
}

enum RelocationError {
    /// It is not known what the server has done.
    Unanswered(String),
    Failed(CoreError),
}

impl From<CoreError> for RelocationError {
    fn from(error: CoreError) -> Self {
        Self::Failed(error)
    }
}

impl From<RelocationError> for CoreError {
    fn from(error: RelocationError) -> Self {
        match error {
            // Not `ConnectionLost`, because the operation would be repeated without a question.
            RelocationError::Unanswered(reason) => Self::Protocol(reason),
            RelocationError::Failed(error) => error,
        }
    }
}

struct DavSteps<'a> {
    fs: &'a WebDavFileSystem,
    /// Whether the answer to a `MOVE` was lost.
    unanswered: bool,
}

#[async_trait]
impl RenameSteps for DavSteps<'_> {
    const REFUSES_EXISTING: bool = true;

    async fn lookup(&mut self, path: &str) -> CoreResult<Option<EntryKind>> {
        match self.fs.propfind(path, "0").await {
            Ok(items) => match items.first() {
                Some(item) => Ok(Some(item.kind)),
                None => Err(CoreError::Protocol(format!("Empty WebDAV reply about {path}"))),
            },
            Err(CoreError::NotFound(_)) => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn list_names(&mut self, dir: &str) -> CoreResult<Vec<String>> {
        let entries = self.fs.list_dir(dir).await?;
        Ok(entries.into_iter().map(|e| e.name).collect())
    }

    /// Never lets the server replace the target, because it would delete it before the move.
    async fn relocate(&mut self, from: &str, to: &str, _replace: bool) -> CoreResult<()> {
        match self.fs.send_to("MOVE", from, to, false).await {
            // By this error, the steps know that the file can have its new name already.
            Err(RelocationError::Unanswered(reason)) => {
                self.unanswered = true;
                Err(CoreError::ConnectionLost(reason))
            }
            result => Ok(result?),
        }
    }

    async fn delete(&mut self, path: &str) -> CoreResult<()> {
        self.fs.remove_file(path).await
    }
}

/// The error for an answer that refuses an operation. `status` starts with its number.
fn refused(operation: &str, status: String) -> CoreError {
    let reason = format!("{operation} failed: HTTP {status}");
    match status.get(..3) {
        Some("401") => CoreError::AuthFailed(reason),
        Some("403") => CoreError::PermissionDenied(reason),
        _ => CoreError::Protocol(reason),
    }
}

/// Message in an error answer of sabre/dav, which is a part of Nextcloud and ownCloud.
fn error_message(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut is_message = false;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => is_message = e.local_name().as_ref() == b"message",
            Ok(Event::Text(t)) if is_message => {
                let text = t.unescape().unwrap_or_default().trim().to_string();
                return Some(text).filter(|text| !text.is_empty());
            }
            Ok(Event::End(_)) => is_message = false,
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }
}

/// Sends the request of an upload, whose body reports to `watch`.
async fn upload(
    request: RequestBuilder,
    watch: &BodyWatch,
    stall_limit: Duration,
    answer_limit: Duration,
    path: &str,
) -> CoreResult<()> {
    let resp = match send_watched(request, watch, stall_limit, answer_limit).await {
        Ok(resp) => resp,
        Err(CoreError::ConnectionLost(reason)) if watch.is_started() => {
            let state = if watch.is_complete() {
                "It is not known whether the server has stored the file"
            } else {
                "The file on the server may be incomplete"
            };
            return Err(CoreError::ConnectionLost(format!("{reason}. {state}")));
        }
        Err(e) => return Err(e),
    };
    let status = resp.status();
    if status.is_success() {
        return Ok(());
    }
    let mut details = status.to_string();
    if let Some(target) = resp.headers().get("Location").and_then(|v| v.to_str().ok()) {
        details = format!("{details}: redirected to {target}");
    }
    if let Some(message) = error_message(&error_text(resp).await) {
        details = format!("{details}: {message}");
    }
    Err(match (refused(&format!("PUT of '{path}'"), details), status) {
        // The server has waited too long for more of the body, e.g. in a paused transfer.
        (CoreError::Protocol(reason), StatusCode::REQUEST_TIMEOUT) => {
            CoreError::ConnectionLost(reason)
        }
        (CoreError::Protocol(reason), StatusCode::INSUFFICIENT_STORAGE) => {
            CoreError::Io(std::io::Error::new(ErrorKind::StorageFull, reason))
        }
        (error, _) => error,
    })
}

/// First status in a multistatus reply that is not a success.
fn failed_status(xml: &str) -> Option<String> {
    let mut codes = xml.split("HTTP/").skip(1).filter_map(|s| s.split_whitespace().nth(1));
    codes.find(|code| !code.starts_with('2')).map(str::to_string)
}

fn apply_proxy(
    builder: reqwest::ClientBuilder,
    proxy: &ProxyConfig,
) -> CoreResult<reqwest::ClientBuilder> {
    match proxy {
        ProxyConfig::None => Ok(builder),
        ProxyConfig::HttpConnect {
            host,
            port,
            username,
            password,
        } => {
            let proxy_url = format!("http://{}:{port}", format_url_host(host));
            let mut req_proxy = reqwest::Proxy::all(proxy_url.as_str())
                .map_err(|e| CoreError::InvalidConfig(format!("Invalid HTTP proxy: {e}")))?;
            if let Some(u) = username.as_deref().filter(|s| !s.is_empty()) {
                req_proxy = req_proxy.basic_auth(u, password.as_deref().unwrap_or(""));
            }
            Ok(builder.proxy(req_proxy))
        }
        ProxyConfig::Socks5 {
            host,
            port,
            username,
            password,
        } => {
            let proxy_url = format!("socks5h://{}:{port}", format_url_host(host));
            let mut req_proxy = reqwest::Proxy::all(proxy_url.as_str())
                .map_err(|e| CoreError::InvalidConfig(format!("Invalid SOCKS5 proxy: {e}")))?;
            if let Some(u) = username.as_deref().filter(|s| !s.is_empty()) {
                req_proxy = req_proxy.basic_auth(u, password.as_deref().unwrap_or(""));
            }
            Ok(builder.proxy(req_proxy))
        }
    }
}

fn local_name(name: &[u8]) -> &[u8] {
    match name.iter().rposition(|&b| b == b':') {
        Some(idx) => &name[idx + 1..],
        None => name,
    }
}

fn strip_base_path(path: &str, base_path: &str) -> String {
    let base = base_path.trim_end_matches('/');
    if base.is_empty() {
        return normalize_remote_path(path);
    }
    if path == base {
        return "/".to_string();
    }
    if let Some(rest) = path.strip_prefix(base) {
        if rest.starts_with('/') {
            return normalize_remote_path(rest);
        }
    }
    normalize_remote_path(path)
}

/// Parse WebDAV RFC 4918 multistatus XML response into `RemoteEntry` records.
pub fn parse_propfind_xml(xml: &str, requested_dir: &str) -> CoreResult<Vec<RemoteEntry>> {
    parse_propfind_xml_with_base(xml, requested_dir, "")
}

/// Parse WebDAV RFC 4918 multistatus XML response, stripping `base_path` from percent-decoded `<href>`
/// paths (required for Nextcloud/OwnCloud mounts such as `/remote.php/dav/files/alice`).
pub fn parse_propfind_xml_with_base(
    xml: &str,
    requested_dir: &str,
    base_path: &str,
) -> CoreResult<Vec<RemoteEntry>> {
    let mut reader = Reader::from_str(xml);
    // Keep trim_text(false) so leading/trailing spaces in <href> are preserved.
    // <displayname> is only a description, which can be anything, so it is not used.

    let mut entries = Vec::new();
    let mut in_response = false;
    let mut current_tag = String::new();
    let mut href = String::new();
    let mut content_len: u64 = 0;
    let mut last_modified: Option<SystemTime> = None;
    let mut is_collection = false;
    let mut is_open = false;

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(local_name(e.name().as_ref())).to_ascii_lowercase();
                is_open |= tag == "multistatus";
                if tag == "response" {
                    in_response = true;
                    href.clear();
                    content_len = 0;
                    last_modified = None;
                    is_collection = false;
                } else if in_response {
                    if tag == "collection" {
                        is_collection = true;
                    }
                    current_tag = tag;
                }
            }
            Ok(Event::Empty(e)) => {
                if in_response {
                    let tag = String::from_utf8_lossy(local_name(e.name().as_ref())).to_ascii_lowercase();
                    if tag == "collection" {
                        is_collection = true;
                    }
                }
            }
            Ok(Event::Text(t)) => {
                if in_response {
                    let text = t.unescape().unwrap_or_default().into_owned();
                    match current_tag.as_str() {
                        "href" => href.push_str(&text),
                        "getcontentlength" => {
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                content_len = trimmed.parse::<u64>().unwrap_or(0);
                            }
                        }
                        "getlastmodified" => {
                            let trimmed = text.trim();
                            if let Ok(dt) = chrono::DateTime::parse_from_rfc2822(trimmed) {
                                let secs = dt.timestamp();
                                if secs >= 0 {
                                    last_modified =
                                        Some(UNIX_EPOCH + Duration::from_secs(secs as u64));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            Ok(Event::End(e)) => {
                let tag = String::from_utf8_lossy(local_name(e.name().as_ref())).to_ascii_lowercase();
                is_open &= tag != "multistatus";
                if tag == "response" && in_response {
                    in_response = false;
                    let href_clean = if href.starts_with(['\r', '\n']) || href.ends_with(['\r', '\n']) {
                        href.trim()
                    } else {
                        href.as_str()
                    };
                    let raw_path = if let Ok(parsed) = url::Url::parse(href_clean) {
                        parsed.path().to_string()
                    } else {
                        href_clean.to_string()
                    };
                    let decoded = percent_decode_path(&raw_path);
                    let decoded_norm = normalize_remote_path(&decoded);
                    let norm = strip_base_path(&decoded_norm, base_path);
                    // Decoded separately, so that an encoded slash is not taken for a separator.
                    let name = if norm == "/" {
                        "/".to_string()
                    } else {
                        percent_decode_path(
                            raw_path
                                .trim_end_matches('/')
                                .rsplit('/')
                                .next()
                                .unwrap_or_default(),
                        )
                    };
                    entries.push(RemoteEntry {
                        name,
                        full_path: norm,
                        kind: if is_collection {
                            EntryKind::Directory
                        } else {
                            EntryKind::File
                        },
                        size: if is_collection { 0 } else { content_len },
                        modified: last_modified,
                        permissions: None,
                        owner: None,
                        group: None,
                        symlink_target: None,
                        time_precision: Default::default(),
                    });
                }
                current_tag.clear();
            }
            Ok(Event::Eof) if is_open => {
                return Err(CoreError::Protocol(format!(
                    "Incomplete WebDAV reply about {requested_dir}"
                )));
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                return Err(CoreError::Protocol(format!(
                    "Failed to parse WebDAV XML for {requested_dir}: {e}"
                )));
            }
            _ => {}
        }
        buf.clear();
    }

    Ok(entries)
}

fn percent_decode_path(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = input.get(i + 1..i + 3).unwrap_or_default();
            if let Ok(v) = u8::from_str_radix(hex, 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Body of an upload, which ends with an error unless its writer was closed properly.
struct CommitGuardStream<S> {
    inner: S,
    committed: Arc<AtomicBool>,
    aborted_sent: bool,
    watch: Arc<BodyWatch>,
    /// What is still to come of the size that the server was told.
    left: Option<u64>,
    /// The end of a body whose size the server was told. With it, the server would have the whole
    /// file, so it has to wait until the writer is closed.
    held: Option<Bytes>,
}

impl<S> Drop for CommitGuardStream<S> {
    fn drop(&mut self) {
        self.watch.dropped();
    }
}

impl<S> futures::Stream for CommitGuardStream<S>
where
    S: futures::Stream<Item = std::io::Result<Bytes>> + Unpin,
{
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.aborted_sent {
            return Poll::Ready(None);
        }
        loop {
            match Pin::new(&mut self.inner).poll_next(cx) {
                Poll::Ready(Some(item)) => {
                    let len = item.as_ref().map_or(0, Bytes::len);
                    // `UploadWriter` does not take more than the server was told.
                    self.left = self.left.map(|left| left.saturating_sub(len as u64));
                    match item {
                        Ok(last) if self.left == Some(0) => self.held = Some(last),
                        item => {
                            self.watch.took(len);
                            return Poll::Ready(Some(item));
                        }
                    }
                }
                Poll::Ready(None) => {
                    let is_whole = self.left.unwrap_or(0) == 0;
                    if is_whole && self.committed.load(Ordering::Acquire) {
                        let last = self.held.take();
                        self.watch.took(last.as_ref().map_or(0, Bytes::len));
                        // At once, because the HTTP client does not ask for more than the size.
                        self.watch.completed();
                        return Poll::Ready(last.map(Ok));
                    }
                    self.aborted_sent = true;
                    return Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "WebDAV upload aborted before shutdown",
                    ))));
                }
                Poll::Pending => {
                    self.watch.waits();
                    return Poll::Pending;
                }
            }
        }
    }
}

#[async_trait]
impl RemoteFileSystem for WebDavFileSystem {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    fn server_identity(&self) -> String {
        self.identity.clone()
    }

    async fn security_info(&self) -> Option<String> {
        if self.protocol == Protocol::WebDavs || self.base_url.starts_with("https://") {
            Some("HTTPS / TLS (WebDAVS)".into())
        } else {
            None
        }
    }

    fn capabilities(&self) -> FsCapabilities {
        let times = match *self.time_support.lock().expect("time support lock") {
            TimeSupport::Refused => FsCapabilities::empty(),
            _ => FsCapabilities::PRESERVE_TIMESTAMP,
        };
        times
            | FsCapabilities::READ_DIR
            | FsCapabilities::UPLOAD
            | FsCapabilities::DOWNLOAD
            | FsCapabilities::RESUME_DOWNLOAD
            | FsCapabilities::RENAME
            | FsCapabilities::DELETE
            | FsCapabilities::MKDIR
            | FsCapabilities::REMOTE_COPY
            | FsCapabilities::LOCKING
            | FsCapabilities::CHECKSUM
            | FsCapabilities::PARALLEL_TRANSFERS
    }

    async fn pwd(&self) -> CoreResult<String> {
        Ok(self.cwd.read().await.clone())
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        let items = self.propfind(&target, "0").await?;
        let is_dir = items.first().map(|e| e.is_dir()).unwrap_or(false);
        if !is_dir {
            return Err(CoreError::InvalidPath(format!("Not a directory: {target}")));
        }
        *self.cwd.write().await = target.clone();
        Ok(target)
    }

    async fn home_dir(&self) -> CoreResult<Option<String>> {
        Ok(Some("/".to_string()))
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = self.resolve(path).await;
        let mut items = self.propfind(&target, "1").await?;
        let norm_target = normalize_remote_path(&target);
        items.retain(|e| normalize_remote_path(&e.full_path) != norm_target);
        items.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(items)
    }

    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        let items = self.propfind(&target, "0").await?;
        items.into_iter().next().ok_or_else(|| {
            CoreError::Protocol(format!("Empty WebDAV reply about {target}"))
        })
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let method = Method::from_bytes(b"MKCOL").expect("MKCOL");
        let resp = self
            .apply_auth(
                self.client
                    .request(method, self.full_url(&target))
                    .timeout(self.metadata_timeout),
            )
            .send()
            .await
            .map_err(send_error)?;
        if resp.status().is_success() || resp.status() == StatusCode::METHOD_NOT_ALLOWED {
            Ok(())
        } else {
            Err(refused(&format!("MKCOL of '{target}'"), resp.status().to_string()))
        }
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let resp = self
            .apply_auth(
                self.client
                    .delete(self.full_url(&target))
                    .timeout(self.metadata_timeout),
            )
            .send()
            .await
            .map_err(send_error)?;
        if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(refused(&format!("DELETE of '{target}'"), resp.status().to_string()))
        }
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        let target = self.resolve(path).await;
        if !recursive {
            let children = self.list_dir(&target).await?;
            if !children.is_empty() {
                return Err(CoreError::Protocol("Directory is not empty".into()));
            }
        }
        self.remove_file(&target).await
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        let mut steps = self.steps();
        match rename_in_steps(&mut steps, &src, &dst, overwrite).await {
            Err(CoreError::ConnectionLost(reason)) if steps.unanswered => {
                Err(RelocationError::Unanswered(reason).into())
            }
            result => result,
        }
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        if src != dst {
            match self.send_to("COPY", &src, &dst, false).await {
                Err(RelocationError::Failed(CoreError::AlreadyExists(_))) => {}
                result => return Ok(result?),
            }
        }
        let mut steps = self.steps();
        refuse_copy_onto_itself(&mut steps, &src, &dst).await?;
        if steps.lookup(&dst).await? == Some(EntryKind::Directory) {
            return Err(CoreError::AlreadyExists(dst));
        }
        Ok(self.send_to("COPY", &src, &dst, true).await?)
    }

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
        let target = self.resolve(path).await;
        let mut req = self.apply_auth(self.client.get(self.full_url(&target)));
        if offset > 0 {
            req = req.header("Range", format!("bytes={offset}-"));
        }
        let limit = self.metadata_timeout;
        let resp = send_watched(req, &BodyWatch::without_body(), limit, limit).await?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(CoreError::NotFound(target));
        }
        if !resp.status().is_success() {
            return Err(refused(&format!("GET of '{target}'"), resp.status().to_string()));
        }
        if offset > 0 && resp.status() != StatusCode::PARTIAL_CONTENT {
            return Err(CoreError::Protocol(format!(
                "WebDAV server did not honor Range request (expected HTTP 206, got HTTP {})",
                resp.status()
            )));
        }
        let body = DownloadBody::new(resp.bytes_stream(), limit);
        Ok(Box::new(StreamReader::new(body)))
    }

    async fn open_write(
        &self,
        path: &str,
        offset: u64,
        _truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        self.open_writer(path, offset, None).await
    }

    /// Tells the server the size in advance. Many servers and proxies refuse an upload without it.
    async fn open_write_sized(
        &self,
        path: &str,
        offset: u64,
        _truncate: bool,
        total_size: u64,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        self.open_writer(path, offset, Some(total_size)).await
    }

    async fn set_modified(&self, path: &str, mtime: SystemTime) -> CoreResult<()> {
        /// Between a time and the one that the server tells, or that a new file has anyway.
        const TOLERANCE: Duration = Duration::from_secs(2);
        const RECENT: Duration = Duration::from_secs(60);
        let unsupported = |reason: &str| {
            CoreError::UnsupportedCapability(format!(
                "the WebDAV server does not let the modification time be set ({reason})"
            ))
        };
        let distance = |a: SystemTime, b| a.duration_since(b).unwrap_or_else(|e| e.duration());

        let Ok(since_1970) = mtime.duration_since(UNIX_EPOCH) else {
            return Err(unsupported("it is before 1970"));
        };
        let secs = since_1970.as_secs();
        let target = self.resolve(path).await;
        let support = *self.time_support.lock().expect("time support lock");
        match support {
            TimeSupport::Refused => return Err(unsupported("it has refused it before")),
            TimeSupport::By(property) => {
                return match self.send_time(&target, property, secs).await? {
                    Some(status) => Err(refused(&format!("PROPPATCH of '{target}'"), status)),
                    None => Ok(()),
                };
            }
            TimeSupport::Unknown => {}
        }

        let mut reasons = Vec::new();
        for property in [TimeProperty::GetLastModified, TimeProperty::LastModified] {
            if let Some(status) = self.send_time(&target, property, secs).await? {
                reasons.push(format!("HTTP {status}"));
                continue;
            }
            // Some servers store any property, even if it means nothing to them.
            let items = self.propfind(&target, "0").await?;
            let listed = items.first().and_then(|item| item.modified);
            if !listed.is_some_and(|listed| distance(listed, mtime) <= TOLERANCE) {
                reasons.push("no effect".to_string());
                continue;
            }
            // Otherwise the file could have this time only because it has just been uploaded.
            if distance(SystemTime::now(), mtime) > RECENT {
                *self.time_support.lock().expect("time support lock") = TimeSupport::By(property);
            }
            return Ok(());
        }
        let reasons = reasons.join(", ");
        let mut support = self.time_support.lock().expect("time support lock");
        // Meanwhile, it can have worked for another file.
        if *support == TimeSupport::Unknown {
            *support = TimeSupport::Refused;
            tracing::warn!("The WebDAV server refuses to set modification times ({reasons})");
        }
        Err(unsupported(&reasons))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};
    use tokio::sync::mpsc::UnboundedReceiver;

    #[test]
    fn parse_webdav_multistatus() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/docs/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/></D:resourcetype>
      </D:prop>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/docs/spec%20v1.pdf</D:href>
    <D:propstat>
      <D:prop>
        <D:displayname>spec v1.pdf</D:displayname>
        <D:getcontentlength>102400</D:getcontentlength>
        <D:getlastmodified>Thu, 25 Dec 2025 09:00:00 GMT</D:getlastmodified>
        <D:resourcetype/>
      </D:prop>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let items = parse_propfind_xml(xml, "/docs").unwrap();
        assert_eq!(items.len(), 2);
        assert!(items[0].is_dir());
        assert_eq!(items[1].name, "spec v1.pdf");
        assert_eq!(items[1].size, 102400);
        assert!(items[1].modified.is_some());
    }

    #[test]
    fn name_comes_from_href_not_displayname() {
        let xml = r#"<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>http://dav.example/docs/report%202026%2b.txt</D:href>
    <D:propstat><D:prop><D:displayname>Yearly report</D:displayname><D:resourcetype/></D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/docs/sub/</D:href>
    <D:propstat><D:prop><D:displayname>../evil</D:displayname><D:resourcetype><D:collection/></D:resourcetype></D:prop></D:propstat>
  </D:response>
  <D:response>
    <D:href>/docs/a%2Fb</D:href>
    <D:propstat><D:prop><D:resourcetype/></D:prop></D:propstat>
  </D:response>
</D:multistatus>"#;
        let items = parse_propfind_xml(xml, "/docs").unwrap();
        assert_eq!(items[0].name, "report 2026+.txt");
        assert_eq!(items[0].full_path, "/docs/report 2026+.txt");
        assert_eq!(items[1].name, "sub");
        assert!(items[1].is_dir());
        // Not a name of a file in `/docs/a`; operations reject it.
        assert_eq!(items[2].name, "a/b");
    }

    #[test]
    fn strips_webdav_base_path_and_preserves_spaces() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/remote.php/dav/files/alice/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/></D:resourcetype>
      </D:prop>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/remote.php/dav/files/alice/Docs/%20leading%20and%20trailing%20.txt</D:href>
    <D:propstat>
      <D:prop>
        <D:displayname> leading and trailing .txt</D:displayname>
        <D:getcontentlength>55</D:getcontentlength>
        <D:resourcetype/>
      </D:prop>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let items =
            parse_propfind_xml_with_base(xml, "/", "/remote.php/dav/files/alice").unwrap();
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].full_path, "/");
        assert!(items[0].is_dir());
        assert_eq!(items[1].full_path, "/Docs/ leading and trailing .txt");
        assert_eq!(items[1].name, " leading and trailing .txt");
        assert_eq!(items[1].size, 55);
    }

    #[tokio::test]
    async fn webdav_mock_server_list_and_download() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let mut req_buf = vec![0u8; 4096];
                let n = sock.read(&mut req_buf).await.unwrap_or(0);
                let req = String::from_utf8_lossy(&req_buf[..n]);
                let resp = if req.starts_with("PROPFIND") {
                    let body = r#"<?xml version="1.0"?><d:multistatus xmlns:d="DAV:"><d:response><d:href>/</d:href><d:propstat><d:prop><d:resourcetype><d:collection/></d:resourcetype></d:prop></d:propstat></d:response><d:response><d:href>/hello.txt</d:href><d:propstat><d:prop><d:getcontentlength>11</d:getcontentlength><d:resourcetype/></d:prop></d:propstat></d:response></d:multistatus>"#;
                    format!(
                        "HTTP/1.1 207 Multi-Status\r\nContent-Type: application/xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                } else {
                    let body = "hello dav!!";
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    )
                };
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });

        let cfg = SessionConfig {
            protocol: Protocol::WebDav,
            host: "127.0.0.1".into(),
            port,
            auth: AuthMethod::Anonymous,
            ..Default::default()
        };
        let fs = WebDavFileSystem::connect(&cfg).await.unwrap();
        let list = fs.list_dir("/").await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "hello.txt");

        let mut r = fs.open_read("/hello.txt", 0).await.unwrap();
        let mut text = String::new();
        r.read_to_string(&mut text).await.unwrap();
        assert_eq!(text, "hello dav!!");
    }

    /// Files of a test server with their contents; `None` is a directory.
    #[derive(Default)]
    struct Disk {
        files: BTreeMap<String, Option<String>>,
        ignores_case: bool,
        /// File that cannot be moved.
        locked: &'static str,
        /// Path about which the server does not tell anything.
        broken: &'static str,
        /// What it says instead of an internal error.
        broken_reply: Option<(u16, &'static str)>,
        /// Method that is carried out, but then the connection breaks.
        unanswered: &'static str,
        /// Time that the server needs for `MOVE` and `COPY`.
        slowness: Duration,
        /// Modification times in seconds since 1970, and the properties by which they can be set.
        times: BTreeMap<String, i64>,
        time_properties: &'static [&'static str],
        /// Confirms a new time, but keeps the old one.
        forgets_times: bool,
        /// Status of all answers to `PROPPATCH`.
        time_status: Option<u16>,
        /// Methods with the `Overwrite` header.
        requests: Vec<String>,
    }

    impl Disk {
        /// The path as it is stored.
        fn find(&self, path: &str) -> Option<String> {
            let same = |stored: &&String| {
                *stored == path
                    || (self.ignores_case && stored.to_lowercase() == path.to_lowercase())
            };
            self.files.keys().find(same).cloned()
        }

        fn delete(&mut self, path: &str) {
            let inside = format!("{path}/");
            self.files.retain(|stored, _| stored != path && !stored.starts_with(&inside));
        }

        /// Status and body of the reply. As many servers do, deletes the target before it even
        /// looks at the source.
        fn answer(&mut self, request: &str) -> (u16, String) {
            let header = |name: &str| {
                let mut fields = request.lines().filter_map(|line| line.split_once(':'));
                let found = fields.find(|(field, _)| field.eq_ignore_ascii_case(name));
                found.map(|(_, value)| value.trim().to_string()).unwrap_or_default()
            };
            let mut words = request.split_whitespace();
            let (method, url) = (words.next().unwrap(), words.next().unwrap());
            let path = percent_decode_path(url);
            let overwrite = header("Overwrite");
            self.requests.push(format!("{method} {overwrite}"));
            match method {
                "PROPFIND" if path == self.broken => {
                    let (status, body) = self.broken_reply.unwrap_or((500, ""));
                    (status, body.to_string())
                }
                "PROPFIND" => {
                    let is_root = path == "/";
                    let Some(stored) = self.find(&path).or(is_root.then(|| path.clone())) else {
                        return (404, String::new());
                    };
                    let mut shown = vec![stored.clone()];
                    if header("Depth") == "1" {
                        let inside = |p: &&String| rscp_core::parent_remote_path(p) == stored;
                        shown.extend(self.files.keys().filter(inside).cloned());
                    }
                    let responses: String = shown
                        .iter()
                        .map(|path| {
                            let is_file = self.files.get(path).is_some_and(|data| data.is_some());
                            let kind = if is_file { "" } else { "<D:collection/>" };
                            let time = self.times.get(path).map_or(String::new(), |secs| {
                                let time = DateTime::from_timestamp(*secs, 0).unwrap().to_rfc2822();
                                format!("<D:getlastmodified>{time}</D:getlastmodified>")
                            });
                            format!(
                                "<D:response><D:href>{path}</D:href>{time}<D:resourcetype>{kind}\
                                 </D:resourcetype></D:response>"
                            )
                        })
                        .collect();
                    (207, format!("<D:multistatus xmlns:D=\"DAV:\">{responses}</D:multistatus>"))
                }
                "DELETE" => {
                    self.delete(&path);
                    (204, String::new())
                }
                "PROPPATCH" => {
                    if let Some(status) = self.time_status {
                        return (status, String::new());
                    }
                    let value = |name: &&str| {
                        let (_, value) = request.split_once(&format!("<D:{name}>"))?;
                        value.split_once("</").map(|(value, _)| value.to_string())
                    };
                    let status = match self.time_properties.iter().find_map(value) {
                        None => "403 Forbidden",
                        Some(_) if self.forgets_times => "200 OK",
                        Some(value) => {
                            let secs = value.parse().unwrap_or_else(|_| {
                                assert!(value.ends_with(" GMT"), "{value}");
                                DateTime::parse_from_rfc2822(&value).unwrap().timestamp()
                            });
                            self.times.insert(path, secs);
                            "200 OK"
                        }
                    };
                    let status = format!("<D:status>HTTP/1.1 {status}</D:status>");
                    (207, format!("<D:multistatus>{status}</D:multistatus>"))
                }
                "MOVE" | "COPY" => {
                    let url = url::Url::parse(&header("Destination")).unwrap();
                    let target = percent_decode_path(url.path());
                    match self.find(&target) {
                        Some(_) if overwrite != "T" => return (412, String::new()),
                        Some(stored) => self.delete(&stored),
                        None => {}
                    }
                    if path == self.locked {
                        let status = "<D:status>HTTP/1.1 423 Locked</D:status>";
                        return (207, format!("<D:multistatus>{status}</D:multistatus>"));
                    }
                    let Some(stored) = self.find(&path) else {
                        return (403, String::new());
                    };
                    let data = self.files[&stored].clone();
                    if method == "MOVE" {
                        self.delete(&path);
                    }
                    self.files.insert(target, data);
                    (201, String::new())
                }
                _ => (405, String::new()),
            }
        }
    }

    fn files(items: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
        let owned = items.iter().map(|(path, data)| (path.to_string(), data.map(str::to_string)));
        owned.collect()
    }

    async fn serve(disk: Disk) -> (Arc<Mutex<Disk>>, WebDavFileSystem) {
        let disk = Arc::new(Mutex::new(disk));
        let served = disk.clone();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    let text = String::from_utf8_lossy(&request).to_ascii_lowercase();
                    if let Some((head, body)) = text.split_once("\r\n\r\n") {
                        let length = head.split_once("content-length:").map_or(0, |(_, rest)| {
                            rest.lines().next().unwrap().trim().parse::<usize>().unwrap()
                        });
                        if body.len() >= length {
                            break;
                        }
                    }
                    match sock.read(&mut buf).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let request = String::from_utf8_lossy(&request).into_owned();
                let (status, body) = served.lock().unwrap().answer(&request);
                let method = request.split(' ').next().unwrap();
                if status < 300 && method == served.lock().unwrap().unanswered {
                    continue;
                }
                if matches!(method, "MOVE" | "COPY") {
                    let slowness = served.lock().unwrap().slowness;
                    tokio::time::sleep(slowness).await;
                }
                let response = format!(
                    "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        let cfg = SessionConfig {
            protocol: Protocol::WebDav,
            host: "127.0.0.1".into(),
            port,
            auth: AuthMethod::Anonymous,
            ..Default::default()
        };
        (disk, WebDavFileSystem::connect(&cfg).await.unwrap())
    }

    #[tokio::test]
    async fn home_is_the_directory_of_a_new_session() {
        let (_, fs) = serve(Disk {
            files: files(&[("/", None), ("/dir", None)]),
            ..Disk::default()
        })
        .await;
        let home = fs.pwd().await.unwrap();
        assert_eq!(fs.cd("/dir").await.unwrap(), "/dir");
        assert_eq!(fs.home_dir().await.unwrap(), Some(home));
    }

    #[tokio::test]
    async fn rename_never_replaces_anything_unless_asked() {
        let before = files(&[
            ("/a", Some("new")),
            ("/b", Some("old")),
            ("/dir", None),
            ("/dir/inside", Some("precious")),
        ]);
        let (disk, fs) = serve(Disk {
            files: before.clone(),
            broken: "/broken",
            ..Disk::default()
        })
        .await;
        for (to, overwrite) in [("/b", false), ("/dir", false), ("/dir", true)] {
            let refused = fs.rename("/a", to, overwrite).await;
            assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
        }
        assert!(fs.rename("/a", "/broken", true).await.is_err());
        assert_eq!(disk.lock().unwrap().files, before);

        fs.rename("/a", "/free", false).await.unwrap();
        fs.rename("/free", "/b", true).await.unwrap();
        let expected = files(&[
            ("/b", Some("new")),
            ("/dir", None),
            ("/dir/inside", Some("precious")),
        ]);
        assert_eq!(disk.lock().unwrap().files, expected);
        assert!(!disk.lock().unwrap().requests.contains(&"MOVE T".to_string()));
    }

    #[tokio::test]
    async fn case_change_never_deletes_the_file() {
        let (lower, upper) = ("/b\u{e1}o c\u{e1}o.txt", "/B\u{c1}O C\u{c1}O.TXT");
        for overwrite in [true, false] {
            let (disk, fs) = serve(Disk {
                files: files(&[(lower, Some("important"))]),
                ignores_case: true,
                ..Disk::default()
            })
            .await;
            fs.rename(lower, upper, overwrite).await.unwrap();
            assert_eq!(disk.lock().unwrap().files, files(&[(upper, Some("important"))]));

            // On a server that tells the case apart, both names can exist.
            let both = files(&[("/a", Some("new")), ("/A", Some("old"))]);
            {
                let mut disk = disk.lock().unwrap();
                disk.ignores_case = false;
                disk.files = both.clone();
            }
            let renamed = fs.rename("/a", "/A", overwrite).await;
            let expected = if overwrite {
                files(&[("/A", Some("new"))])
            } else {
                both
            };
            assert_eq!(renamed.is_ok(), overwrite, "{renamed:?}");
            assert_eq!(disk.lock().unwrap().files, expected);
        }
    }

    #[tokio::test]
    async fn target_survives_a_failed_rename() {
        let before = files(&[("/b", Some("old")), ("/locked", Some("new"))]);
        let (disk, fs) = serve(Disk {
            files: before.clone(),
            locked: "/locked",
            ..Disk::default()
        })
        .await;
        let error = fs.rename("/locked", "/b", true).await.unwrap_err().to_string();
        assert!(error.contains("423"), "{error}");
        let missing = fs.rename("/missing", "/b", true).await;
        assert!(matches!(missing, Err(CoreError::NotFound(_))), "{missing:?}");
        assert_eq!(disk.lock().unwrap().files, before);
    }

    #[tokio::test]
    async fn failed_lookup_is_not_a_missing_file() {
        let cut_off = "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/broken/</D:href>\
                       <D:resourcetype><D:collection/></D:resourcetype></D:response>";
        let (disk, fs) = serve(Disk {
            files: files(&[("/a", Some("new"))]),
            broken: "/broken",
            ..Disk::default()
        })
        .await;
        for reply in [
            (500, ""),
            (503, ""),
            (401, ""),
            (403, ""),
            (207, "<D:multistatus xmlns:D=\"DAV:\"/>"),
            (207, cut_off),
            (200, "<html><body>Please log in</body></html>"),
        ] {
            disk.lock().unwrap().broken_reply = Some(reply);
            let failures = [
                fs.stat("/broken").await.err(),
                fs.lstat("/broken").await.err(),
                fs.list_dir("/broken").await.err(),
                fs.rename("/a", "/broken", true).await.err(),
            ];
            for failure in failures {
                let failure = failure.expect("not known");
                assert!(!matches!(failure, CoreError::NotFound(_)), "{reply:?}: {failure}");
            }
        }
        assert!(matches!(fs.stat("/missing").await, Err(CoreError::NotFound(_))));

        disk.lock().unwrap().unanswered = "PROPFIND";
        assert!(matches!(fs.stat("/a").await, Err(CoreError::ConnectionLost(_))));
    }

    #[tokio::test]
    async fn move_or_copy_without_an_answer_is_not_repeated() {
        for name in ["MOVE", "COPY"] {
            let (disk, fs) = serve(Disk {
                files: files(&[("/a", Some("new"))]),
                unanswered: name,
                ..Disk::default()
            })
            .await;
            let factory: rscp_core::reconnect::FsFactory =
                Arc::new(|| Box::pin(async { panic!("reconnected") }));
            let fs = rscp_core::ReconnectingFileSystem::from_existing(Arc::new(fs), factory)
                .with_max_retries(2);
            let lost = if name == "MOVE" {
                fs.rename("/a", "/b", false).await
            } else {
                fs.copy_remote("/a", "/b").await
            };
            let error = lost.unwrap_err();
            assert!(matches!(error, CoreError::Protocol(_)), "{error}");
            assert!(error.to_string().contains("may have completed"), "{error}");
            let disk = disk.lock().unwrap();
            assert!(disk.files.contains_key("/b"));
            assert_eq!(disk.requests.iter().filter(|r| r.starts_with(name)).count(), 1);
        }
    }

    #[tokio::test]
    async fn unsent_move_or_copy_can_be_repeated() {
        let (_, mut fs) = serve(Disk::default()).await;
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        fs.base_url = format!("http://{closed}");
        for result in [fs.rename("/a", "/b", false).await, fs.copy_remote("/a", "/b").await] {
            assert!(matches!(result, Err(CoreError::ConnectionLost(_))), "{result:?}");
        }
    }

    #[tokio::test]
    async fn move_and_copy_may_take_longer_than_a_listing() {
        let (disk, mut fs) = serve(Disk {
            files: files(&[("/a", Some("new"))]),
            slowness: Duration::from_millis(400),
            ..Disk::default()
        })
        .await;
        fs.metadata_timeout = Duration::from_millis(100);
        fs.copy_remote("/a", "/b").await.unwrap();
        fs.rename("/a", "/c", false).await.unwrap();
        let expected = files(&[("/b", Some("new")), ("/c", Some("new"))]);
        assert_eq!(disk.lock().unwrap().files, expected);
    }

    #[tokio::test]
    async fn lost_answer_does_not_hide_where_the_replaced_file_is() {
        let (disk, fs) = serve(Disk {
            files: files(&[("/a", Some("new")), ("/b", Some("old"))]),
            unanswered: "MOVE",
            ..Disk::default()
        })
        .await;
        let error = fs.rename("/a", "/b", true).await.unwrap_err().to_string();
        let disk = disk.lock().unwrap();
        let (aside, _) = disk.files.iter().find(|(_, d)| d.as_deref() == Some("old")).unwrap();
        assert!(aside.ends_with(".rscpold") && error.contains(aside), "{error}");
    }

    #[tokio::test]
    async fn copy_does_not_delete_its_source_or_a_directory() {
        let before = files(&[
            ("/a", Some("new")),
            ("/b", Some("old")),
            ("/dir", None),
            ("/dir/inside", Some("precious")),
        ]);
        let (disk, fs) = serve(Disk {
            files: before.clone(),
            ignores_case: true,
            ..Disk::default()
        })
        .await;
        for to in ["/a", "/A"] {
            let refused = fs.copy_remote("/a", to).await;
            assert!(matches!(refused, Err(CoreError::InvalidPath(_))), "{refused:?}");
        }
        let refused = fs.copy_remote("/a", "/dir").await;
        assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
        assert_eq!(disk.lock().unwrap().files, before);

        fs.copy_remote("/a", "/b").await.unwrap();
        fs.copy_remote("/a", "/c").await.unwrap();
        let disk = disk.lock().unwrap();
        for path in ["/a", "/b", "/c"] {
            assert_eq!(disk.files[path].as_deref(), Some("new"));
        }
    }

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn count_time_requests(disk: &Mutex<Disk>) -> usize {
        let disk = disk.lock().unwrap();
        disk.requests.iter().filter(|request| request.starts_with("PROPPATCH")).count()
    }

    fn keeps_times(fs: &WebDavFileSystem) -> bool {
        fs.capabilities().contains(FsCapabilities::PRESERVE_TIMESTAMP)
    }

    #[tokio::test]
    async fn modification_time_is_set_the_way_the_server_knows() {
        let servers: [(&'static [&'static str], usize); 3] = [
            (&["getlastmodified"], 1),
            (&["lastmodified"], 2),
            (&["getlastmodified", "lastmodified"], 1),
        ];
        for (time_properties, requests) in servers {
            let (disk, fs) = serve(Disk {
                files: files(&[("/a", Some("")), ("/b", Some(""))]),
                times: BTreeMap::from([("/a".into(), 1_700_000_000), ("/b".into(), 1_700_000_000)]),
                time_properties,
                ..Disk::default()
            })
            .await;
            assert!(keeps_times(&fs));
            fs.set_modified("/a", at(1_400_000_000)).await.unwrap();
            assert_eq!(count_time_requests(&disk), requests);
            // From now on, the way is known.
            fs.set_modified("/b", at(1_500_000_000)).await.unwrap();
            assert_eq!(count_time_requests(&disk), requests + 1);
            for (path, secs) in [("/a", 1_400_000_000), ("/b", 1_500_000_000)] {
                assert_eq!(fs.stat(path).await.unwrap().modified, Some(at(secs)));
            }
            assert!(keeps_times(&fs));
        }
    }

    #[tokio::test]
    async fn login_that_may_not_set_the_time_can_still_upload() {
        let (_disk, fs) = serve(Disk {
            files: files(&[("/a", Some(""))]),
            time_status: Some(401),
            ..Disk::default()
        })
        .await;
        let refused = fs.set_modified("/a", at(1_400_000_000)).await;
        assert!(matches!(refused, Err(CoreError::UnsupportedCapability(_))), "{refused:?}");
        assert!(!keeps_times(&fs));
    }

    #[tokio::test]
    async fn refused_time_is_asked_for_only_once() {
        let (disk, fs) = serve(Disk {
            files: files(&[("/a", Some(""))]),
            ..Disk::default()
        })
        .await;
        // These say nothing about the next file.
        for status in [404, 423, 503] {
            disk.lock().unwrap().time_status = Some(status);
            let error = fs.set_modified("/a", at(1_400_000_000)).await.unwrap_err();
            let is_expected = match error {
                CoreError::NotFound(_) => status == 404,
                CoreError::Protocol(_) => matches!(status, 423 | 503),
                _ => false,
            };
            assert!(is_expected, "{status}: {error:?}");
            assert!(keeps_times(&fs));
        }

        disk.lock().unwrap().time_status = None;
        let before = count_time_requests(&disk);
        for _ in 0..3 {
            let refused = fs.set_modified("/a", at(1_400_000_000)).await;
            assert!(matches!(refused, Err(CoreError::UnsupportedCapability(_))), "{refused:?}");
            assert_eq!(count_time_requests(&disk), before + 2);
            assert!(!keeps_times(&fs));
        }

        // The server does not know the method at all.
        for status in [405, 501] {
            let (_, fs) = serve(Disk {
                files: files(&[("/a", Some(""))]),
                time_status: Some(status),
                ..Disk::default()
            })
            .await;
            let refused = fs.set_modified("/a", at(1_400_000_000)).await;
            assert!(matches!(refused, Err(CoreError::UnsupportedCapability(_))), "{refused:?}");
            assert!(!keeps_times(&fs));
        }
    }

    #[tokio::test]
    async fn time_that_only_seems_to_be_set_does_not_count() {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        let (disk, fs) = serve(Disk {
            files: files(&[("/a", Some(""))]),
            times: BTreeMap::from([("/a".into(), now as i64)]),
            time_properties: &["lastmodified"],
            forgets_times: true,
            ..Disk::default()
        })
        .await;
        // The file has this time already, so nothing is known about the server yet.
        fs.set_modified("/a", at(now)).await.unwrap();
        let refused = fs.set_modified("/a", at(1_400_000_000)).await;
        assert!(matches!(refused, Err(CoreError::UnsupportedCapability(_))), "{refused:?}");
        assert_eq!(count_time_requests(&disk), 4);
        assert!(!keeps_times(&fs));
    }

    #[tokio::test]
    async fn lost_connection_while_setting_the_time_is_told() {
        let (_, fs) = serve(Disk {
            files: files(&[("/a", Some(""))]),
            time_properties: &["getlastmodified"],
            unanswered: "PROPPATCH",
            ..Disk::default()
        })
        .await;
        let lost = fs.set_modified("/a", at(1_400_000_000)).await;
        assert!(matches!(lost, Err(CoreError::ConnectionLost(_))), "{lost:?}");
        assert!(keeps_times(&fs));
    }

    /// Tells the kind of a lost connection, as the core expects it from uploads and downloads.
    fn is_lost(error: &std::io::Error) -> bool {
        let inner = error.get_ref().and_then(|e| e.downcast_ref::<CoreError>());
        matches!(
            error.kind(),
            ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted | ErrorKind::TimedOut
        ) && matches!(inner, Some(CoreError::ConnectionLost(_)))
    }

    async fn read_head(sock: &mut TcpStream) -> String {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            match sock.read_u8().await {
                Ok(byte) => head.push(byte),
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&head).into_owned()
    }

    fn announced_length(head: &str) -> Option<usize> {
        let mut fields = head.lines().filter_map(|line| line.split_once(':'));
        let (_, length) = fields.find(|(name, _)| name.eq_ignore_ascii_case("content-length"))?;
        Some(length.trim().parse().unwrap())
    }

    /// Server that answers any `PROPFIND`, and leaves other requests to `handle` once their head is
    /// read. All time limits of the file system are short.
    async fn serve_transfers<F, R>(handle: F) -> WebDavFileSystem
    where
        F: Fn(String, TcpStream) -> R + Send + 'static,
        R: std::future::Future<Output = ()> + Send + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let head = read_head(&mut sock).await;
                if !head.starts_with("PROPFIND") {
                    tokio::spawn(handle(head, sock));
                    continue;
                }
                // Closing with unread data would reset the connection.
                let length = announced_length(&head).unwrap_or(0);
                let _ = sock.read_exact(&mut vec![0; length]).await;
                let body = "<D:multistatus xmlns:D=\"DAV:\"><D:response><D:href>/</D:href>\
                            <D:resourcetype><D:collection/></D:resourcetype></D:response>\
                            </D:multistatus>";
                let response = format!(
                    "HTTP/1.1 207 Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        let cfg = SessionConfig {
            protocol: Protocol::WebDav,
            host: "127.0.0.1".into(),
            port,
            auth: AuthMethod::Anonymous,
            ..Default::default()
        };
        let mut fs = WebDavFileSystem::connect(&cfg).await.unwrap();
        // Not shorter, because the computer can be busy.
        fs.metadata_timeout = Duration::from_millis(1500);
        fs.stall_limit = Duration::from_millis(1500);
        fs.answer_limit = Duration::from_millis(1500);
        fs
    }

    /// Writes until the upload fails, but no more than 64 MiB.
    async fn write_until_failure(file: &mut (dyn AsyncWrite + Unpin + Send)) -> std::io::Error {
        let chunk = vec![7u8; 64 * 1024];
        let written = async {
            for _ in 0..1024 {
                file.write_all(&chunk).await?;
            }
            Ok(())
        };
        let written: std::io::Result<()> =
            tokio::time::timeout(Duration::from_secs(30), written).await.expect("no time limit");
        let error = written.expect_err("the upload was not refused");
        // It must not look like a success afterwards.
        assert!(file.write_all(&chunk).await.is_err());
        assert!(file.shutdown().await.is_err());
        error
    }

    /// Answer to an upload, after which the connection is closed.
    const STORED: &[u8] =
        b"HTTP/1.1 201 Created\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

    /// Opens an upload whose size the server is told or not.
    async fn open_upload(
        fs: &WebDavFileSystem,
        path: &str,
        size: Option<usize>,
    ) -> Box<dyn AsyncWrite + Unpin + Send> {
        match size {
            Some(size) => fs.open_write_sized(path, 0, true, size as u64).await.unwrap(),
            None => fs.open_write(path, 0, true).await.unwrap(),
        }
    }

    #[tokio::test]
    async fn upload_may_last_longer_than_the_time_limits() {
        const SIZE: usize = 6 * 1024 * 1024 + 64 * 1024;
        let (sizes, mut size) = tokio::sync::mpsc::unbounded_channel();
        let fs = serve_transfers(move |head, mut sock| {
            let sizes = sizes.clone();
            async move {
                let mut buf = vec![0u8; 64 * 1024];
                let (mut size, mut until_rest) = (0, 0);
                let mut end = Vec::new();
                let announced = announced_length(&head);
                while !end.ends_with(b"0\r\n\r\n") && announced != Some(size) {
                    if size >= until_rest {
                        tokio::time::sleep(Duration::from_millis(250)).await;
                        until_rest += 512 * 1024;
                    }
                    let Ok(n @ 1..) = sock.read(&mut buf).await else {
                        break;
                    };
                    // Without the lines around the chunks.
                    size += buf[..n].iter().filter(|b| **b == 7).count();
                    end.extend_from_slice(&buf[n.saturating_sub(5)..n]);
                }
                let _ = sizes.send(size);
                let _ = sock.write_all(STORED).await;
            }
        })
        .await;
        for announced in [None, Some(SIZE)] {
            let started = std::time::Instant::now();
            let mut file = open_upload(&fs, "/slow", announced).await;
            file.write_all(&vec![7u8; SIZE - 64 * 1024]).await.unwrap();
            // The producer is paused, which is not the fault of the server.
            tokio::time::sleep(Duration::from_millis(2000)).await;
            file.write_all(&vec![7u8; 64 * 1024]).await.unwrap();
            file.shutdown().await.unwrap();
            assert!(started.elapsed() > 2 * fs.stall_limit);
            assert_eq!(size.recv().await, Some(SIZE));
        }
    }

    /// Server that stores uploads. Returns the heads of the requests and as much of their bodies as
    /// it has got, once it has all of the announced size or the connection is closed.
    async fn serve_uploads() -> (WebDavFileSystem, UnboundedReceiver<(String, Vec<u8>)>) {
        let (uploads, received) = tokio::sync::mpsc::unbounded_channel();
        let fs = serve_transfers(move |head, mut sock| {
            let uploads = uploads.clone();
            async move {
                let mut body = Vec::new();
                let mut buf = vec![0u8; 64 * 1024];
                let is_whole = |body: &[u8]| match announced_length(&head) {
                    Some(length) => body.len() == length,
                    None => body.ends_with(b"0\r\n\r\n"),
                };
                while !is_whole(&body) {
                    let Ok(n @ 1..) = sock.read(&mut buf).await else {
                        break;
                    };
                    if body.is_empty() {
                        // Tells that the upload has begun.
                        let _ = uploads.send((String::new(), Vec::new()));
                    }
                    body.extend_from_slice(&buf[..n]);
                }
                let _ = uploads.send((head.to_ascii_lowercase(), body));
                let _ = sock.write_all(STORED).await;
            }
        })
        .await;
        (fs, received)
    }

    async fn next_upload(
        received: &mut UnboundedReceiver<(String, Vec<u8>)>,
    ) -> (String, Vec<u8>) {
        let next = tokio::time::timeout(Duration::from_secs(30), received.recv());
        next.await.expect("the server has not got anything").unwrap()
    }

    #[tokio::test]
    async fn upload_announces_its_length() {
        let (fs, mut received) = serve_uploads().await;
        let content: Vec<u8> = (0..300_000u32).map(|i| (i / 7) as u8).collect();
        let mut file = open_upload(&fs, "/file", Some(content.len())).await;
        for part in content.chunks(70_000) {
            file.write_all(part).await.unwrap();
        }
        file.shutdown().await.unwrap();
        next_upload(&mut received).await;
        let (head, body) = next_upload(&mut received).await;
        assert!(head.starts_with("put /file ") && head.contains("content-length: 300000"), "{head}");
        assert!(!head.contains("transfer-encoding"), "{head}");
        assert!(body == content);

        // `PUT` cannot add anything to a file.
        let refused = fs.open_write_sized("/file", 5, false, 10).await.err();
        assert!(matches!(refused, Some(CoreError::UnsupportedCapability(_))), "{refused:?}");
    }

    #[tokio::test]
    async fn upload_of_unknown_size_is_chunked() {
        let (fs, mut received) = serve_uploads().await;
        let mut file = open_upload(&fs, "/file", None).await;
        file.write_all(b"some text").await.unwrap();
        file.shutdown().await.unwrap();
        next_upload(&mut received).await;
        let (head, body) = next_upload(&mut received).await;
        assert!(head.contains("transfer-encoding: chunked"), "{head}");
        assert!(!head.contains("content-length"), "{head}");
        assert!(body.ends_with(b"some text\r\n0\r\n\r\n"), "{body:?}");
    }

    #[tokio::test]
    async fn empty_file_is_uploaded_only_at_the_end() {
        let (fs, mut received) = serve_uploads().await;
        drop(open_upload(&fs, "/dropped", Some(0)).await);
        let mut file = open_upload(&fs, "/empty", Some(0)).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(received.try_recv().is_err());
        file.shutdown().await.unwrap();
        let (head, body) = next_upload(&mut received).await;
        assert!(head.starts_with("put /empty ") && head.contains("content-length: 0"), "{head}");
        assert!(!head.contains("transfer-encoding") && body.is_empty(), "{head}");
        assert!(received.try_recv().is_err());
    }

    #[tokio::test]
    async fn sized_upload_that_is_dropped_is_not_finished() {
        const SIZE: usize = 100_000;
        let (fs, mut received) = serve_uploads().await;
        let mut file = open_upload(&fs, "/file", Some(SIZE)).await;
        file.write_all(&[7u8; SIZE]).await.unwrap();
        // Dropped earlier, the request might not even have been sent.
        next_upload(&mut received).await;
        drop(file);
        let (_, body) = next_upload(&mut received).await;
        assert!(body.len() < SIZE, "{}", body.len());
    }

    #[tokio::test]
    async fn file_that_changes_its_size_is_refused() {
        for expected in ["shorter", "longer"] {
            let (fs, mut received) = serve_uploads().await;
            let mut file = open_upload(&fs, "/file", Some(10)).await;
            file.write_all(b"begin").await.unwrap();
            next_upload(&mut received).await;
            let changed = if expected == "shorter" {
                file.shutdown().await
            } else {
                file.write_all(b" end ").await.unwrap();
                file.write_all(b"more").await
            };
            let error = changed.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::Other, "{error}");
            assert!(error.to_string().contains(expected), "{error}");
            // It must not look like a success afterwards.
            assert!(file.write_all(b"rest!").await.is_err());
            assert!(file.shutdown().await.is_err());
            let (_, body) = next_upload(&mut received).await;
            assert!(body.len() < 10, "{body:?}");
        }
    }

    #[tokio::test]
    async fn upload_to_a_silent_server_ends() {
        let fs = serve_transfers(|_, sock| async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(sock);
        })
        .await;
        let started = std::time::Instant::now();
        let mut file = fs.open_write("/file", 0, true).await.unwrap();
        let error = write_until_failure(&mut *file).await;
        assert!(is_lost(&error) && error.to_string().contains("incomplete"), "{error:?}");

        // Here the whole body fits into the buffers of the connection.
        for (text, size) in [("short", None), ("short", Some(5)), ("", Some(0))] {
            let mut file = open_upload(&fs, "/file", size).await;
            file.write_all(text.as_bytes()).await.unwrap();
            let error = file.shutdown().await.unwrap_err();
            assert!(is_lost(&error) && error.to_string().contains("not known"), "{error:?}");
            assert!(file.shutdown().await.is_err());
        }
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[tokio::test]
    async fn early_refusal_of_an_upload_tells_its_status() {
        for (status, kind) in [
            (507, ErrorKind::StorageFull),
            (413, ErrorKind::Other),
            (401, ErrorKind::PermissionDenied),
            (403, ErrorKind::PermissionDenied),
            // A redirect, or a success before the end of the file, does not store the file.
            (303, ErrorKind::Other),
            (201, ErrorKind::Other),
        ] {
            let fs = serve_transfers(move |_, mut sock| async move {
                let mut buf = vec![0u8; 32 * 1024];
                let _ = sock.read_exact(&mut buf).await;
                let body = "<d:error xmlns:d=\"DAV:\" xmlns:s=\"http://sabredav.org/ns\">\
                            <s:message>Not here</s:message></d:error>";
                let response = format!(
                    "HTTP/1.1 {status} Status\r\nLocation: /elsewhere\r\n\
                     Content-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
                tokio::time::sleep(Duration::from_secs(60)).await;
            })
            .await;
            for size in [None, Some(64 * 1024 * 1024)] {
                let mut file = open_upload(&fs, "/file", size).await;
                let error = write_until_failure(&mut *file).await;
                assert_eq!(error.kind(), kind, "{status}: {error:?}");
                assert!(error.to_string().contains(&status.to_string()), "{error}");
                let is_login = matches!(
                    error.get_ref().and_then(|e| e.downcast_ref::<CoreError>()),
                    Some(CoreError::AuthFailed(_))
                );
                assert_eq!(is_login, status == 401, "{error:?}");
                assert_eq!(error.to_string().contains("Not here"), status != 201, "{error}");
            }
        }
    }

    #[tokio::test]
    async fn dropped_upload_is_not_finished() {
        let (contents, mut content) = tokio::sync::mpsc::unbounded_channel();
        let fs = serve_transfers(move |_, mut sock| {
            let contents = contents.clone();
            async move {
                let mut content = vec![0; 1];
                // Dropped earlier, the request might not even have been sent.
                let _ = sock.read_exact(&mut content).await;
                let _ = contents.send(Vec::new());
                let _ = sock.read_to_end(&mut content).await;
                let _ = contents.send(content);
            }
        })
        .await;
        let mut file = fs.open_write("/file", 0, true).await.unwrap();
        file.write_all(b"half of it").await.unwrap();
        assert_eq!(content.recv().await, Some(Vec::new()));
        drop(file);
        let content = tokio::time::timeout(Duration::from_secs(30), content.recv()).await;
        let content = content.expect("the connection was not closed").unwrap();
        assert!(!content.ends_with(b"0\r\n\r\n"), "{content:?}");
    }

    /// Server that sends the given pieces of a file of 30 bytes, each after a time in milliseconds,
    /// and then closes the connection.
    async fn serve_pieces(pieces: &'static [(u64, &'static str)]) -> WebDavFileSystem {
        serve_transfers(move |_, mut sock| async move {
            let head = b"HTTP/1.1 200 OK\r\nContent-Length: 30\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(head).await;
            for (delay, piece) in pieces {
                tokio::time::sleep(Duration::from_millis(*delay)).await;
                let _ = sock.write_all(piece.as_bytes()).await;
            }
        })
        .await
    }

    #[tokio::test]
    async fn slow_or_paused_download_is_not_cut() {
        const TEN: &str = "0123456789";
        let fs = serve_pieces(&[(600, TEN), (600, TEN), (600, TEN)]).await;
        let mut file = fs.open_read("/file", 0).await.unwrap();
        let mut text = String::new();
        file.read_to_string(&mut text).await.unwrap();
        assert_eq!(text.len(), 30);

        // The user pauses the transfer while it waits for data, which come meanwhile.
        let mut file = fs.open_read("/file", 0).await.unwrap();
        let mut buf = [0u8; 10];
        let waiting = tokio::time::timeout(Duration::from_millis(50), file.read(&mut buf)).await;
        assert!(waiting.is_err());
        tokio::time::sleep(Duration::from_millis(2500)).await;
        text.clear();
        file.read_to_string(&mut text).await.unwrap();
        assert_eq!(text.len(), 30);
    }

    #[tokio::test]
    async fn lost_download_is_not_a_short_file() {
        const CUT: &[(u64, &str)] = &[(0, "0123456789")];
        const SILENT: &[(u64, &str)] = &[(0, "0123456789"), (60_000, "")];
        for pieces in [CUT, SILENT] {
            let fs = serve_pieces(pieces).await;
            let started = std::time::Instant::now();
            let mut file = fs.open_read("/file", 0).await.unwrap();
            let error = file.read_to_end(&mut Vec::new()).await.unwrap_err();
            assert!(is_lost(&error), "{error:?}");
            assert!(started.elapsed() < Duration::from_secs(30));
        }
        // It does not even answer.
        let fs = serve_transfers(|_, sock| async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            drop(sock);
        })
        .await;
        let started = std::time::Instant::now();
        let lost = fs.open_read("/file", 0).await.err();
        assert!(matches!(lost, Some(CoreError::ConnectionLost(_))), "{lost:?}");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[tokio::test]
    async fn forbidden_file_is_not_a_refused_login() {
        let (disk, fs) = serve(Disk {
            files: files(&[("/a", Some("new"))]),
            broken: "/broken",
            ..Disk::default()
        })
        .await;
        for (status, is_login) in [(403, false), (401, true)] {
            disk.lock().unwrap().broken_reply = Some((status, ""));
            for failure in [
                fs.stat("/broken").await.err(),
                fs.list_dir("/broken").await.err(),
                fs.cd("/broken").await.err(),
            ] {
                let is_expected = match failure {
                    Some(CoreError::AuthFailed(_)) => is_login,
                    Some(CoreError::PermissionDenied(_)) => !is_login,
                    _ => false,
                };
                assert!(is_expected, "{status}: {failure:?}");
            }

            // But scripts ask for the password again if the session cannot even be opened.
            let refusing = serve_status(status).await;
            let refused = WebDavFileSystem::connect(&refusing).await.err();
            assert!(matches!(refused, Some(CoreError::AuthFailed(_))), "{refused:?}");
        }

        // The other operations.
        let mut fs = fs;
        for (status, is_login) in [(403, false), (401, true)] {
            let refusing = serve_status(status).await;
            fs.base_url = format!("http://127.0.0.1:{}", refusing.port);
            for failure in [
                fs.mkdir("/dir").await.err(),
                fs.remove_file("/a").await.err(),
                fs.copy_remote("/a", "/b").await.err(),
                fs.open_read("/a", 0).await.err(),
                fs.open_read("/a", 5).await.err(),
            ] {
                let is_expected = match failure {
                    Some(CoreError::AuthFailed(_)) => is_login,
                    Some(CoreError::PermissionDenied(_)) => !is_login,
                    _ => false,
                };
                assert!(is_expected, "{status}: {failure:?}");
            }
        }
    }

    /// Settings for a server that answers any request with the same status.
    async fn serve_status(status: u16) -> SessionConfig {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                read_head(&mut sock).await;
                let response = format!(
                    "HTTP/1.1 {status} Status\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = sock.write_all(response.as_bytes()).await;
                // The body of a request can still be on its way.
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    sock.read_to_end(&mut Vec::new()),
                )
                .await;
            }
        });
        SessionConfig {
            protocol: Protocol::WebDav,
            host: "127.0.0.1".into(),
            port,
            auth: AuthMethod::Anonymous,
            ..Default::default()
        }
    }
}
