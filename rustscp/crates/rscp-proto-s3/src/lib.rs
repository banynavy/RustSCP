// Shared with the WebDAV crate. What that crate alone needs is not used here.
#[allow(dead_code)]
#[path = "../../rscp-proto-webdav/src/http_io.rs"]
mod http_io;
#[path = "../../rscp-proto-webdav/src/http_tls.rs"]
mod http_tls;
mod place;
pub mod sigv4;

use async_trait::async_trait;
use bytes::Bytes;
use chrono::Utc;
use http_io::{
    error_text, send_error, send_watched, BodyWatch, DownloadBody, UploadWriter, ANSWER_LIMIT,
    TLS_BUFFER_TIME,
};
use place::{parse_location_xml, region_in_message, Hint, Place};
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::{Client, Method, Response, StatusCode};
use rscp_core::local::safe_rename::{
    change_case, find_target, refuse_copy_onto_itself, RenameSteps, Target,
};
use rscp_core::{
    join_remote_path, normalize_remote_path, server_identity, AuthMethod, CoreError, CoreResult,
    EntryKind, FsCapabilities, Protocol, ProxyConfig, RemoteEntry, RemoteFileSystem, SessionConfig,
};
use sigv4::{
    encode_s3_path, percent_encode_rfc3986, sha256_hex, sign_v4, SigV4Params,
};
use std::collections::HashMap;
use std::fmt;
use std::io::ErrorKind;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::RwLock;
use tokio_util::io::StreamReader;

const MIB: u64 = 1024 * 1024;
const MIN_PART_SIZE: u64 = 5 * MIB;
const MAX_PARTS: u64 = 10_000;

/// How long the server may work on a copy, or put the parts of an upload together.
const WORK_LIMIT: Duration = Duration::from_secs(30 * 60);
/// Time to clean up after an upload that has failed.
const ABORT_LIMIT: Duration = Duration::from_secs(10);
/// How much of a body the HTTP client gets at once, so that its progress can be watched.
const BODY_PIECE: usize = 4096;

/// Size of the given part (from 1), so that no more than [`MAX_PARTS`] are needed. As in the original,
/// all parts are the same when the file size is known. Otherwise the parts grow during the upload,
/// starting at about 20 GB, enough for the largest S3 object (5 TB).
fn multipart_part_size(part_num: u64, total_size: Option<u64>) -> usize {
    let size = match total_size {
        Some(total) => total
            .div_ceil(MAX_PARTS)
            .next_multiple_of(MIB)
            .max(MIN_PART_SIZE),
        None => {
            let doublings = part_num.saturating_sub(4001).div_ceil(600).min(10);
            MIN_PART_SIZE << doublings
        }
    };
    usize::try_from(size).unwrap_or(usize::MAX / 2)
}

fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

/// What there is at a key.
enum Found {
    Object {
        size: u64,
        modified: Option<SystemTime>,
    },
    /// Only a prefix of other keys.
    Folder,
}

/// What tells one version of an object from another.
#[derive(PartialEq)]
struct Version {
    size: Option<u64>,
    etag: Option<String>,
    modified: Option<String>,
}

struct S3Request<'a> {
    operation: &'static str,
    method: Method,
    /// Empty for a request that does not concern a bucket.
    bucket: &'a str,
    key: &'a str,
    query: String,
    headers: Vec<(&'static str, String)>,
    /// Where a download starts.
    offset: u64,
    body: Bytes,
    /// Time for the answer once the request is sent, if it is not the usual one.
    limit: Option<Duration>,
}

impl<'a> S3Request<'a> {
    fn new(operation: &'static str, method: Method, bucket: &'a str, key: &'a str) -> Self {
        Self {
            operation,
            method,
            bucket,
            key,
            query: String::new(),
            headers: Vec::new(),
            offset: 0,
            body: Bytes::new(),
            limit: None,
        }
    }
}

struct SlicedBody {
    rest: Bytes,
    watch: Arc<BodyWatch>,
}

impl futures::Stream for SlicedBody {
    type Item = std::io::Result<Bytes>;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        if self.rest.is_empty() {
            return Poll::Ready(None);
        }
        let len = self.rest.len().min(BODY_PIECE);
        let piece = self.rest.split_to(len);
        self.watch.took(len);
        if self.rest.is_empty() {
            self.watch.completed();
        }
        Poll::Ready(Some(Ok(piece)))
    }
}

/// Contents of an `<Error>` document.
#[derive(Debug, Default, PartialEq)]
struct S3Error {
    code: String,
    message: String,
    region: Option<String>,
    endpoint: Option<String>,
}

impl fmt::Display for S3Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let separator = if self.code.is_empty() || self.message.is_empty() { "" } else { ": " };
        write!(f, "{}{separator}{}", self.code, self.message)
    }
}

/// An answer that refuses a request, or that reports a failure in spite of a good status.
#[derive(Debug)]
struct Refusal {
    operation: &'static str,
    status: StatusCode,
    error: S3Error,
    /// The region for which the request was signed.
    region: String,
    /// Where the request should have been sent, if that is the reason.
    hint: Option<Hint>,
    note: String,
}

impl Refusal {
    async fn read(operation: &'static str, resp: Response, region: &str) -> Self {
        let status = resp.status();
        let header = |name: &str| {
            let value = resp.headers().get(name).and_then(|v| v.to_str().ok());
            value.map(str::to_string)
        };
        let (bucket_region, location) = (header("x-amz-bucket-region"), header("location"));
        let error = parse_error_xml(&error_text(resp).await).unwrap_or_default();
        let is_redirect = matches!(status.as_u16(), 301 | 302 | 307 | 308);
        let is_wrong_endpoint = error.code.starts_with("IllegalLocationConstraint");
        let is_misplaced = is_redirect
            || match status.as_u16() {
                // An answer to HEAD does not tell the code.
                400 => {
                    is_wrong_endpoint
                        || error.code.is_empty()
                        || error.code == "AuthorizationHeaderMalformed"
                        || error.region.is_some()
                }
                403 => error.region.is_some(),
                _ => false,
            };
        let hint = is_misplaced.then(|| Hint {
            region: error
                .region
                .clone()
                .or(bucket_region)
                .or_else(|| region_in_message(&error.message, region)),
            endpoint: error.endpoint.clone(),
            location,
            is_redirect: is_redirect || is_wrong_endpoint,
        });
        Self {
            operation,
            status,
            error,
            region: region.to_string(),
            hint,
            note: String::new(),
        }
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S3 {} HTTP {}", self.operation, self.status)?;
        if self.error != S3Error::default() {
            write!(f, ": {}", self.error)?;
        }
        write!(f, " (region {}", self.region)?;
        if let Some(hint) = &self.hint {
            if let Some(region) = hint.region.as_ref().filter(|region| **region != self.region) {
                write!(f, "; the server names the region {region}")?;
            }
            if let Some(endpoint) = hint.endpoint.as_ref().or(hint.location.as_ref()) {
                write!(f, "; the server names the endpoint {endpoint}")?;
            }
        }
        write!(f, "){}", self.note)
    }
}

impl From<Refusal> for CoreError {
    fn from(refusal: Refusal) -> Self {
        /// The account is refused, so it would be the same for every other object.
        const LOGIN_CODES: &[&str] = &[
            "InvalidAccessKeyId",
            "SignatureDoesNotMatch",
            "ExpiredToken",
            "InvalidToken",
            "TokenRefreshRequired",
            "RequestTimeTooSkewed",
        ];
        let reason = refusal.to_string();
        let code = refusal.error.code.as_str();
        match refusal.status.as_u16() {
            _ if LOGIN_CODES.contains(&code) => Self::AuthFailed(reason),
            _ if code.ends_with("QuotaExceeded") => {
                Self::Io(std::io::Error::new(ErrorKind::QuotaExceeded, reason))
            }
            // The server has waited too long for more of the body.
            _ if code == "RequestTimeout" => Self::ConnectionLost(reason),
            _ if code == "AccessDenied" => Self::PermissionDenied(reason),
            401 => Self::AuthFailed(reason),
            403 => Self::PermissionDenied(reason),
            408 => Self::ConnectionLost(reason),
            507 => Self::Io(std::io::Error::new(ErrorKind::StorageFull, reason)),
            _ => Self::Protocol(reason),
        }
    }
}

enum SendError {
    Refused(Box<Refusal>),
    Failed(CoreError),
}

impl From<CoreError> for SendError {
    fn from(error: CoreError) -> Self {
        Self::Failed(error)
    }
}

impl From<Refusal> for SendError {
    fn from(refusal: Refusal) -> Self {
        Self::Refused(Box::new(refusal))
    }
}

impl From<SendError> for CoreError {
    fn from(error: SendError) -> Self {
        match error {
            SendError::Refused(refusal) => (*refusal).into(),
            SendError::Failed(error) => error,
        }
    }
}

/// Access key, secret key, session token and region of a profile.
type AwsLogin = (String, String, Option<String>, Option<String>);

/// The login of a session. `look_up` finds the one of an AWS profile, which is used only if the
/// session has no keys itself.
fn login_of(
    config: &SessionConfig,
    look_up: impl FnOnce(Option<&str>) -> Option<AwsLogin>,
) -> CoreResult<AwsLogin> {
    let (access_key, secret_key, session_token) = match &config.auth {
        AuthMethod::AwsCredentials {
            access_key,
            secret_key,
            session_token,
        } => (
            access_key.clone(),
            secret_key.clone(),
            session_token.clone().filter(|s| !s.is_empty()),
        ),
        AuthMethod::Password(pw) => (config.username.clone(), pw.clone(), None),
        AuthMethod::Anonymous => (String::new(), String::new(), None),
        _ => {
            return Err(CoreError::InvalidConfig(
                "S3 requires AWS access/secret credentials".into(),
            ));
        }
    };
    let Some(profile) = &config.aws_profile else {
        return Ok((access_key, secret_key, session_token, None));
    };
    if !access_key.is_empty() || !secret_key.is_empty() {
        return Ok((access_key, secret_key, session_token, None));
    }
    let Some((access_key, secret_key, token, region)) = look_up(Some(profile)) else {
        // Without the keys, everything would be tried anonymously.
        let place = match profile.trim() {
            name if name.is_empty() || name.eq_ignore_ascii_case("env") => {
                "the environment variables or the default AWS profile".to_string()
            }
            name => format!("the AWS profile '{name}'"),
        };
        return Err(CoreError::AuthFailed(format!(
            "No access keys were found in {place}. Set them up there, or turn off the use of AWS \
             credentials for this site and enter the keys"
        )));
    };
    let filled = |text: &String| !text.is_empty();
    let session_token = session_token.or(token.filter(filled));
    Ok((access_key, secret_key, session_token, region.filter(filled)))
}

/// Why it is not known that an upload was completed.
enum CompletionError {
    Refused(CoreError),
    /// The server may have completed it. It is even likely if the status was a good one.
    Unknown { error: CoreError, is_likely: bool },
}

type MakeBuilder = Arc<dyn Fn() -> CoreResult<reqwest::ClientBuilder> + Send + Sync>;

pub struct S3FileSystem {
    client: Client,
    /// Makes clients like `client`, to tell the user which certificate the system has refused.
    /// `None` if `client` compares fingerprints, and tells it itself.
    make_builder: Option<MakeBuilder>,
    /// Where requests go as long as nothing else is known about a bucket.
    home: Place,
    /// Where buckets were found. The key is empty for requests that do not concern a bucket.
    places: Arc<Mutex<HashMap<String, Place>>>,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    metadata_timeout: Duration,
    /// How long the server may refuse to take any more of a body.
    stall_limit: Duration,
    /// How long the server may take to answer once it has the whole body of a request.
    answer_limit: Duration,
    work_limit: Duration,
    default_bucket: Option<String>,
    path_style: bool,
    identity: String,
    cwd: RwLock<String>,
}

impl S3FileSystem {
    pub async fn connect(config: &SessionConfig) -> CoreResult<Self> {
        let explicit_region = config.s3_region.clone().filter(|s| !s.is_empty());

        let (access_key, secret_key, session_token, profile_region) =
            login_of(config, rscp_core::load_aws_credentials_from_env_or_profile)?;

        let region = explicit_region
            .or(profile_region)
            .unwrap_or_else(|| "us-east-1".to_string());

        let endpoint_base = if let Some(ep) = &config.s3_endpoint {
            ep.trim_end_matches('/').to_string()
        } else if !config.host.is_empty() {
            if config.host.starts_with("http://") || config.host.starts_with("https://") {
                config.host.trim_end_matches('/').to_string()
            } else {
                let url_host = format_url_host(&config.host);
                let port_suffix = if config.port == 443 || config.port == 0 {
                    String::new()
                } else {
                    format!(":{}", config.port)
                };
                format!("https://{url_host}{port_suffix}")
            }
        } else {
            format!("https://s3.{region}.amazonaws.com")
        };

        let home = Place::new(endpoint_base, region)?;

        let timeout_secs = config.timeout_secs.max(10);
        let metadata_timeout = Duration::from_secs(config.timeout_secs.max(30));
        let (accept_invalid_certs, proxy) = (config.accept_invalid_certs, config.proxy.clone());
        let builder = move || {
            let builder = Client::builder()
                .connect_timeout(Duration::from_secs(timeout_secs))
                // The signature is not valid for another host, and must not get there: see `send`.
                .redirect(reqwest::redirect::Policy::none())
                .danger_accept_invalid_certs(accept_invalid_certs);
            apply_proxy(builder, &proxy)
        };
        let pins =
            http_tls::needed_pins(config, &home.endpoint, metadata_timeout, &builder).await?;
        let (client, make_builder) = match pins {
            Some(pins) => (http_tls::pinned(builder()?, pins), None),
            None => (builder()?, Some(Arc::new(builder) as MakeBuilder)),
        };
        let client = client.build().map_err(|e| CoreError::Protocol(e.to_string()))?;

        let default_bucket = config
            .s3_bucket
            .as_deref()
            .map(|b| b.trim().trim_matches('/').to_string())
            .filter(|b| !b.is_empty());

        let initial = match config.initial_remote_dir.as_deref().map(str::trim) {
            Some(dir) if !dir.is_empty() => normalize_remote_path(dir),
            _ => home_directory(default_bucket.as_deref()),
        };

        let stall_limit = if home.endpoint.starts_with("https://") {
            metadata_timeout + TLS_BUFFER_TIME
        } else {
            metadata_timeout
        };
        Ok(Self {
            client,
            make_builder,
            home,
            places: Arc::default(),
            access_key,
            secret_key,
            session_token,
            metadata_timeout,
            stall_limit,
            answer_limit: ANSWER_LIMIT,
            work_limit: WORK_LIMIT,
            default_bucket,
            path_style: config.s3_path_style,
            identity: server_identity(config),
            cwd: RwLock::new(initial),
        })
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

    /// Splits a virtual S3 path `/bucket/key/path` into `(bucket, key)`.
    /// When `default_bucket` is configured, paths relative to `/` without the bucket prefix
    /// are resolved inside `default_bucket`.
    fn split_bucket_key(&self, path: &str) -> Option<(String, String)> {
        split_s3_bucket_key(path, self.default_bucket.as_deref())
    }

    /// The path with its bucket. With a default bucket, one object has two paths.
    async fn resolve_object(&self, path: &str) -> String {
        match self.split_bucket_key(&self.resolve(path).await) {
            Some((bucket, key)) if key.is_empty() => format!("/{bucket}"),
            Some((bucket, key)) => format!("/{bucket}/{key}"),
            None => "/".to_string(),
        }
    }

    async fn copy_object(&self, from: &str, to: &str) -> CoreResult<()> {
        let split = |path: &str| {
            // Without a key, the request would create a bucket.
            self.split_bucket_key(path)
                .filter(|(_, key)| !key.is_empty())
                .ok_or_else(|| CoreError::InvalidPath(path.to_string()))
        };
        let (sb, sk) = split(from)?;
        let (db, dk) = split(to)?;
        // Before the copy, whose answer about a wrong region could also concern the source.
        self.locate(&db).await?;
        let request = S3Request {
            headers: vec![("x-amz-copy-source", encode_s3_path(&format!("/{sb}/{sk}")))],
            limit: Some(self.work_limit),
            ..S3Request::new("CopyObject", Method::PUT, &db, &dk)
        };
        let started = Instant::now();
        let copied = match self.send(&request).await {
            Ok(resp) => self.finished(resp, &request).await,
            Err(e) => Err(e),
        };
        match copied {
            Err(SendError::Refused(mut refusal)) if sb != db => {
                let _ = self.locate(&sb).await;
                let (from, to) = (self.place(&sb).region, self.place(&db).region);
                if from != to {
                    refusal.note = format!(
                        ". The server cannot copy from bucket '{sb}' in region {from} to bucket \
                         '{db}' in region {to}"
                    );
                }
                Err((*refusal).into())
            }
            // A lost connection would let the operation start again without a question.
            Err(SendError::Failed(CoreError::ConnectionLost(reason)))
                if started.elapsed() >= self.work_limit =>
            {
                Err(CoreError::Protocol(format!("S3 CopyObject: {reason}")))
            }
            result => result.map(|_| ()).map_err(CoreError::from),
        }
    }

    /// Where requests about a bucket go, as far as it is known.
    fn place(&self, bucket: &str) -> Place {
        let places = self.places.lock().expect("places lock");
        places.get(bucket).or_else(|| places.get("")).unwrap_or(&self.home).clone()
    }

    fn remember(&self, bucket: &str, place: &Place) {
        let mut places = self.places.lock().expect("places lock");
        places.insert(bucket.to_string(), place.clone());
    }

    /// Finds the region of a bucket before a body is sent there: refusing it, the server could
    /// close the connection before its answer is read.
    async fn locate(&self, bucket: &str) -> CoreResult<()> {
        if self.places.lock().expect("places lock").contains_key(bucket) {
            return Ok(());
        }
        let request = S3Request::new("HeadBucket", Method::HEAD, bucket, "");
        if let Err(SendError::Failed(e)) = self.send(&request).await {
            return Err(e);
        }
        // Even if it was refused: the next request tells why, if it is refused as well.
        self.remember(bucket, &self.place(bucket));
        Ok(())
    }

    /// Asks for the region of a bucket after an answer that did not tell it, such as all to `HEAD`.
    async fn ask_region(&self, bucket: &str, place: &Place) -> Option<String> {
        if bucket.is_empty() {
            return None;
        }
        let hash = sha256_hex(b"");
        let header = |resp: &Response| {
            let value = resp.headers().get("x-amz-bucket-region")?;
            value.to_str().ok().map(str::to_string)
        };
        let head = S3Request::new("HeadBucket", Method::HEAD, bucket, "");
        let resp = self.attempt(&head, &hash, place).await.ok()?;
        if let Some(region) = header(&resp) {
            return Some(region);
        }
        let question = S3Request {
            query: "location=".into(),
            ..S3Request::new("GetBucketLocation", Method::GET, bucket, "")
        };
        let resp = self.attempt(&question, &hash, place).await.ok()?;
        if let Some(region) = header(&resp) {
            return Some(region);
        }
        let xml = error_text(resp).await;
        match parse_error_xml(&xml) {
            Some(error) => {
                error.region.or_else(|| region_in_message(&error.message, &place.region))
            }
            None => parse_location_xml(&xml),
        }
    }

    /// Sends a request to the place of its bucket. If the server tells another place, sends it there
    /// again, and remembers the place once it has turned out to be right.
    async fn send(&self, request: &S3Request<'_>) -> Result<Response, SendError> {
        let hash = sha256_hex(&request.body);
        let mut place = self.place(request.bucket);
        let mut moves = 0;
        loop {
            let resp = self.attempt(request, &hash, &place).await?;
            let status = resp.status();
            let (operation, bucket) = (request.operation, request.bucket);
            tracing::debug!(operation, bucket, %status, "The S3 server has answered");
            if status.is_success() {
                self.remember(request.bucket, &place);
                return Ok(resp);
            }
            let mut refusal = Refusal::read(request.operation, resp, &place.region).await;
            let Some(hint) = &mut refusal.hint else {
                if !status.is_server_error() {
                    self.remember(request.bucket, &place);
                }
                return Err(refusal.into());
            };
            // A new bucket is first redirected to its endpoint, and only that one tells the region.
            if moves == 2 {
                return Err(refusal.into());
            }
            let mut next = place.moved(request.bucket, hint);
            if next.is_none() && hint.region.is_none() {
                hint.region = self.ask_region(request.bucket, &place).await;
                next = place.moved(request.bucket, hint);
            }
            let Some(next) = next else {
                return Err(refusal.into());
            };
            tracing::info!(
                bucket = request.bucket,
                region = %next.region,
                endpoint = %next.endpoint,
                "The server told another region or endpoint"
            );
            place = next;
            moves += 1;
        }
    }

    /// Sends a request once. Any answer is a success here.
    async fn attempt(
        &self,
        request: &S3Request<'_>,
        payload_hash: &str,
        place: &Place,
    ) -> CoreResult<Response> {
        let mut req = self.signed_request(request, payload_hash, place);
        let mut limit = self.metadata_timeout;
        let mut watch = BodyWatch::without_body();
        if !request.body.is_empty() {
            limit = self.answer_limit;
            watch = BodyWatch::new();
            let body = SlicedBody {
                rest: request.body.clone(),
                watch: watch.clone(),
            };
            req = req
                .header(reqwest::header::CONTENT_LENGTH, request.body.len())
                .body(reqwest::Body::wrap_stream(body));
        } else if matches!(request.method, Method::PUT | Method::POST) {
            // Without a body the HTTP client leaves the length out, and S3 servers answer such a
            // request with 411 Length Required: folder keys, empty files, new buckets, copies.
            req = req.header(reqwest::header::CONTENT_LENGTH, 0);
        }
        let limit = request.limit.unwrap_or(limit);
        match (send_watched(req, &watch, self.stall_limit, limit).await, &self.make_builder) {
            (Err(e), Some(builder)) => {
                let (url, limit) = (&self.home.endpoint, self.metadata_timeout);
                Err(Box::pin(http_tls::with_fingerprint(e, url, limit, &**builder)).await)
            }
            (result, _) => result,
        }
    }

    fn signed_request(
        &self,
        request: &S3Request<'_>,
        payload_hash: &str,
        place: &Place,
    ) -> reqwest::RequestBuilder {
        let (endpoint_base, host_header, canonical_uri) = resolve_s3_request_target(
            &place.endpoint,
            &place.host_header,
            self.path_style,
            request.bucket,
            request.key,
        );
        let url = if request.query.is_empty() {
            format!("{endpoint_base}{canonical_uri}")
        } else {
            format!("{endpoint_base}{canonical_uri}?{}", request.query)
        };
        let mut req = self.client.request(request.method.clone(), url);
        if request.offset > 0 {
            req = req.header("Range", format!("bytes={}-", request.offset));
        }

        let mut all_extra: Vec<(&str, &str)> = Vec::with_capacity(request.headers.len() + 1);
        all_extra.extend(request.headers.iter().map(|(k, v)| (*k, v.as_str())));
        if let Some(tok) = self.session_token.as_deref().filter(|s| !s.is_empty()) {
            all_extra.push(("x-amz-security-token", tok));
        }

        for &(k, v) in &all_extra {
            req = req.header(k, v);
        }

        if self.access_key.is_empty() {
            return req;
        }
        let signed = sign_v4(&SigV4Params {
            method: request.method.as_str(),
            canonical_uri: &canonical_uri,
            canonical_query: &request.query,
            host: &host_header,
            region: &place.region,
            access_key: &self.access_key,
            secret_key: &self.secret_key,
            payload_hash,
            extra_headers: &all_extra,
            now: Utc::now(),
        });
        req.header("x-amz-date", signed.amz_date)
            .header("x-amz-content-sha256", signed.payload_hash)
            .header("Authorization", signed.authorization)
    }

    /// Waits for the end of CopyObject or CompleteMultipartUpload and returns the answer. They send
    /// the status before they are finished, so a failure can come in the body of a 200 response.
    async fn finished(
        &self,
        resp: Response,
        request: &S3Request<'_>,
    ) -> Result<String, SendError> {
        let status = resp.status();
        let xml = read_text(resp, request.limit.unwrap_or(self.metadata_timeout)).await?;
        match parse_error_xml(&xml) {
            Some(error) => Err(Refusal {
                operation: request.operation,
                status,
                error,
                region: self.place(request.bucket).region,
                hint: None,
                note: String::new(),
            }
            .into()),
            None => Ok(xml),
        }
    }

    async fn list_buckets(&self) -> CoreResult<Vec<RemoteEntry>> {
        let resp = self.send(&S3Request::new("ListBuckets", Method::GET, "", "")).await?;
        let xml = read_text(resp, self.metadata_timeout).await?;
        parse_list_buckets_xml(&xml)
    }

    /// The first keys that start with `prefix`. A refusal is `PermissionDenied`.
    async fn list_prefix(
        &self,
        bucket: &str,
        prefix: &str,
        max_keys: usize,
    ) -> CoreResult<ListObjectsPage> {
        let request = S3Request {
            query: format!(
                "list-type=2&max-keys={max_keys}&prefix={}",
                percent_encode_rfc3986(prefix)
            ),
            ..S3Request::new("ListObjectsV2", Method::GET, bucket, "")
        };
        let resp = match self.send(&request).await {
            Err(SendError::Refused(refusal)) if refusal.status == StatusCode::NOT_FOUND => {
                return Err(CoreError::NotFound(format!("/{bucket}")));
            }
            result => result?,
        };
        let xml = read_text(resp, self.metadata_timeout).await?;
        parse_list_objects_v2_page(&xml, bucket, "")
    }

    /// Looks for an object or a folder. `None` only if there is certainly neither of them.
    async fn find(&self, bucket: &str, key: &str) -> CoreResult<Option<Found>> {
        let refusal = match self.send(&S3Request::new("HeadObject", Method::HEAD, bucket, key)).await {
            Ok(head) => {
                let header = |name: &str| head.headers().get(name).and_then(|v| v.to_str().ok());
                let modified = header("last-modified")
                    .and_then(|s| chrono::DateTime::parse_from_rfc2822(s).ok())
                    .and_then(|dt| {
                        let s = dt.timestamp();
                        (s >= 0).then(|| UNIX_EPOCH + Duration::from_secs(s as u64))
                    });
                return Ok(Some(Found::Object {
                    size: header("content-length").and_then(|s| s.parse().ok()).unwrap_or(0),
                    modified,
                }));
            }
            Err(SendError::Refused(refusal)) => refusal,
            Err(SendError::Failed(e)) => return Err(e),
        };
        let status = refusal.status;

        let folder = format!("{}/", key.trim_end_matches('/'));
        let mut refused = None;
        match status {
            StatusCode::NOT_FOUND => {}
            // Amazon answers so also for a missing object, unless the account may list the whole
            // bucket. Often it may list at least its own part.
            StatusCode::FORBIDDEN => {
                const MAX_KEYS: usize = 2;
                match self.list_prefix(bucket, key, MAX_KEYS).await {
                    Ok(page) => {
                        // Keys are sorted, so this one is the first.
                        let path = format!("/{bucket}/{key}");
                        if let Some(object) = page.entries.iter().find(|e| e.full_path == path) {
                            return Ok(Some(Found::Object {
                                size: object.size,
                                modified: object.modified,
                            }));
                        }
                        if !page.is_truncated && page.raw_keys.len() < MAX_KEYS {
                            let is_folder = page.raw_keys.iter().any(|k| k.starts_with(&folder));
                            return Ok(is_folder.then_some(Found::Folder));
                        }
                    }
                    Err(CoreError::NotFound(_)) => return Ok(None),
                    // The folder itself can be the part that the account may list.
                    Err(e @ CoreError::PermissionDenied(_)) => refused = Some(e),
                    Err(e) => return Err(e),
                }
            }
            _ => {
                if status == StatusCode::BAD_REQUEST {
                    // An answer to HEAD does not tell the reason, such as an expired token.
                    self.list_prefix(bucket, key, 1).await?;
                }
                return Err((*refusal).into());
            }
        }

        match self.list_prefix(bucket, &folder, 1).await {
            Ok(page) if !page.raw_keys.is_empty() => Ok(Some(Found::Folder)),
            Ok(_) | Err(CoreError::NotFound(_)) => refused.map_or(Ok(None), Err),
            // It is known that there is no object, and a folder is not in the way of one.
            Err(CoreError::PermissionDenied(_)) if status == StatusCode::NOT_FOUND => Ok(None),
            Err(e) => Err(e),
        }
    }

    async fn put_object_bytes(&self, bucket: &str, key: &str, data: Vec<u8>) -> CoreResult<()> {
        if !data.is_empty() {
            self.locate(bucket).await?;
        }
        let request = S3Request {
            body: data.into(),
            ..S3Request::new("PutObject", Method::PUT, bucket, key)
        };
        self.send(&request).await?;
        Ok(())
    }

    async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> CoreResult<()> {
        let request = S3Request {
            query: format!("uploadId={}", percent_encode_rfc3986(upload_id)),
            ..S3Request::new("AbortMultipartUpload", Method::DELETE, bucket, key)
        };
        match self.send(&request).await {
            Err(SendError::Refused(refusal)) if refusal.status == StatusCode::NOT_FOUND => Ok(()),
            result => Ok(result.map(|_| ())?),
        }
    }

    async fn version(&self, bucket: &str, key: &str) -> CoreResult<Option<Version>> {
        let resp = match self.send(&S3Request::new("HeadObject", Method::HEAD, bucket, key)).await {
            Err(SendError::Refused(refusal)) if refusal.status == StatusCode::NOT_FOUND => {
                return Ok(None);
            }
            result => result?,
        };
        let header = |name: &str| {
            let value = resp.headers().get(name).and_then(|v| v.to_str().ok());
            value.map(str::to_string)
        };
        Ok(Some(Version {
            size: header("content-length").and_then(|size| size.parse().ok()),
            etag: header("etag"),
            modified: header("last-modified"),
        }))
    }

    /// Whether an object is the uploaded one, and not the one that was there `before`. `None` if
    /// that cannot be told.
    async fn is_stored(
        &self,
        bucket: &str,
        key: &str,
        size: u64,
        before: Option<&Option<Version>>,
    ) -> Option<bool> {
        for delay in [Some(1), Some(2), Some(4), None] {
            match (self.version(bucket, key).await, delay) {
                (Ok(None), _) => return Some(false),
                (Ok(Some(now)), _) if now.size.is_some_and(|now| now != size) => {
                    return Some(false);
                }
                (Ok(Some(now)), _) => {
                    now.size?;
                    return before.map(|before| before.as_ref() != Some(&now));
                }
                // The connection that has lost the answer can need a while to come back.
                (Err(CoreError::ConnectionLost(_)), Some(secs)) => {
                    tokio::time::sleep(Duration::from_secs(secs)).await;
                }
                (Err(_), _) => return None,
            }
        }
        None
    }

    async fn complete_once(&self, request: &S3Request<'_>) -> Result<(), CompletionError> {
        let unknown = |error: CoreError, is_likely| CompletionError::Unknown { error, is_likely };
        let answer = match self.send(request).await {
            Ok(resp) => self.finished(resp, request).await,
            Err(e) => Err(e),
        };
        match answer {
            Ok(xml) if xml.contains("CompleteMultipartUploadResult") => Ok(()),
            Ok(_) => {
                let reason = "S3 CompleteMultipartUpload: the answer of the server is incomplete";
                Err(unknown(CoreError::Protocol(reason.into()), true))
            }
            Err(SendError::Failed(e)) => Err(unknown(e, false)),
            Err(SendError::Refused(refusal)) => {
                let is_temporary = refusal.status.is_server_error()
                    || matches!(
                        refusal.error.code.as_str(),
                        "InternalError" | "ServiceUnavailable" | "SlowDown"
                    )
                    // The upload does not exist any more once it is completed.
                    || refusal.status == StatusCode::NOT_FOUND;
                let error = CoreError::from(*refusal);
                if is_temporary {
                    Err(unknown(error, false))
                } else {
                    Err(CompletionError::Refused(error))
                }
            }
        }
    }

    /// Puts the parts together. The server can need minutes for that, in which the answer can get
    /// lost. Then looks for the object before the upload is repeated or reported as failed.
    async fn complete_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
        etags: &[(u64, String)],
        size: u64,
    ) -> CoreResult<()> {
        let mut complete_xml = String::from("<CompleteMultipartUpload>");
        for (pn, etag) in etags {
            complete_xml.push_str(&format!(
                "<Part><PartNumber>{pn}</PartNumber><ETag>{etag}</ETag></Part>"
            ));
        }
        complete_xml.push_str("</CompleteMultipartUpload>");
        let request = S3Request {
            query: format!("uploadId={}", percent_encode_rfc3986(upload_id)),
            body: complete_xml.into(),
            limit: Some(self.work_limit),
            ..S3Request::new("CompleteMultipartUpload", Method::POST, bucket, key)
        };

        // The previous object can have the same size.
        let before = self.version(bucket, key).await.ok();
        let started = Instant::now();
        let mut earlier = None;
        loop {
            let (error, is_likely) = match self.complete_once(&request).await {
                Ok(()) => return Ok(()),
                Err(CompletionError::Refused(e)) => return Err(e),
                Err(CompletionError::Unknown { error, is_likely }) => (error, is_likely),
            };
            let is_repeated = earlier.is_some();
            let error = match earlier.take() {
                // That the upload does not exist any more says less than that an answer was lost.
                Some(e @ CoreError::ConnectionLost(_)) => e,
                _ => error,
            };
            let is_stored = self.is_stored(bucket, key, size, before.as_ref()).await;
            if is_stored.unwrap_or(is_likely) {
                return Ok(());
            }
            if is_repeated || started.elapsed() >= self.work_limit {
                return Err(match error {
                    CoreError::ConnectionLost(reason) => CoreError::ConnectionLost(format!(
                        "S3 CompleteMultipartUpload: {reason}. {}",
                        match is_stored {
                            Some(_) => "The file has not been stored so far",
                            None => "It is not known whether the file has been stored",
                        }
                    )),
                    other => other,
                });
            }
            // Completing an upload twice does no harm.
            earlier = Some(error);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    /// Sets `upload_id` once there is something to abort after a failure.
    #[allow(clippy::too_many_arguments)]
    async fn multipart_upload<R: AsyncRead + Unpin>(
        &self,
        bucket: &str,
        key: &str,
        first_chunk: Vec<u8>,
        reader: &mut R,
        committed: &AtomicBool,
        total_size: Option<u64>,
        upload_id: &mut Option<String>,
    ) -> CoreResult<()> {
        let init = S3Request {
            query: "uploads=".into(),
            ..S3Request::new("InitiateMultipartUpload", Method::POST, bucket, key)
        };
        let init_resp = self.send(&init).await?;
        let init_xml = read_text(init_resp, self.metadata_timeout).await?;
        let new_id = parse_upload_id_xml(&init_xml)
            .ok_or_else(|| CoreError::Protocol("Missing UploadId in S3 response".into()))?;
        let upload_id: &str = upload_id.insert(new_id);
        let encoded_uid = percent_encode_rfc3986(upload_id);

        let mut etags: Vec<(u64, String)> = Vec::new();
        let mut part_num = 1u64;
        let mut size = 0u64;
        let mut chunk = first_chunk;

        loop {
            if part_num > MAX_PARTS {
                return Err(CoreError::Protocol(
                    "File is too large for S3 or has grown during the upload".into(),
                ));
            }
            size += chunk.len() as u64;
            let part = S3Request {
                query: format!("partNumber={part_num}&uploadId={encoded_uid}"),
                body: chunk.into(),
                ..S3Request::new("UploadPart", Method::PUT, bucket, key)
            };
            let resp = self.send(&part).await?;
            let etag = resp
                .headers()
                .get("ETag")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            etags.push((part_num, etag));
            part_num += 1;

            let part_size = multipart_part_size(part_num, total_size);
            let mut next_buf = Vec::new();
            let mut tmp = vec![0u8; 64 * 1024];
            let mut saw_eof = false;
            while next_buf.len() < part_size {
                // All parts but the last one have to be the same for some servers.
                let want = tmp.len().min(part_size - next_buf.len());
                match reader.read(&mut tmp[..want]).await? {
                    0 => {
                        saw_eof = true;
                        break;
                    }
                    n => next_buf.extend_from_slice(&tmp[..n]),
                }
            }
            if saw_eof && !committed.load(Ordering::Acquire) {
                return Err(CoreError::Cancelled);
            }
            if next_buf.is_empty() {
                break;
            }
            chunk = next_buf;
        }

        if !committed.load(Ordering::Acquire) {
            return Err(CoreError::Cancelled);
        }
        self.complete_multipart_upload(bucket, key, upload_id, &etags, size).await
    }

    /// Reads a file from the other end of its writer and stores it.
    async fn store<R: AsyncRead + Unpin>(
        &self,
        bucket: &str,
        key: &str,
        reader: &mut R,
        committed: &AtomicBool,
        total_size: Option<u64>,
        upload_id: &mut Option<String>,
    ) -> CoreResult<()> {
        let part_size = multipart_part_size(1, total_size);
        let mut first_buf = Vec::new();
        let mut tmp = vec![0u8; 64 * 1024];
        while first_buf.len() < part_size {
            let want = tmp.len().min(part_size - first_buf.len());
            match reader.read(&mut tmp[..want]).await? {
                0 if committed.load(Ordering::Acquire) => {
                    return self.put_object_bytes(bucket, key, first_buf).await;
                }
                // Writer dropped before poll_shutdown: do NOT send PutObject.
                0 => return Err(CoreError::Cancelled),
                n => first_buf.extend_from_slice(&tmp[..n]),
            }
        }
        self.multipart_upload(bucket, key, first_buf, reader, committed, total_size, upload_id)
            .await
    }

    /// The contents of a folder, and the keys and prefixes in it that no path can name.
    async fn read_folder(&self, target: &str) -> CoreResult<(Vec<RemoteEntry>, Vec<String>)> {
        let Some((bucket, key)) = self.split_bucket_key(target) else {
            return Ok((self.list_buckets().await?, Vec::new()));
        };
        let prefix = if key.is_empty() {
            String::new()
        } else {
            format!("{}/", key.trim_end_matches('/'))
        };

        let mut all_entries = Vec::new();
        let mut skipped = Vec::new();
        // A bucket which does not exist is an error, but a prefix which does not exist is not. An empty
        // folder has at least its own key.
        let mut exists = prefix.is_empty();
        let mut continuation_token: Option<String> = None;

        loop {
            let mut params = vec![
                ("delimiter".to_string(), "%2F".to_string()),
                ("list-type".to_string(), "2".to_string()),
            ];
            if !prefix.is_empty() {
                params.push(("prefix".to_string(), percent_encode_rfc3986(&prefix)));
            }
            if let Some(tok) = &continuation_token {
                params.push((
                    "continuation-token".to_string(),
                    percent_encode_rfc3986(tok),
                ));
            }
            params.sort_by(|a, b| a.0.cmp(&b.0));
            let query = params
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&");

            let request = S3Request {
                query,
                ..S3Request::new("ListObjectsV2", Method::GET, &bucket, "")
            };
            let resp = match self.send(&request).await {
                Err(SendError::Refused(refusal)) if refusal.status == StatusCode::NOT_FOUND => {
                    return Err(CoreError::NotFound(target.to_string()));
                }
                result => result?,
            };
            let xml = read_text(resp, self.metadata_timeout).await?;
            let page = parse_list_objects_v2_page(&xml, &bucket, &prefix)?;
            exists |= !page.raw_keys.is_empty();
            all_entries.extend(page.entries);
            skipped.extend(page.skipped);

            if page.is_truncated {
                if let Some(next_tok) = page.next_continuation_token {
                    continuation_token = Some(next_tok);
                    continue;
                }
            }
            break;
        }
        if !exists {
            return Err(CoreError::NotFound(target.to_string()));
        }

        all_entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok((all_entries, skipped))
    }

    /// Deletes everything in a folder that a path can name, and adds the rest of it to `skipped`.
    async fn delete_folder(&self, target: &str, skipped: &mut Vec<String>) -> CoreResult<()> {
        let (entries, unnamed) = self.read_folder(target).await?;
        skipped.extend(unnamed);
        for entry in entries {
            if entry.is_dir() {
                Box::pin(self.delete_folder(&entry.full_path, skipped)).await?;
            } else {
                self.remove_file(&entry.full_path).await?;
            }
        }
        self.delete_folder_key(target).await
    }

    /// Deletes the object that stands for an empty folder.
    async fn delete_folder_key(&self, target: &str) -> CoreResult<()> {
        let (bucket, key) = self
            .split_bucket_key(target)
            .filter(|(_, key)| !key.is_empty())
            .ok_or_else(|| CoreError::InvalidPath(target.to_string()))?;
        let folder_key = format!("{}/", key.trim_end_matches('/'));
        let request = S3Request::new("DeleteObject", Method::DELETE, &bucket, &folder_key);
        match self.send(&request).await {
            Err(SendError::Refused(refusal)) if refusal.status == StatusCode::NOT_FOUND => Ok(()),
            result => Ok(result.map(|_| ())?),
        }
    }

    async fn open_writer(
        &self,
        path: &str,
        total_size: Option<u64>,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let target = self.resolve(path).await;
        let (bucket, key) = self
            .split_bucket_key(&target)
            // Without a key, the request would create a bucket.
            .filter(|(_, key)| !key.is_empty())
            .ok_or_else(|| CoreError::InvalidPath(target.clone()))?;

        let (writer, mut reader) = tokio::io::duplex(256 * 1024);
        let (mut done_tx, done_rx) = tokio::sync::oneshot::channel();
        let committed = Arc::new(AtomicBool::new(false));
        let committed_bg = committed.clone();

        let helper = S3FileSystem {
            client: self.client.clone(),
            make_builder: self.make_builder.clone(),
            home: self.home.clone(),
            places: self.places.clone(),
            access_key: self.access_key.clone(),
            secret_key: self.secret_key.clone(),
            session_token: self.session_token.clone(),
            metadata_timeout: self.metadata_timeout,
            stall_limit: self.stall_limit,
            answer_limit: self.answer_limit,
            work_limit: self.work_limit,
            default_bucket: self.default_bucket.clone(),
            path_style: self.path_style,
            identity: self.identity.clone(),
            cwd: RwLock::new("/".to_string()),
        };

        tokio::spawn(async move {
            let mut upload_id = None;
            let stored = helper.store(
                &bucket,
                &key,
                &mut reader,
                &committed_bg,
                total_size,
                &mut upload_id,
            );
            let res = tokio::select! {
                // The transfer has failed or was cancelled.
                _ = done_tx.closed() => Err(CoreError::Cancelled),
                res = stored => res,
            };
            if let (Err(_), Some(id)) = (&res, upload_id) {
                // The parts that are stored already would stay, and cost money.
                let abort = helper.abort_multipart_upload(&bucket, &key, &id);
                let _ = tokio::time::timeout(ABORT_LIMIT, abort).await;
            }
            let _ = done_tx.send(res);
        });

        Ok(Box::new(UploadWriter::new(writer, committed, done_rx)))
    }
}

#[async_trait]
impl RenameSteps for &S3FileSystem {
    async fn lookup(&mut self, path: &str) -> CoreResult<Option<EntryKind>> {
        let Some((bucket, key)) = self.split_bucket_key(path).filter(|(_, key)| !key.is_empty())
        else {
            return Ok(Some(EntryKind::Directory));
        };
        Ok(self.find(&bucket, &key).await?.map(|found| match found {
            Found::Object { .. } => EntryKind::File,
            Found::Folder => EntryKind::Directory,
        }))
    }

    async fn list_names(&mut self, dir: &str) -> CoreResult<Vec<String>> {
        let entries = self.list_dir(dir).await?;
        Ok(entries.into_iter().map(|e| e.name).collect())
    }

    /// Copying replaces an object only once it is complete.
    async fn relocate(&mut self, from: &str, to: &str, _replace: bool) -> CoreResult<()> {
        self.copy_object(from, to).await?;
        self.remove_file(from).await
    }

    async fn delete(&mut self, path: &str) -> CoreResult<()> {
        self.remove_file(path).await
    }
}

/// The text of an answer. `limit` is for all of it.
async fn read_text(resp: Response, limit: Duration) -> CoreResult<String> {
    match tokio::time::timeout(limit, resp.text()).await {
        Ok(text) => text.map_err(send_error),
        Err(_) => Err(CoreError::ConnectionLost(format!(
            "The answer of the server was not complete within {limit:?}"
        ))),
    }
}

/// Contents of an `<Error>` document.
fn parse_error_xml(xml: &str) -> Option<S3Error> {
    let mut reader = Reader::from_str(xml);
    let mut error: Option<S3Error> = None;
    let mut tag = Vec::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if error.is_none() => {
                if e.local_name().as_ref() != b"Error" {
                    return None;
                }
                error = Some(S3Error::default());
            }
            Ok(Event::Start(e)) => tag = e.local_name().as_ref().to_vec(),
            Ok(Event::End(_)) => tag.clear(),
            Ok(Event::Text(t)) => {
                if let Some(error) = &mut error {
                    let text = t.unescape().unwrap_or_default();
                    match tag.as_slice() {
                        b"Code" => error.code.push_str(&text),
                        b"Message" => error.message.push_str(&text),
                        b"Region" => error.region = Some(text.trim().to_string()),
                        b"Endpoint" => error.endpoint = Some(text.trim().to_string()),
                        _ => {}
                    }
                }
            }
            Ok(Event::Empty(e)) if error.is_none() => {
                if e.local_name().as_ref() != b"Error" {
                    return None;
                }
                error = Some(S3Error::default());
                break;
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
        buf.clear();
    }
    if let Some(error) = error.as_mut().filter(|e| e.code.is_empty() && e.message.is_empty()) {
        error.message = "unknown error".into();
    }
    error
}

/// Where a session is that was opened without a directory.
fn home_directory(default_bucket: Option<&str>) -> String {
    format!("/{}", default_bucket.unwrap_or_default())
}

pub(crate) fn split_s3_bucket_key(
    path: &str,
    default_bucket: Option<&str>,
) -> Option<(String, String)> {
    let trimmed = path.trim_matches('/');
    if let Some(def) = default_bucket
        .map(|b| b.trim().trim_matches('/'))
        .filter(|b| !b.is_empty())
    {
        if trimmed.is_empty() || trimmed == def {
            return Some((def.to_string(), String::new()));
        }
        if let Some(rest) = trimmed.strip_prefix(def).and_then(|r| r.strip_prefix('/')) {
            return Some((def.to_string(), rest.to_string()));
        }
        // Relative path resolved against "/" while default_bucket is active
        return Some((def.to_string(), trimmed.to_string()));
    }

    if trimmed.is_empty() {
        return None;
    }
    match trimmed.split_once('/') {
        Some((bucket, key)) => Some((bucket.to_string(), key.to_string())),
        None => Some((trimmed.to_string(), String::new())),
    }
}

pub(crate) fn resolve_s3_request_target(
    endpoint_base: &str,
    host_header: &str,
    path_style: bool,
    bucket: &str,
    key: &str,
) -> (String, String, String) {
    let is_ip_host = url::Url::parse(endpoint_base)
        .ok()
        .map(|u| matches!(u.host(), Some(url::Host::Ipv4(_) | url::Host::Ipv6(_))))
        .unwrap_or(true);
    let https_dotted_bucket = endpoint_base.starts_with("https://") && bucket.contains('.');

    if path_style || bucket.is_empty() || https_dotted_bucket || is_ip_host {
        let uri = if key.is_empty() {
            encode_s3_path(&format!("/{bucket}"))
        } else {
            encode_s3_path(&format!("/{bucket}/{key}"))
        };
        return (endpoint_base.to_string(), host_header.to_string(), uri);
    }

    if let Ok(parsed) = url::Url::parse(endpoint_base) {
        if let Some(host) = parsed.host_str() {
            let vhost = match parsed.port() {
                Some(p) => format!("{bucket}.{host}:{p}"),
                None => format!("{bucket}.{host}"),
            };
            let endpoint = format!("{}://{vhost}", parsed.scheme());
            let uri = if key.is_empty() {
                "/".to_string()
            } else {
                encode_s3_path(&format!("/{key}"))
            };
            return (endpoint, vhost, uri);
        }
    }

    let uri = if key.is_empty() {
        encode_s3_path(&format!("/{bucket}"))
    } else {
        encode_s3_path(&format!("/{bucket}/{key}"))
    };
    (endpoint_base.to_string(), host_header.to_string(), uri)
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

pub fn parse_list_buckets_xml(xml: &str) -> CoreResult<Vec<RemoteEntry>> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);
    let mut entries = Vec::new();
    let mut in_bucket = false;
    let mut tag = String::new();
    let mut name = String::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let t = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if t == "Bucket" {
                    in_bucket = true;
                    name.clear();
                } else if in_bucket {
                    tag = t;
                }
            }
            Ok(Event::Text(t)) if in_bucket && tag == "Name" => {
                name.push_str(&t.unescape().unwrap_or_default());
            }
            Ok(Event::End(e)) => {
                let t = String::from_utf8_lossy(e.name().as_ref()).to_string();
                if t == "Bucket" && in_bucket {
                    in_bucket = false;
                    if !name.is_empty() {
                        entries.push(RemoteEntry {
                            full_path: format!("/{name}"),
                            name: name.clone(),
                            kind: EntryKind::Directory,
                            size: 0,
                            modified: None,
                            permissions: None,
                            owner: None,
                            group: None,
                            symlink_target: None,
                            time_precision: Default::default(),
                        });
                    }
                }
                tag.clear();
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(CoreError::Protocol(format!("S3 XML error: {e}"))),
            _ => {}
        }
        buf.clear();
    }
    Ok(entries)
}

/// Whether a path can name this part of a key. Others would lead to another object, for example to
/// one outside of the folder.
fn is_addressable(rel: &str) -> bool {
    !rel.is_empty() && !rel.split('/').any(|part| matches!(part, "" | "." | ".."))
}

struct ListObjectsPage {
    entries: Vec<RemoteEntry>,
    /// All keys and prefixes, also those that are not among the entries.
    raw_keys: Vec<String>,
    /// Keys and prefixes that no path can name.
    skipped: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2_page(
    xml: &str,
    bucket: &str,
    prefix: &str,
) -> CoreResult<ListObjectsPage> {
    let mut reader = Reader::from_str(xml);
    // Keep trim_text(false) so <Key> and <Prefix> preserve leading/trailing spaces.
    let mut entries = Vec::new();
    let mut raw_keys = Vec::new();
    let mut skipped = Vec::new();
    let mut in_contents = false;
    let mut in_common_prefix = false;
    let mut tag = String::new();
    let mut key = String::new();
    let mut size: u64 = 0;
    let mut mtime: Option<SystemTime> = None;
    let mut is_truncated_buf = String::new();
    let mut next_token_buf = String::new();
    let mut is_complete = false;
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Empty(e)) => is_complete |= e.name().as_ref() == b"ListBucketResult",
            Ok(Event::Start(e)) => {
                let t = String::from_utf8_lossy(e.name().as_ref()).to_string();
                match t.as_str() {
                    "Contents" => {
                        in_contents = true;
                        key.clear();
                        size = 0;
                        mtime = None;
                    }
                    "CommonPrefixes" => {
                        in_common_prefix = true;
                        key.clear();
                    }
                    "IsTruncated" => {
                        is_truncated_buf.clear();
                        tag = t;
                    }
                    "NextContinuationToken" => {
                        next_token_buf.clear();
                        tag = t;
                    }
                    _ => tag = t,
                }
            }
            Ok(Event::Text(t)) => {
                let text = t.unescape().unwrap_or_default().into_owned();
                if in_contents {
                    match tag.as_str() {
                        "Key" => key.push_str(&text),
                        "Size" => {
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                size = trimmed.parse::<u64>().unwrap_or(0);
                            }
                        }
                        "LastModified" => {
                            if let Ok(dt) = chrono::DateTime::parse_from_rfc3339(text.trim()) {
                                let secs = dt.timestamp();
                                if secs >= 0 {
                                    mtime = Some(UNIX_EPOCH + Duration::from_secs(secs as u64));
                                }
                            }
                        }
                        _ => {}
                    }
                } else if in_common_prefix && tag == "Prefix" {
                    key.push_str(&text);
                } else if tag == "IsTruncated" {
                    is_truncated_buf.push_str(&text);
                } else if tag == "NextContinuationToken" {
                    next_token_buf.push_str(&text);
                }
            }
            Ok(Event::End(e)) => {
                let t = String::from_utf8_lossy(e.name().as_ref()).to_string();
                is_complete |= t == "ListBucketResult";
                if t == "Contents" && in_contents {
                    in_contents = false;
                    raw_keys.push(key.clone());
                    let rel = key.strip_prefix(prefix).unwrap_or(&key);
                    if !rel.is_empty() && !is_addressable(rel.strip_suffix('/').unwrap_or(rel)) {
                        skipped.push(key.clone());
                    } else if !rel.is_empty() && !rel.ends_with('/') {
                        entries.push(RemoteEntry {
                            name: rel.to_string(),
                            full_path: format!("/{bucket}/{key}"),
                            kind: EntryKind::File,
                            size,
                            modified: mtime,
                            permissions: None,
                            owner: None,
                            group: None,
                            symlink_target: None,
                            time_precision: Default::default(),
                        });
                    }
                } else if t == "CommonPrefixes" && in_common_prefix {
                    in_common_prefix = false;
                    raw_keys.push(key.clone());
                    // No more than one: `a//` is a folder without a name in `a/`.
                    let folder = key.strip_suffix('/').unwrap_or(&key);
                    let rel = folder.strip_prefix(prefix).unwrap_or_default();
                    if !is_addressable(rel) {
                        if key != prefix {
                            skipped.push(key.clone());
                        }
                    } else {
                        entries.push(RemoteEntry {
                            name: rel.to_string(),
                            full_path: format!("/{bucket}/{folder}"),
                            kind: EntryKind::Directory,
                            size: 0,
                            modified: None,
                            permissions: None,
                            owner: None,
                            group: None,
                            symlink_target: None,
                            time_precision: Default::default(),
                        });
                    }
                }
                tag.clear();
            }
            Ok(Event::Eof) if !is_complete => {
                // Not a listing, or only a part of one: what is missing in it can exist.
                return Err(CoreError::Protocol("Incomplete S3 listing".into()));
            }
            Ok(Event::Eof) => break,
            Err(e) => return Err(CoreError::Protocol(format!("S3 XML error: {e}"))),
            _ => {}
        }
        buf.clear();
    }

    let is_truncated = is_truncated_buf.trim().eq_ignore_ascii_case("true");
    let next_continuation_token = {
        let tok = next_token_buf.trim();
        if tok.is_empty() {
            None
        } else {
            Some(tok.to_string())
        }
    };

    Ok(ListObjectsPage {
        entries,
        raw_keys,
        skipped,
        is_truncated,
        next_continuation_token,
    })
}

pub fn parse_list_objects_v2_xml(
    xml: &str,
    bucket: &str,
    prefix: &str,
) -> CoreResult<Vec<RemoteEntry>> {
    let mut entries = parse_list_objects_v2_page(xml, bucket, prefix)?.entries;
    entries.sort_by(|a, b| {
        b.is_dir()
            .cmp(&a.is_dir())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    Ok(entries)
}

fn parse_upload_id_xml(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut in_uid = false;
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if e.name().as_ref() == b"UploadId" => in_uid = true,
            Ok(Event::Text(t)) if in_uid => {
                return Some(t.unescape().unwrap_or_default().into_owned());
            }
            Ok(Event::Eof) | Err(_) => return None,
            _ => {}
        }
        buf.clear();
    }
}

#[async_trait]
impl RemoteFileSystem for S3FileSystem {
    fn protocol(&self) -> Protocol {
        Protocol::S3
    }

    fn server_identity(&self) -> String {
        self.identity.clone()
    }

    async fn security_info(&self) -> Option<String> {
        if self.home.endpoint.to_ascii_lowercase().starts_with("https://") {
            Some("HTTPS / TLS (S3)".into())
        } else {
            None
        }
    }

    fn capabilities(&self) -> FsCapabilities {
        FsCapabilities::READ_DIR
            | FsCapabilities::UPLOAD
            | FsCapabilities::DOWNLOAD
            | FsCapabilities::RESUME_DOWNLOAD
            | FsCapabilities::RENAME
            | FsCapabilities::DELETE
            | FsCapabilities::MKDIR
            | FsCapabilities::REMOTE_COPY
            | FsCapabilities::CHECKSUM
            | FsCapabilities::PARALLEL_TRANSFERS
            | FsCapabilities::TAGS
    }

    async fn set_modified(&self, _path: &str, _mtime: SystemTime) -> CoreResult<()> {
        Err(CoreError::UnsupportedCapability(
            "S3 always gives an object the time of its upload".into(),
        ))
    }

    async fn pwd(&self) -> CoreResult<String> {
        Ok(self.cwd.read().await.clone())
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        *self.cwd.write().await = target.clone();
        Ok(target)
    }

    async fn home_dir(&self) -> CoreResult<Option<String>> {
        Ok(Some(home_directory(self.default_bucket.as_deref())))
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = self.resolve(path).await;
        let (entries, skipped) = self.read_folder(&target).await?;
        if let Some(example) = skipped.first() {
            tracing::warn!(
                "{} name(s) in '{target}' cannot be used here and are not listed, such as '{example}'",
                skipped.len()
            );
        }
        Ok(entries)
    }

    async fn stat(&self, path: &str) -> CoreResult<RemoteEntry> {
        let target = self.resolve(path).await;
        let Some((bucket, key)) = self.split_bucket_key(&target) else {
            return Ok(RemoteEntry {
                name: "/".into(),
                full_path: "/".into(),
                kind: EntryKind::Directory,
                size: 0,
                modified: None,
                permissions: None,
                owner: None,
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            });
        };
        if key.is_empty() {
            return Ok(RemoteEntry {
                name: bucket.clone(),
                full_path: format!("/{bucket}"),
                kind: EntryKind::Directory,
                size: 0,
                modified: None,
                permissions: None,
                owner: None,
                group: None,
                symlink_target: None,
                time_precision: Default::default(),
            });
        }
        let trimmed_key = key.trim_end_matches('/');
        let (full_path, kind, size, modified) = match self.find(&bucket, &key).await? {
            Some(Found::Object { size, modified }) => (target, EntryKind::File, size, modified),
            Some(Found::Folder) => {
                (format!("/{bucket}/{trimmed_key}"), EntryKind::Directory, 0, None)
            }
            None => return Err(CoreError::NotFound(target)),
        };
        Ok(RemoteEntry {
            name: trimmed_key.rsplit('/').next().unwrap_or(trimmed_key).to_string(),
            full_path,
            kind,
            size,
            modified,
            permissions: None,
            owner: None,
            group: None,
            symlink_target: None,
            time_precision: Default::default(),
        })
    }

    async fn mkdir(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let Some((bucket, key)) = self.split_bucket_key(&target) else {
            return Ok(());
        };
        if key.is_empty() {
            // Not `send`: that a new bucket does not fit to a region tells nothing about its place.
            let request = S3Request::new("CreateBucket", Method::PUT, &bucket, "");
            let _ = self.attempt(&request, &sha256_hex(b""), &self.place(&bucket)).await;
        } else {
            let dir_key = format!("{}/", key.trim_end_matches('/'));
            self.put_object_bytes(&bucket, &dir_key, Vec::new()).await?;
        }
        Ok(())
    }

    async fn remove_file(&self, path: &str) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let (bucket, key) = self
            .split_bucket_key(&target)
            // Without a key, the request would delete the bucket.
            .filter(|(_, key)| !key.is_empty())
            .ok_or_else(|| CoreError::InvalidPath(target.clone()))?;
        let request = S3Request::new("DeleteObject", Method::DELETE, &bucket, &key);
        match self.send(&request).await {
            Err(SendError::Refused(refusal)) if refusal.status == StatusCode::NOT_FOUND => Ok(()),
            result => Ok(result.map(|_| ())?),
        }
    }

    async fn remove_dir(&self, path: &str, recursive: bool) -> CoreResult<()> {
        let target = self.resolve(path).await;
        let (bucket, key) = self
            .split_bucket_key(&target)
            .ok_or_else(|| CoreError::InvalidPath(target.clone()))?;
        if key.is_empty() {
            return Err(CoreError::InvalidPath(
                "Refusing to delete S3 bucket via remove_dir".into(),
            ));
        }

        if recursive {
            let mut skipped = Vec::new();
            self.delete_folder(&target, &mut skipped).await?;
            return match skipped.first() {
                None => Ok(()),
                Some(example) => Err(CoreError::Protocol(format!(
                    "'{target}' still exists, because it contains {} name(s) that cannot be used \
                     here, such as '{example}'. Everything else in it was deleted",
                    skipped.len()
                ))),
            };
        }

        // Check whether any child objects exist under "{key}/" (excluding the dir marker itself)
        let dir_key = format!("{}/", key.trim_end_matches('/'));
        let request = S3Request {
            query: format!("list-type=2&max-keys=2&prefix={}", percent_encode_rfc3986(&dir_key)),
            ..S3Request::new("ListObjectsV2", Method::GET, &bucket, "")
        };
        match self.send(&request).await {
            Ok(probe) => {
                let xml = read_text(probe, self.metadata_timeout).await?;
                let page = parse_list_objects_v2_page(&xml, &bucket, &dir_key)?;
                let has_child = page.raw_keys.iter().any(|k| k != &dir_key);
                if has_child {
                    return Err(CoreError::Protocol("Directory is not empty".into()));
                }
            }
            Err(SendError::Refused(_)) => {}
            Err(SendError::Failed(e)) => return Err(e),
        }
        self.delete_folder_key(&target).await
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve_object(from).await;
        let dst = self.resolve_object(to).await;
        let mut steps = self;
        refuse_copy_onto_itself(&mut steps, &src, &dst).await?;
        self.copy_object(&src, &dst).await
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let src = self.resolve_object(from).await;
        let dst = self.resolve_object(to).await;
        if src == dst {
            return Ok(());
        }
        let mut steps = self;
        match find_target(&mut steps, &src, &dst, overwrite).await? {
            // Deleting the source after the copy would delete the only object.
            Target::Source => change_case(&mut steps, &src, &dst).await,
            Target::Free | Target::File => steps.relocate(&src, &dst, overwrite).await,
        }
    }

    async fn open_read(
        &self,
        path: &str,
        offset: u64,
    ) -> CoreResult<Box<dyn AsyncRead + Unpin + Send>> {
        let target = self.resolve(path).await;
        let (bucket, key) = self
            .split_bucket_key(&target)
            .ok_or_else(|| CoreError::InvalidPath(target.clone()))?;
        let request = S3Request {
            offset,
            ..S3Request::new("GetObject", Method::GET, &bucket, &key)
        };
        let resp = match self.send(&request).await {
            Err(SendError::Refused(refusal)) if refusal.status == StatusCode::NOT_FOUND => {
                return Err(CoreError::NotFound(target));
            }
            result => result?,
        };
        if offset > 0 && resp.status() != StatusCode::PARTIAL_CONTENT {
            return Err(CoreError::Protocol(format!(
                "S3 server did not honor Range request (expected HTTP 206, got HTTP {})",
                resp.status()
            )));
        }
        let body = DownloadBody::new(resp.bytes_stream(), self.metadata_timeout);
        Ok(Box::new(StreamReader::new(body)))
    }

    async fn open_write(
        &self,
        path: &str,
        _offset: u64,
        _truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        self.open_writer(path, None).await
    }

    async fn open_write_sized(
        &self,
        path: &str,
        _offset: u64,
        _truncate: bool,
        total_size: u64,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        self.open_writer(path, Some(total_size)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, TcpStream};

    /// Server answering each request by `reply(request)`, which returns the status and the body.
    /// Returns the file system and the lines of the requests made so far.
    async fn mock_s3(
        reply: impl Fn(&str) -> (u16, String) + Send + 'static,
    ) -> (S3FileSystem, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let requests = Arc::new(Mutex::new(Vec::new()));
        let log = Arc::clone(&requests);
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut request = Vec::new();
                let mut buf = [0u8; 4096];
                while !request.windows(4).any(|w| w == b"\r\n\r\n") {
                    match sock.read(&mut buf).await {
                        Ok(n) if n > 0 => request.extend_from_slice(&buf[..n]),
                        _ => break,
                    }
                }
                let text = String::from_utf8_lossy(&request);
                let line = text.lines().next().unwrap_or("").to_string();
                let has_length = text.to_ascii_lowercase().contains("\r\ncontent-length:");
                let (status, body) = if line.starts_with('P') && !has_length {
                    (411, String::new())
                } else {
                    reply(&text)
                };
                log.lock().unwrap().push(line);
                let response = format!(
                    "HTTP/1.1 {status} Status\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        let config = SessionConfig {
            protocol: Protocol::S3,
            s3_endpoint: Some(format!("http://127.0.0.1:{port}")),
            auth: AuthMethod::Anonymous,
            ..Default::default()
        };
        (S3FileSystem::connect(&config).await.unwrap(), requests)
    }

    #[tokio::test]
    async fn home_does_not_depend_on_the_initial_directory() {
        for (bucket, home) in [(None, "/"), (Some("photos"), "/photos")] {
            // Connecting sends no request.
            let config = SessionConfig {
                protocol: Protocol::S3,
                s3_endpoint: Some("http://127.0.0.1:9".into()),
                s3_bucket: bucket.map(str::to_string),
                auth: AuthMethod::Anonymous,
                ..Default::default()
            };
            let fs = S3FileSystem::connect(&config).await.unwrap();
            assert_eq!(fs.pwd().await.unwrap(), home);

            let config = SessionConfig {
                initial_remote_dir: Some("/other/dir".into()),
                ..config
            };
            let fs = S3FileSystem::connect(&config).await.unwrap();
            assert_eq!(fs.pwd().await.unwrap(), "/other/dir");
            assert_eq!(fs.home_dir().await.unwrap().as_deref(), Some(home));
        }
    }

    #[tokio::test]
    async fn listing_missing_prefix_is_not_found() {
        let (fs, _) = mock_s3(|line| {
            let keys = if line.contains("prefix=empty%2F") {
                "<Contents><Key>empty/</Key><Size>0</Size></Contents>"
            } else {
                ""
            };
            (200, format!("<ListBucketResult>{keys}</ListBucketResult>"))
        })
        .await;
        assert!(matches!(
            fs.list_dir("/bucket/mistyped").await,
            Err(CoreError::NotFound(_))
        ));
        assert!(fs.list_dir("/bucket/empty").await.unwrap().is_empty());
        assert!(fs.list_dir("/bucket").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn empty_requests_announce_their_length() {
        let (fs, requests) = mock_s3(|_| (200, String::new())).await;
        fs.mkdir("/bucket/folder").await.unwrap();
        let mut file = fs.open_write("/bucket/empty.txt", 0, true).await.unwrap();
        file.shutdown().await.unwrap();
        let requests = requests.lock().unwrap();
        assert!(requests.iter().any(|r| r.starts_with("PUT /bucket/folder/ ")), "{requests:?}");
        assert!(requests.iter().any(|r| r.starts_with("PUT /bucket/empty.txt ")), "{requests:?}");
    }

    #[tokio::test]
    async fn rename_keeps_source_when_copy_fails_in_body() {
        let (fs, requests) = mock_s3(|line| {
            let body = if line.starts_with("PUT") {
                "<?xml version=\"1.0\"?>\n<Error><Code>InternalError</Code><Message>Try again</Message></Error>"
            } else {
                ""
            };
            (200, body.to_string())
        })
        .await;
        let error = fs
            .rename("/bucket/a.txt", "/bucket/b.txt", true)
            .await
            .unwrap_err();
        assert!(error.to_string().contains("InternalError: Try again"));
        let requests = requests.lock().unwrap();
        assert!(requests[0].starts_with("HEAD /bucket/b.txt "), "{requests:?}");
        assert!(requests[1].starts_with("PUT /bucket/b.txt "), "{requests:?}");
        assert_eq!(requests.len(), 2);
    }

    type Objects = Arc<Mutex<BTreeMap<String, String>>>;

    /// Server with the given objects in the bucket `bucket`, which cannot list the folder `broken`.
    async fn mock_objects(keys: &[(&str, &str)], ignores_case: bool) -> (S3FileSystem, Objects) {
        mock_account(keys, ignores_case, "").await
    }

    /// Like [`mock_objects`], for an account that may list only keys that start with `listable`, and
    /// must not read objects whose name ends with `secret`.
    async fn mock_account(
        keys: &[(&str, &str)],
        ignores_case: bool,
        listable: &'static str,
    ) -> (S3FileSystem, Objects) {
        let owned = keys.iter().map(|(key, data)| (key.to_string(), data.to_string()));
        let objects: Objects = Arc::new(Mutex::new(owned.collect()));
        let stored = objects.clone();
        let (fs, _) = mock_s3(move |request| {
            let mut objects = stored.lock().unwrap();
            let find = |objects: &BTreeMap<String, String>, key: &str| {
                let same = |k: &&String| {
                    *k == key || (ignores_case && k.to_lowercase() == key.to_lowercase())
                };
                objects.keys().find(same).cloned()
            };
            let mut words = request.split_whitespace();
            let (method, target) = (words.next().unwrap(), words.next().unwrap());
            let (path, query) = target.split_once('?').unwrap_or((target, ""));
            let key = path.trim_start_matches("/bucket").trim_start_matches('/');
            match method {
                "HEAD" if key.ends_with("secret") => (403, String::new()),
                "HEAD" if find(&objects, key).is_some() => (200, String::new()),
                "HEAD" => (if listable.is_empty() { 404 } else { 403 }, String::new()),
                "GET" if query.contains("prefix=broken%2F") => (500, String::new()),
                "GET" => {
                    let prefix = query.split_once("prefix=").map_or("", |(_, p)| p);
                    let prefix = prefix.replace("%2F", "/");
                    if !prefix.starts_with(listable) {
                        return (403, "<Error><Code>AccessDenied</Code></Error>".into());
                    }
                    let mut keys = query.split('&').filter_map(|p| p.strip_prefix("max-keys="));
                    let max_keys = keys.next().map_or(1000, |max| max.parse().unwrap());
                    let mut found = Vec::new();
                    for key in objects.keys().filter(|k| k.starts_with(&prefix)) {
                        let inside = key[prefix.len()..].split_once('/');
                        let item = match inside.filter(|_| query.contains("delimiter=%2F")) {
                            Some((folder, _)) => format!(
                                "<CommonPrefixes><Prefix>{prefix}{folder}/</Prefix></CommonPrefixes>"
                            ),
                            None => format!("<Contents><Key>{key}</Key><Size>1</Size></Contents>"),
                        };
                        if !found.contains(&item) {
                            found.push(item);
                        }
                    }
                    let is_truncated = found.len() > max_keys;
                    found.truncate(max_keys);
                    let listed = found.concat();
                    let xml = format!(
                        "<ListBucketResult><IsTruncated>{is_truncated}</IsTruncated>{listed}\
                         </ListBucketResult>"
                    );
                    (200, xml)
                }
                "PUT" => {
                    let source = request
                        .lines()
                        .find_map(|line| line.strip_prefix("x-amz-copy-source: /bucket/"));
                    let Some(source) = source.and_then(|source| find(&objects, source)) else {
                        return (404, String::new());
                    };
                    let data = objects[&source].clone();
                    let name = find(&objects, key).unwrap_or(key.to_string());
                    objects.insert(name, data);
                    (200, String::new())
                }
                "DELETE" => {
                    if let Some(name) = find(&objects, key) {
                        objects.remove(&name);
                    }
                    (204, String::new())
                }
                _ => (405, String::new()),
            }
        })
        .await;
        (fs, objects)
    }

    fn objects(items: &[(&str, &str)]) -> BTreeMap<String, String> {
        items.iter().map(|(key, data)| (key.to_string(), data.to_string())).collect()
    }

    #[tokio::test]
    async fn rename_never_replaces_anything_unless_asked() {
        let before = [("a", "new"), ("b", "old"), ("dir/inside", "precious")];
        let (fs, stored) = mock_objects(&before, false).await;
        for (to, overwrite) in [("b", false), ("dir", false), ("dir", true)] {
            let refused = fs.rename("/bucket/a", &format!("/bucket/{to}"), overwrite).await;
            assert!(matches!(refused, Err(CoreError::AlreadyExists(_))), "{refused:?}");
        }
        // It is not known whether there is a folder; and a bucket is not an object.
        for to in ["/bucket/broken", "/other"] {
            for overwrite in [true, false] {
                assert!(fs.rename("/bucket/a", to, overwrite).await.is_err());
            }
        }
        assert!(fs.copy_remote("/bucket/a", "/other").await.is_err());
        assert_eq!(*stored.lock().unwrap(), objects(&before));

        fs.rename("/bucket/a", "/bucket/b", true).await.unwrap();
        let after = [("b", "new"), ("dir/inside", "precious")];
        assert_eq!(*stored.lock().unwrap(), objects(&after));
    }

    #[tokio::test]
    async fn account_limited_to_a_prefix_can_tell_what_is_missing() {
        let before = [
            ("home/a", "new"),
            ("home/a-1", ""),
            ("home/a/inside", ""),
            // These come before the contents of the folder.
            ("home/b-1", ""),
            ("home/b-2", ""),
            ("home/b/inside", ""),
            ("home/c/inside", ""),
            ("home/d-1", ""),
            ("home/d-2", ""),
            ("home/secret", "old"),
            ("other", ""),
        ];
        let (fs, stored) = mock_account(&before, false, "home/").await;
        for (path, kind) in [
            ("/bucket/home/a", EntryKind::File),
            ("/bucket/home/b", EntryKind::Directory),
            ("/bucket/home/c", EntryKind::Directory),
            ("/bucket/home/secret", EntryKind::File),
            ("/bucket/home", EntryKind::Directory),
        ] {
            assert_eq!(fs.stat(path).await.unwrap().kind, kind, "{path}");
        }
        assert_eq!(fs.stat("/bucket/home/secret").await.unwrap().size, 1);
        for path in ["/bucket/home/d", "/bucket/home/new", "/bucket/home/new/file"] {
            let missing = fs.stat(path).await;
            assert!(matches!(missing, Err(CoreError::NotFound(_))), "{path}: {missing:?}");
        }
        // The listing is refused as well.
        let unknown = fs.stat("/bucket/elsewhere").await;
        assert!(matches!(unknown, Err(CoreError::PermissionDenied(_))), "{unknown:?}");

        for (to, overwrite) in [
            ("home/secret", false),
            ("home/b", true),
            ("elsewhere", true),
            ("elsewhere", false),
        ] {
            let refused = fs.rename("/bucket/home/a", &format!("/bucket/{to}"), overwrite).await;
            assert!(refused.is_err(), "{to}");
        }
        assert_eq!(*stored.lock().unwrap(), objects(&before));
        fs.rename("/bucket/home/a", "/bucket/home/new", false).await.unwrap();
        assert_eq!(stored.lock().unwrap()["home/new"], "new");
    }

    #[tokio::test]
    async fn failed_lookup_is_not_a_missing_object() {
        let cut_off = "<ListBucketResult><IsTruncated>false</IsTruncated>";
        for (head, status, body) in [
            (404, 500, ""),
            (404, 503, ""),
            (404, 200, "<html><body>Please log in</body></html>"),
            (404, 200, cut_off),
            (403, 200, cut_off),
            (403, 403, "<Error><Code>AccessDenied</Code></Error>"),
            (403, 500, ""),
            (500, 200, "<ListBucketResult/>"),
        ] {
            let (fs, _) = mock_s3(move |request| {
                if request.starts_with("HEAD") {
                    (head, String::new())
                } else {
                    (status, body.to_string())
                }
            })
            .await;
            for path in ["/bucket/key", "/bucket/dir/key"] {
                let failure = fs.stat(path).await.expect_err("not known");
                let is_missing = matches!(failure, CoreError::NotFound(_));
                assert!(!is_missing, "{head} {status} {body}: {failure}");
            }
        }

        // The object is missing for certain, even if folders cannot be looked for.
        let (fs, _) = mock_s3(|request| {
            (if request.starts_with("HEAD") { 404 } else { 403 }, String::new())
        })
        .await;
        assert!(matches!(fs.stat("/bucket/key").await, Err(CoreError::NotFound(_))));
    }

    fn names(entries: &[RemoteEntry]) -> Vec<&str> {
        entries.iter().map(|entry| entry.name.as_str()).collect()
    }

    #[tokio::test]
    async fn double_slash_is_not_the_folder_itself() {
        let keys = [("a/", ""), ("a/f", ""), ("a//x", ""), ("a/b/", ""), ("a/b/g", "")];
        let (fs, _) = mock_objects(&keys, false).await;
        let listed = fs.list_dir("/bucket/a").await.unwrap();
        assert_eq!(names(&listed), ["b", "f"]);
        assert_eq!(listed[0].full_path, "/bucket/a/b");
        assert_eq!(names(&fs.list_dir("/bucket").await.unwrap()), ["a"]);
    }

    #[test]
    fn keys_that_paths_cannot_name_are_left_out() {
        let prefixes = ["/", "a//", "a/./", "a/../", "a/b/", "a/"]
            .map(|key| format!("<CommonPrefixes><Prefix>{key}</Prefix></CommonPrefixes>"));
        let keys = ["a/", "a/..", "a/.hidden", "a/c", "a/c..d"]
            .map(|key| format!("<Contents><Key>{key}</Key></Contents>"));
        let xml = format!(
            "<ListBucketResult>{}{}</ListBucketResult>",
            prefixes.concat(),
            keys.concat()
        );
        let page = parse_list_objects_v2_page(&xml, "bucket", "a/").unwrap();
        assert_eq!(names(&page.entries), ["b", ".hidden", "c", "c..d"]);
        assert_eq!(page.raw_keys.len(), prefixes.len() + keys.len());
        assert_eq!(page.skipped, ["/", "a//", "a/./", "a/../", "a/.."]);

        // Without a delimiter, the names go through several folders.
        let xml = "<ListBucketResult><Contents><Key>a/b/c</Key></Contents>\
                   <Contents><Key>a//c</Key></Contents><Contents><Key>a/</Key></Contents>\
                   </ListBucketResult>";
        let page = parse_list_objects_v2_page(xml, "bucket", "").unwrap();
        assert_eq!(names(&page.entries), ["a/b/c"]);
        assert_eq!(page.skipped, ["a//c"]);
    }

    #[tokio::test]
    async fn folder_with_only_hidden_keys_exists() {
        let (fs, _) = mock_objects(&[("a//x", "")], false).await;
        assert!(fs.list_dir("/bucket/a").await.unwrap().is_empty());
        let refused = fs.remove_dir("/bucket/a", false).await.unwrap_err();
        assert!(refused.to_string().contains("not empty"), "{refused}");
        let missing = fs.list_dir("/bucket/b").await;
        assert!(matches!(missing, Err(CoreError::NotFound(_))), "{missing:?}");
    }

    #[tokio::test]
    async fn deleting_a_folder_ends_and_stays_inside() {
        let before = [
            ("x/0dir/keep", ""),
            ("x/a/", ""),
            ("x/a/../b", ""),
            ("x/a//c", ""),
            ("x/a/f", ""),
            ("x/a/sub/", ""),
            ("x/a/sub/g", ""),
        ];
        let (fs, stored) = mock_objects(&before, false).await;
        let deleted = fs.remove_dir("/bucket/x/a", true);
        let deleted = tokio::time::timeout(Duration::from_secs(20), deleted).await.expect("hangs");
        let error = deleted.unwrap_err();
        assert!(matches!(error, CoreError::Protocol(_)), "{error:?}");
        assert!(error.to_string().contains("2 name(s)"), "{error}");
        assert!(error.to_string().contains("'x/a/../'"), "{error}");
        let after = [("x/0dir/keep", ""), ("x/a/../b", ""), ("x/a//c", "")];
        assert_eq!(*stored.lock().unwrap(), objects(&after));

        fs.remove_dir("/bucket/x/0dir", true).await.unwrap();
        assert_eq!(*stored.lock().unwrap(), objects(&after[1..]));
    }

    #[tokio::test]
    async fn bucket_is_never_deleted_as_a_file() {
        let (mut fs, requests) = mock_s3(|_| (204, String::new())).await;
        for (path, default_bucket) in [("/bucket", None), ("/", Some("bucket")), ("/", None)] {
            fs.default_bucket = default_bucket.map(str::to_string);
            let refused = fs.remove_file(path).await;
            assert!(matches!(refused, Err(CoreError::InvalidPath(_))), "{refused:?}");
        }
        assert!(requests.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn modification_time_is_not_said_to_be_set() {
        let (fs, _) = mock_objects(&[("a", "")], false).await;
        let refused = fs.set_modified("/bucket/a", UNIX_EPOCH).await;
        assert!(matches!(refused, Err(CoreError::UnsupportedCapability(_))), "{refused:?}");
        assert!(!fs.capabilities().contains(FsCapabilities::PRESERVE_TIMESTAMP));
    }

    #[test]
    fn missing_aws_profile_is_not_an_anonymous_login() {
        let config = |access_key: &str, profile: Option<&str>| SessionConfig {
            auth: AuthMethod::AwsCredentials {
                access_key: access_key.into(),
                secret_key: access_key.into(),
                session_token: None,
            },
            aws_profile: profile.map(str::to_string),
            ..Default::default()
        };
        for (profile, named) in [
            ("work", "'work'"),
            ("env", "environment"),
            ("ENV", "environment"),
            (" ", "environment"),
        ] {
            let missing = login_of(&config("", Some(profile)), |_| None);
            let Err(CoreError::AuthFailed(reason)) = missing else {
                panic!("{profile}: {missing:?}");
            };
            assert!(reason.contains(named), "{reason}");
        }

        let found = |profile: Option<&str>| {
            assert_eq!(profile, Some("work"));
            Some(("key".into(), "secret".into(), Some(String::new()), Some("eu-west-1".into())))
        };
        let login = login_of(&config("", Some("work")), found).unwrap();
        assert_eq!(login, ("key".into(), "secret".into(), None, Some("eu-west-1".into())));

        // The profile is not even looked at if there are keys, or if it is not to be used.
        for (key, profile) in [("typed", Some("work")), ("typed", None), ("", None)] {
            let login = login_of(&config(key, profile), |_| panic!("looked up")).unwrap();
            assert_eq!(login, (key.into(), key.into(), None, None));
        }
    }

    #[tokio::test]
    async fn case_change_never_deletes_the_object() {
        for overwrite in [true, false] {
            let (fs, stored) = mock_objects(&[("readme", "important")], true).await;
            fs.rename("/bucket/readme", "/bucket/README", overwrite).await.unwrap();
            assert_eq!(*stored.lock().unwrap(), objects(&[("README", "important")]));
            let refused = fs.copy_remote("/bucket/README", "/bucket/readme").await;
            assert!(matches!(refused, Err(CoreError::InvalidPath(_))), "{refused:?}");

            // Amazon tells the case apart.
            let both = [("a", "new"), ("A", "old")];
            let (fs, stored) = mock_objects(&both, false).await;
            let renamed = fs.rename("/bucket/a", "/bucket/A", overwrite).await;
            assert_eq!(renamed.is_ok(), overwrite, "{renamed:?}");
            let expected = if overwrite { objects(&[("A", "new")]) } else { objects(&both) };
            assert_eq!(*stored.lock().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn object_is_not_moved_onto_itself_by_its_other_path() {
        let (mut fs, stored) = mock_objects(&[("a", "important")], false).await;
        fs.default_bucket = Some("bucket".into());
        fs.rename("/a", "/bucket/a", true).await.unwrap();
        assert!(fs.copy_remote("/a", "/bucket/a").await.is_err());
        assert_eq!(*stored.lock().unwrap(), objects(&[("a", "important")]));
    }

    /// A request as the server has got it.
    struct Got {
        method: String,
        target: String,
        head: String,
        body: Vec<u8>,
    }

    impl Got {
        fn header(&self, name: &str) -> &str {
            let mut fields = self.head.lines().filter_map(|line| line.split_once(':'));
            fields.find(|(n, _)| n.eq_ignore_ascii_case(name)).map_or("", |(_, value)| value.trim())
        }

        /// For which the request is signed.
        fn region(&self) -> &str {
            self.header("authorization").split('/').nth(2).unwrap_or("")
        }

        /// For the log of the server.
        fn summary(&self) -> String {
            format!("{} {} {} {}", self.method, self.target, self.region(), self.body.len())
        }
    }

    /// Reads a request; `None` if the connection is closed before its end.
    async fn read_request(sock: &mut TcpStream) -> Option<Got> {
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(sock.read_u8().await.ok()?);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let mut words = head.split_whitespace().map(str::to_string);
        let (method, target) = (words.next()?, words.next()?);
        let mut got = Got { method, target, head, body: Vec::new() };
        got.body = vec![0; got.header("content-length").parse().unwrap_or(0)];
        sock.read_exact(&mut got.body).await.ok()?;
        Some(got)
    }

    type Log = Arc<Mutex<Vec<String>>>;
    /// Status, headers and body; `None` closes the connection without an answer.
    type Reply = Option<(u16, String, String)>;

    fn reply(status: u16, body: impl Into<String>) -> Reply {
        Some((status, String::new(), body.into()))
    }

    /// Server that reads whole requests. The file system logs in, and its time limits are short.
    async fn serve(
        endpoint: &str,
        mut answer: impl FnMut(&Got) -> Reply + Send + 'static,
    ) -> (S3FileSystem, Log) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = Log::default();
        let requests = log.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let Some(got) = read_request(&mut sock).await else {
                    continue;
                };
                requests.lock().unwrap().push(got.summary());
                let Some((status, headers, body)) = answer(&got) else {
                    continue;
                };
                let length = if headers.contains("Content-Length") {
                    String::new()
                } else {
                    format!("Content-Length: {}\r\n", body.len())
                };
                let response = format!(
                    "HTTP/1.1 {status} Status\r\n{headers}{length}Connection: close\r\n\r\n{body}"
                );
                let _ = sock.write_all(response.as_bytes()).await;
            }
        });
        (connect(&format!("{endpoint}:{port}")).await, log)
    }

    async fn connect(endpoint: &str) -> S3FileSystem {
        let config = SessionConfig {
            protocol: Protocol::S3,
            s3_endpoint: Some(endpoint.into()),
            auth: AuthMethod::AwsCredentials {
                access_key: "AKEXAMPLE".into(),
                secret_key: "secret".into(),
                session_token: None,
            },
            ..Default::default()
        };
        let mut fs = S3FileSystem::connect(&config).await.unwrap();
        // No name in these tests may lead to a real server.
        fs.client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .dns_resolver(Loopback)
            .build()
            .unwrap();
        fs.metadata_timeout = Duration::from_secs(3);
        fs.stall_limit = Duration::from_millis(1200);
        fs.answer_limit = Duration::from_secs(3);
        fs.work_limit = Duration::from_secs(3);
        fs
    }

    struct Loopback;

    impl reqwest::dns::Resolve for Loopback {
        fn resolve(&self, _name: reqwest::dns::Name) -> reqwest::dns::Resolving {
            let address = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
            let addresses: reqwest::dns::Addrs = Box::new(std::iter::once(address));
            Box::pin(std::future::ready(Ok(addresses)))
        }
    }

    async fn upload(fs: &S3FileSystem, path: &str, size: usize) -> std::io::Result<()> {
        let mut file = fs.open_write(path, 0, true).await.unwrap();
        file.write_all(&vec![7u8; size]).await?;
        file.shutdown().await
    }

    fn malformed(region: &str) -> String {
        format!(
            "<Error><Code>AuthorizationHeaderMalformed</Code><Message>The region is wrong</Message>\
             <Region>{region}</Region></Error>"
        )
    }

    #[tokio::test]
    async fn region_of_a_bucket_is_found_and_remembered() {
        // How a server tells the region, and what it answers to a question for it.
        for (status, header, location) in [
            (301, "x-amz-bucket-region: eu-west-1\r\n", false),
            (301, "", true),
            (400, "x-amz-bucket-region: eu-west-1\r\n", false),
            (400, "", false),
            (307, "Location: http://evil.example/\r\nx-amz-bucket-region: eu-west-1\r\n", false),
        ] {
            let (fs, log) = serve("http://127.0.0.1", move |got| {
                if got.target.contains("location=") && location {
                    return reply(200, "<LocationConstraint>EU</LocationConstraint>");
                }
                if got.region() != "eu-west-1" {
                    let body = match (got.method.as_str(), status, header) {
                        // An answer to HEAD never has a body.
                        ("HEAD", ..) => String::new(),
                        (_, 400, _) => malformed("eu-west-1"),
                        _ => "<Error><Code>PermanentRedirect</Code></Error>".into(),
                    };
                    return Some((status, header.into(), body));
                }
                match got.method.as_str() {
                    "GET" if got.target.contains("list-type=2") => {
                        let key = "<Contents><Key>a</Key><Size>5</Size></Contents>";
                        reply(200, format!("<ListBucketResult>{key}</ListBucketResult>"))
                    }
                    "GET" => reply(200, "hello"),
                    _ => reply(200, ""),
                }
            })
            .await;
            let context = format!("{status} {header}");

            // An upload does not send its body in vain.
            upload(&fs, "/new/file", 100).await.expect(&context);
            let sent = log.lock().unwrap().split_off(0);
            let puts: Vec<_> = sent.iter().filter(|line| line.starts_with("PUT")).collect();
            assert_eq!(puts, ["PUT /new/file eu-west-1 100"], "{context}: {sent:?}");

            assert_eq!(fs.stat("/head/a").await.expect(&context).kind, EntryKind::File);
            assert_eq!(fs.list_dir("/list").await.expect(&context).len(), 1);
            let mut text = String::new();
            let mut file = fs.open_read("/read/a", 0).await.expect(&context);
            file.read_to_string(&mut text).await.unwrap();
            assert_eq!(text, "hello");
            fs.remove_file("/delete/a").await.expect(&context);
            fs.copy_remote("/copy/a", "/copy/b").await.expect(&context);

            // From now on, no request is sent in vain.
            log.lock().unwrap().clear();
            for bucket in ["new", "head", "list", "read", "delete", "copy"] {
                fs.stat(&format!("/{bucket}/a")).await.unwrap();
            }
            let sent = log.lock().unwrap().clone();
            assert_eq!(sent.len(), 6, "{context}: {sent:?}");
            assert!(sent.iter().all(|line| line.contains(" eu-west-1 ")), "{sent:?}");
        }
    }

    #[tokio::test]
    async fn bucket_is_followed_to_its_endpoint_only_within_amazon() {
        for path_style in [true, false] {
            let hosts = Log::default();
            let seen = hosts.clone();
            let (mut fs, _) = serve("http://s3.us-east-1.amazonaws.com", move |got| {
                let host = got.header("host").split(':').next().unwrap().to_string();
                let bucket = if path_style { got.target[1..].split(['/', '?']).next() } else {
                    host.split('.').next()
                };
                let bucket = bucket.unwrap().to_string();
                seen.lock().unwrap().push(host.clone());
                if host.ends_with("s3.eu-west-1.amazonaws.com") && got.region() == "eu-west-1" {
                    return reply(200, "<ListBucketResult/>");
                }
                let endpoint = match bucket.as_str() {
                    "evil" => "evil.example".to_string(),
                    _ => format!("{bucket}.s3.eu-west-1.amazonaws.com"),
                };
                let body = format!(
                    "<Error><Code>PermanentRedirect</Code><Message>Elsewhere</Message>\
                     <Endpoint>{endpoint}</Endpoint></Error>"
                );
                Some((301, format!("Location: http://{endpoint}/\r\n"), body))
            })
            .await;
            fs.path_style = path_style;

            assert!(fs.list_dir("/bucket").await.unwrap().is_empty());
            let prefix = if path_style { "" } else { "bucket." };
            let expected = ["us-east-1", "eu-west-1"]
                .map(|region| format!("{prefix}s3.{region}.amazonaws.com"));
            assert_eq!(hosts.lock().unwrap().split_off(0), expected);

            let refused = fs.list_dir("/evil").await.unwrap_err().to_string();
            for text in ["301", "PermanentRedirect", "us-east-1", "evil.example"] {
                assert!(refused.contains(text), "{refused}");
            }
            let hosts = hosts.lock().unwrap().clone();
            assert!(hosts.iter().all(|host| host.ends_with(".amazonaws.com")), "{hosts:?}");
        }
    }

    #[tokio::test]
    async fn copy_between_regions_goes_to_the_target_or_tells_why_not() {
        for is_possible in [true, false] {
            let (fs, log) = serve("http://127.0.0.1", move |got| {
                let region = if got.target.starts_with("/west") { "us-west-2" } else { "eu-west-1" };
                if got.region() != region {
                    let header = format!("x-amz-bucket-region: {region}\r\n");
                    return Some((400, header, String::new()));
                }
                if got.method == "PUT" && !is_possible {
                    return reply(403, "<Error><Code>AccessDenied</Code></Error>");
                }
                reply(200, "")
            })
            .await;
            let copied = fs.copy_remote("/west/a", "/east/a").await;
            let requests = log.lock().unwrap().clone();
            assert!(requests.contains(&"PUT /east/a eu-west-1 0".to_string()), "{requests:?}");
            assert_eq!(copied.is_ok(), is_possible, "{copied:?}");
            if let Err(e) = copied {
                assert!(matches!(e, CoreError::PermissionDenied(_)), "{e}");
                let text = e.to_string();
                assert!(text.contains("us-west-2") && text.contains("eu-west-1"), "{text}");
            }
        }
    }

    #[tokio::test]
    async fn refused_account_is_not_a_forbidden_object() {
        for (status, code, is_login) in [
            (403, "InvalidAccessKeyId", true),
            (403, "SignatureDoesNotMatch", true),
            (400, "ExpiredToken", true),
            (403, "AccessDenied", false),
        ] {
            let (fs, _) = serve("http://127.0.0.1", move |got| {
                if got.method == "HEAD" {
                    return reply(status, "");
                }
                reply(status, format!("<Error><Code>{code}</Code></Error>"))
            })
            .await;
            for failure in [
                fs.list_dir("/").await.err(),
                fs.list_dir("/bucket").await.err(),
                fs.stat("/bucket/a").await.err(),
                fs.open_read("/bucket/a", 0).await.err(),
                fs.remove_file("/bucket/a").await.err(),
            ] {
                let text = failure.as_ref().unwrap().to_string();
                assert!(text.contains(code) && text.contains("us-east-1"), "{text}");
                let is_expected = match failure {
                    Some(CoreError::AuthFailed(_)) => is_login,
                    Some(CoreError::PermissionDenied(_)) => !is_login,
                    _ => false,
                };
                assert!(is_expected, "{code}: {text}");
            }
            let error = upload(&fs, "/bucket/a", 10).await.unwrap_err();
            assert_eq!(error.kind(), ErrorKind::PermissionDenied, "{error}");
        }
    }

    const PART: usize = MIN_PART_SIZE as usize;

    /// Server for one multipart upload of two parts. `complete` answers the attempts to complete it,
    /// counted from 1, and tells whether the object is stored now.
    async fn serve_multipart(
        old_size: Option<usize>,
        complete: impl Fn(usize) -> (Reply, bool) + Send + 'static,
    ) -> (S3FileSystem, Log) {
        let mut attempts = 0;
        let mut stored = old_size.map(|size| (size, "old"));
        serve("http://127.0.0.1", move |got| match got.method.as_str() {
            "HEAD" => match stored {
                Some((size, etag)) => {
                    let headers = format!("ETag: \"{etag}\"\r\nContent-Length: {size}\r\n");
                    Some((200, headers, String::new()))
                }
                None => reply(404, ""),
            },
            "POST" if got.target.contains("uploads=") => {
                reply(200, "<R><UploadId>id</UploadId></R>")
            }
            "PUT" => Some((200, "ETag: \"part\"\r\n".into(), String::new())),
            "POST" => {
                attempts += 1;
                let (answer, is_stored) = complete(attempts);
                if is_stored {
                    stored = Some((PART + 9, "new"));
                }
                answer
            }
            _ => reply(204, ""),
        })
        .await
    }

    fn count(log: &Log, method: &str, target: &str) -> usize {
        let log = log.lock().unwrap();
        log.iter().filter(|line| line.starts_with(method) && line.contains(target)).count()
    }

    #[tokio::test]
    async fn lost_answer_of_the_completion_is_checked() {
        const DONE: &str = "<CompleteMultipartUploadResult/>";
        // It was completed, although the connection broke, or a proxy did not wait.
        for is_closed in [true, false] {
            let (fs, log) = serve_multipart(None, move |_| {
                (if is_closed { None } else { reply(504, "") }, true)
            })
            .await;
            upload(&fs, "/bucket/a", PART + 9).await.unwrap();
            assert_eq!(count(&log, "POST", "uploadId="), 1);
            assert_eq!(count(&log, "DELETE", ""), 0);
        }

        // It was not completed. The object of before is not taken for the new one.
        let (fs, log) = serve_multipart(Some(PART + 9), |attempt| match attempt {
            1 => (None, false),
            _ => (reply(200, DONE), true),
        })
        .await;
        upload(&fs, "/bucket/a", PART + 9).await.unwrap();
        assert_eq!(count(&log, "POST", "uploadId="), 2);

        let (fs, log) = serve_multipart(Some(PART + 9), |_| (None, false)).await;
        let error = upload(&fs, "/bucket/a", PART + 9).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionAborted, "{error}");
        assert_eq!(count(&log, "POST", "uploadId="), 2);
        assert_eq!(count(&log, "DELETE", "uploadId=id"), 1);
    }

    #[tokio::test]
    async fn completion_that_fails_after_a_good_status_is_a_failure() {
        let (fs, log) = serve_multipart(None, |_| {
            // Amazon sends white space while it works.
            let xml = "<?xml version=\"1.0\"?>\n    \n<Error><Code>InvalidPart</Code></Error>";
            (reply(200, xml), false)
        })
        .await;
        let error = upload(&fs, "/bucket/a", PART + 9).await.unwrap_err();
        assert!(error.to_string().contains("InvalidPart"), "{error}");
        assert_eq!(error.kind(), ErrorKind::Other);
        assert_eq!(count(&log, "POST", "uploadId="), 1);
        assert_eq!(count(&log, "DELETE", "uploadId=id"), 1);
    }

    /// Server that reads the bodies of uploads slowly, or not at all.
    async fn serve_slowly(is_silent: bool) -> S3FileSystem {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut head = Vec::new();
                    while !head.ends_with(b"\r\n\r\n") {
                        let Ok(byte) = sock.read_u8().await else {
                            return;
                        };
                        head.push(byte);
                    }
                    let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
                    if is_silent && head.starts_with("put") {
                        tokio::time::sleep(Duration::from_secs(60)).await;
                    }
                    let length = head.split_once("content-length:").map_or(0, |(_, rest)| {
                        rest.lines().next().unwrap().trim().parse::<usize>().unwrap()
                    });
                    let mut body = vec![0; length];
                    for piece in body.chunks_mut(256 * 1024) {
                        tokio::time::sleep(Duration::from_millis(150)).await;
                        if sock.read_exact(piece).await.is_err() {
                            return;
                        }
                    }
                    let _ = sock
                        .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                });
            }
        });
        connect(&format!("http://127.0.0.1:{port}")).await
    }

    #[tokio::test]
    async fn slow_upload_is_not_cut_but_a_silent_server_is() {
        let size = PART - 1;
        let fs = serve_slowly(false).await;
        let started = Instant::now();
        upload(&fs, "/bucket/a", size).await.unwrap();
        assert!(started.elapsed() > 2 * fs.stall_limit);

        // The buffers of the network may take in all of it, then the time to answer depends on the
        // size.
        let fs = serve_slowly(true).await;
        let started = Instant::now();
        let error = upload(&fs, "/bucket/a", 2 * 1024 * 1024).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::ConnectionAborted, "{error}");
        assert!(started.elapsed() < Duration::from_secs(30));
    }

    #[tokio::test]
    async fn cancelled_upload_stops_waiting_and_is_aborted() {
        let (fs, log) = serve("http://127.0.0.1", |got| match got.method.as_str() {
            "POST" => reply(200, "<R><UploadId>id</UploadId></R>"),
            _ => reply(200, ""),
        })
        .await;
        let mut file = fs.open_write("/bucket/a", 0, true).await.unwrap();
        file.write_all(&vec![7u8; PART + 9]).await.unwrap();
        while count(&log, "PUT", "partNumber=1") == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(file);
        let aborted = async {
            while count(&log, "DELETE", "uploadId=id") == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(3), aborted).await.expect("not aborted");
        assert_eq!(count(&log, "PUT", "partNumber=2"), 0);
    }

    #[test]
    fn recognizes_error_bodies() {
        assert_eq!(parse_error_xml(""), None);
        assert_eq!(
            parse_error_xml("<CopyObjectResult><ETag>x</ETag></CopyObjectResult>"),
            None
        );
        assert!(parse_error_xml("  \n<Error><Code>SlowDown</Code></Error>").is_some());
        assert!(parse_error_xml("<Error><Code>Trunc").is_some());
    }

    #[test]
    fn part_size_grows_with_file_size() {
        const TIB: u64 = 1024 * 1024 * MIB;
        assert_eq!(multipart_part_size(1, Some(10 * MIB)) as u64, MIN_PART_SIZE);
        for total in [50_000 * MIB, 50_000 * MIB + 1, 300_000 * MIB + 7, 5 * TIB] {
            let part = multipart_part_size(1, Some(total)) as u64;
            assert!(total.div_ceil(part) <= MAX_PARTS, "{total}");
        }
        assert_eq!(multipart_part_size(4000, None) as u64, MIN_PART_SIZE);
        let sizes: Vec<u64> = (1..=MAX_PARTS)
            .map(|part| multipart_part_size(part, None) as u64)
            .collect();
        assert!(sizes.iter().sum::<u64>() >= 5 * TIB);
        assert!(sizes.iter().all(|size| *size <= 5 * 1024 * MIB));
    }

    #[test]
    fn parses_s3_list_buckets_and_objects_v2() {
        let buckets_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListAllMyBucketsResult>
  <Buckets>
    <Bucket><Name>alpha-bucket</Name></Bucket>
    <Bucket><Name>beta-bucket</Name></Bucket>
  </Buckets>
</ListAllMyBucketsResult>"#;
        let buckets = parse_list_buckets_xml(buckets_xml).unwrap();
        assert_eq!(buckets.len(), 2);
        assert_eq!(buckets[0].name, "alpha-bucket");

        let objects_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok+1/2==</NextContinuationToken>
  <Contents>
    <Key>logs/ app .log </Key>
    <LastModified>2025-12-25T09:00:00.000Z</LastModified>
    <Size>4096</Size>
  </Contents>
  <CommonPrefixes>
    <Prefix>logs/archive/</Prefix>
  </CommonPrefixes>
</ListBucketResult>"#;
        let page = parse_list_objects_v2_page(objects_xml, "alpha-bucket", "logs/").unwrap();
        assert!(page.is_truncated);
        assert_eq!(page.next_continuation_token.as_deref(), Some("tok+1/2=="));
        assert_eq!(page.entries.len(), 2);
        assert_eq!(page.entries[0].name, " app .log ");
        assert_eq!(page.entries[0].size, 4096);
        assert_eq!(page.entries[1].name, "archive");
        assert!(page.entries[1].is_dir());
    }

    #[test]
    fn splits_bucket_key_with_default_bucket() {
        assert_eq!(
            split_s3_bucket_key("/", Some("my-bucket")),
            Some(("my-bucket".into(), String::new()))
        );
        assert_eq!(
            split_s3_bucket_key("/my-bucket/dir/a.txt", Some("my-bucket")),
            Some(("my-bucket".into(), "dir/a.txt".into()))
        );
        assert_eq!(
            split_s3_bucket_key("/dir/a.txt", Some("my-bucket")),
            Some(("my-bucket".into(), "dir/a.txt".into()))
        );
        assert_eq!(split_s3_bucket_key("/", None), None);
        assert_eq!(
            split_s3_bucket_key("/other/a.txt", None),
            Some(("other".into(), "a.txt".into()))
        );
    }

    #[test]
    fn resolves_path_style_and_virtual_hosted_s3_targets() {
        let (ep, host, uri) = resolve_s3_request_target(
            "https://s3.us-east-1.amazonaws.com",
            "s3.us-east-1.amazonaws.com",
            true,
            "my-bucket",
            "dir/file.txt",
        );
        assert_eq!(ep, "https://s3.us-east-1.amazonaws.com");
        assert_eq!(host, "s3.us-east-1.amazonaws.com");
        assert_eq!(uri, "/my-bucket/dir/file.txt");

        let (ep2, host2, uri2) = resolve_s3_request_target(
            "https://s3.us-east-1.amazonaws.com",
            "s3.us-east-1.amazonaws.com",
            false,
            "my-bucket",
            "dir/file.txt",
        );
        assert_eq!(ep2, "https://my-bucket.s3.us-east-1.amazonaws.com");
        assert_eq!(host2, "my-bucket.s3.us-east-1.amazonaws.com");
        assert_eq!(uri2, "/dir/file.txt");

        // IP literal endpoints (IPv4 and IPv6) must stay path-style even when path_style == false
        let (ep3, host3, uri3) = resolve_s3_request_target(
            "http://127.0.0.1:9000",
            "127.0.0.1:9000",
            false,
            "local-bucket",
            "a.bin",
        );
        assert_eq!(ep3, "http://127.0.0.1:9000");
        assert_eq!(host3, "127.0.0.1:9000");
        assert_eq!(uri3, "/local-bucket/a.bin");

        let (ep4, host4, uri4) = resolve_s3_request_target(
            "http://[::1]:9000",
            "[::1]:9000",
            false,
            "local-bucket",
            "a.bin",
        );
        assert_eq!(ep4, "http://[::1]:9000");
        assert_eq!(host4, "[::1]:9000");
        assert_eq!(uri4, "/local-bucket/a.bin");
    }
}
