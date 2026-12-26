pub mod sigv4;

use async_trait::async_trait;
use chrono::Utc;
use futures::TryStreamExt;
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::{Client, Method, StatusCode};
use rscp_core::{
    join_remote_path, normalize_remote_path, AuthMethod, CoreError, CoreResult, EntryKind,
    FsCapabilities, Protocol, ProxyConfig, RemoteEntry, RemoteFileSystem, SessionConfig,
};
use sigv4::{
    encode_s3_path, percent_encode_rfc3986, sha256_hex, sign_v4, SigV4Params,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, DuplexStream};
use tokio::sync::RwLock;
use tokio_util::io::StreamReader;

const MIB: u64 = 1024 * 1024;
const MIN_PART_SIZE: u64 = 5 * MIB;
const MAX_PARTS: u64 = 10_000;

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

pub struct S3FileSystem {
    client: Client,
    endpoint_base: String,
    host_header: String,
    region: String,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    metadata_timeout: Duration,
    default_bucket: Option<String>,
    path_style: bool,
    cwd: RwLock<String>,
}

impl S3FileSystem {
    pub async fn connect(config: &SessionConfig) -> CoreResult<Self> {
        let explicit_region = config.s3_region.clone().filter(|s| !s.is_empty());

        let (mut access_key, mut secret_key, mut session_token) = match &config.auth {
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

        let mut profile_region: Option<String> = None;
        if access_key.is_empty() && secret_key.is_empty() && config.aws_profile.is_some() {
            if let Some((ak, sk, tok, reg)) =
                rscp_core::load_aws_credentials_from_env_or_profile(config.aws_profile.as_deref())
            {
                access_key = ak;
                secret_key = sk;
                if session_token.is_none() {
                    session_token = tok.filter(|s| !s.is_empty());
                }
                profile_region = reg.filter(|s| !s.is_empty());
            }
        }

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

        let parsed = url::Url::parse(&endpoint_base)
            .map_err(|e| CoreError::InvalidConfig(format!("Invalid S3 endpoint: {e}")))?;
        let host_header = match parsed.port() {
            Some(p) => format!("{}:{p}", parsed.host_str().unwrap_or("")),
            None => parsed.host_str().unwrap_or("").to_string(),
        };

        let timeout_secs = config.timeout_secs.max(10);
        let metadata_timeout = Duration::from_secs(config.timeout_secs.max(30));
        let builder = Client::builder()
            .connect_timeout(Duration::from_secs(timeout_secs))
            .read_timeout(Duration::from_secs(timeout_secs.max(30)))
            .danger_accept_invalid_certs(config.accept_invalid_certs);
        let client = apply_proxy(builder, &config.proxy)?
            .build()
            .map_err(|e| CoreError::Protocol(e.to_string()))?;

        let default_bucket = config
            .s3_bucket
            .as_deref()
            .map(|b| b.trim().trim_matches('/').to_string())
            .filter(|b| !b.is_empty());

        let initial = match config.initial_remote_dir.as_deref().map(str::trim) {
            Some(dir) if !dir.is_empty() => normalize_remote_path(dir),
            _ => match &default_bucket {
                Some(bucket) => format!("/{bucket}"),
                None => "/".to_string(),
            },
        };

        Ok(Self {
            client,
            endpoint_base,
            host_header,
            region,
            access_key,
            secret_key,
            session_token,
            metadata_timeout,
            default_bucket,
            path_style: config.s3_path_style,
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

    fn resolve_bucket_target(&self, bucket: &str, key: &str) -> (String, String, String) {
        resolve_s3_request_target(
            &self.endpoint_base,
            &self.host_header,
            self.path_style,
            bucket,
            key,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn signed_request_to_with_headers(
        &self,
        method: Method,
        endpoint_base: &str,
        host_header: &str,
        canonical_uri: &str,
        canonical_query: &str,
        payload_hash: &str,
        extra_headers: &[(&str, &str)],
    ) -> reqwest::RequestBuilder {
        let url = if canonical_query.is_empty() {
            format!("{endpoint_base}{canonical_uri}")
        } else {
            format!("{endpoint_base}{canonical_uri}?{canonical_query}")
        };
        let mut req = self.client.request(method.clone(), url);
        // Without a body the HTTP client leaves the length out, and S3 servers answer such a request
        // with 411 Length Required: folder keys, empty files, new buckets, copies.
        if matches!(method, Method::PUT | Method::POST) && payload_hash == sha256_hex(b"") {
            req = req.header(reqwest::header::CONTENT_LENGTH, 0);
        }

        let mut all_extra: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 1);
        all_extra.extend_from_slice(extra_headers);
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
            method: method.as_str(),
            canonical_uri,
            canonical_query,
            host: host_header,
            region: &self.region,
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

    fn signed_request(
        &self,
        method: Method,
        canonical_uri: &str,
        canonical_query: &str,
        payload_hash: &str,
    ) -> reqwest::RequestBuilder {
        self.signed_request_to_with_headers(
            method,
            &self.endpoint_base,
            &self.host_header,
            canonical_uri,
            canonical_query,
            payload_hash,
            &[],
        )
    }

    fn signed_bucket_request(
        &self,
        method: Method,
        bucket: &str,
        key: &str,
        canonical_query: &str,
        payload_hash: &str,
    ) -> reqwest::RequestBuilder {
        self.signed_bucket_request_with_headers(
            method,
            bucket,
            key,
            canonical_query,
            payload_hash,
            &[],
        )
    }

    fn signed_bucket_request_with_headers(
        &self,
        method: Method,
        bucket: &str,
        key: &str,
        canonical_query: &str,
        payload_hash: &str,
        extra_headers: &[(&str, &str)],
    ) -> reqwest::RequestBuilder {
        let (endpoint, host, uri) = self.resolve_bucket_target(bucket, key);
        self.signed_request_to_with_headers(
            method,
            &endpoint,
            &host,
            &uri,
            canonical_query,
            payload_hash,
            extra_headers,
        )
    }

    async fn list_buckets(&self) -> CoreResult<Vec<RemoteEntry>> {
        let resp = self
            .signed_request(Method::GET, "/", "", &sha256_hex(b""))
            .timeout(self.metadata_timeout)
            .send()
            .await
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(CoreError::Protocol(format!(
                "S3 ListBuckets HTTP {}",
                resp.status()
            )));
        }
        let xml = resp
            .text()
            .await
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        parse_list_buckets_xml(&xml)
    }

    async fn put_object_bytes(&self, bucket: &str, key: &str, data: Vec<u8>) -> CoreResult<()> {
        let hash = sha256_hex(&data);
        let resp = self
            .signed_bucket_request(Method::PUT, bucket, key, "", &hash)
            .body(data)
            .send()
            .await
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(CoreError::Protocol(format!(
                "S3 PutObject HTTP {}",
                resp.status()
            )));
        }
        Ok(())
    }

    async fn abort_multipart_upload(
        &self,
        bucket: &str,
        key: &str,
        upload_id: &str,
    ) -> CoreResult<()> {
        let query = format!("uploadId={}", percent_encode_rfc3986(upload_id));
        let resp = self
            .signed_bucket_request(Method::DELETE, bucket, key, &query, &sha256_hex(b""))
            .timeout(self.metadata_timeout)
            .send()
            .await
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
        if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(CoreError::Protocol(format!(
                "S3 AbortMultipartUpload HTTP {}",
                resp.status()
            )))
        }
    }

    async fn multipart_upload<R: AsyncRead + Unpin>(
        &self,
        bucket: &str,
        key: &str,
        first_chunk: Vec<u8>,
        reader: &mut R,
        committed: &AtomicBool,
        total_size: Option<u64>,
    ) -> CoreResult<()> {
        let init_resp = self
            .signed_bucket_request(Method::POST, bucket, key, "uploads=", &sha256_hex(b""))
            .timeout(self.metadata_timeout)
            .send()
            .await
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
        if !init_resp.status().is_success() {
            return Err(CoreError::Protocol(format!(
                "S3 InitiateMultipartUpload HTTP {}",
                init_resp.status()
            )));
        }
        let init_xml = init_resp
            .text()
            .await
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        let upload_id = parse_upload_id_xml(&init_xml)
            .ok_or_else(|| CoreError::Protocol("Missing UploadId in S3 response".into()))?;
        let encoded_uid = percent_encode_rfc3986(&upload_id);

        let mut etags: Vec<(u64, String)> = Vec::new();
        let mut part_num = 1u64;
        let mut chunk = first_chunk;

        loop {
            if part_num > MAX_PARTS {
                let _ = self.abort_multipart_upload(bucket, key, &upload_id).await;
                return Err(CoreError::Protocol(
                    "File is too large for S3 or has grown during the upload".into(),
                ));
            }
            let query = format!("partNumber={part_num}&uploadId={encoded_uid}");
            let hash = sha256_hex(&chunk);
            let resp = match self
                .signed_bucket_request(Method::PUT, bucket, key, &query, &hash)
                .body(chunk)
                .send()
                .await
            {
                Ok(r) => r,
                Err(e) => {
                    let _ = self.abort_multipart_upload(bucket, key, &upload_id).await;
                    return Err(CoreError::ConnectionLost(e.to_string()));
                }
            };
            if !resp.status().is_success() {
                let status = resp.status();
                let _ = self.abort_multipart_upload(bucket, key, &upload_id).await;
                return Err(CoreError::Protocol(format!(
                    "S3 UploadPart {part_num} HTTP {status}"
                )));
            }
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
                match reader.read(&mut tmp[..want]).await {
                    Ok(0) => {
                        saw_eof = true;
                        break;
                    }
                    Ok(n) => next_buf.extend_from_slice(&tmp[..n]),
                    Err(e) => {
                        let _ = self.abort_multipart_upload(bucket, key, &upload_id).await;
                        return Err(CoreError::Io(e));
                    }
                }
            }
            if saw_eof && !committed.load(Ordering::Acquire) {
                let _ = self.abort_multipart_upload(bucket, key, &upload_id).await;
                return Err(CoreError::Cancelled);
            }
            if next_buf.is_empty() {
                break;
            }
            chunk = next_buf;
        }

        if !committed.load(Ordering::Acquire) {
            let _ = self.abort_multipart_upload(bucket, key, &upload_id).await;
            return Err(CoreError::Cancelled);
        }

        let mut complete_xml = String::from("<CompleteMultipartUpload>");
        for (pn, etag) in etags {
            complete_xml.push_str(&format!(
                "<Part><PartNumber>{pn}</PartNumber><ETag>{etag}</ETag></Part>"
            ));
        }
        complete_xml.push_str("</CompleteMultipartUpload>");

        let query = format!("uploadId={encoded_uid}");
        let resp = match self
            .signed_bucket_request(
                Method::POST,
                bucket,
                key,
                &query,
                &sha256_hex(complete_xml.as_bytes()),
            )
            .timeout(self.metadata_timeout)
            .body(complete_xml)
            .send()
            .await
        {
            Ok(r) => r,
            Err(e) => {
                let _ = self.abort_multipart_upload(bucket, key, &upload_id).await;
                return Err(CoreError::ConnectionLost(e.to_string()));
            }
        };
        if !resp.status().is_success() {
            let status = resp.status();
            let _ = self.abort_multipart_upload(bucket, key, &upload_id).await;
            return Err(CoreError::Protocol(format!(
                "S3 CompleteMultipartUpload HTTP {status}"
            )));
        }
        check_success_body(resp, "CompleteMultipartUpload").await
    }

    async fn open_writer(
        &self,
        path: &str,
        total_size: Option<u64>,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let target = self.resolve(path).await;
        let (bucket, key) = self
            .split_bucket_key(&target)
            .ok_or_else(|| CoreError::InvalidPath(target.clone()))?;

        let (writer, mut reader) = tokio::io::duplex(256 * 1024);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let committed = Arc::new(AtomicBool::new(false));
        let committed_bg = committed.clone();

        let helper = S3FileSystem {
            client: self.client.clone(),
            endpoint_base: self.endpoint_base.clone(),
            host_header: self.host_header.clone(),
            region: self.region.clone(),
            access_key: self.access_key.clone(),
            secret_key: self.secret_key.clone(),
            session_token: self.session_token.clone(),
            metadata_timeout: self.metadata_timeout,
            default_bucket: self.default_bucket.clone(),
            path_style: self.path_style,
            cwd: RwLock::new("/".to_string()),
        };

        tokio::spawn(async move {
            let part_size = multipart_part_size(1, total_size);
            let mut first_buf = Vec::new();
            let mut tmp = vec![0u8; 64 * 1024];
            let mut reached_eof = false;
            while first_buf.len() < part_size {
                let want = tmp.len().min(part_size - first_buf.len());
                match reader.read(&mut tmp[..want]).await {
                    Ok(0) => {
                        reached_eof = true;
                        break;
                    }
                    Ok(n) => first_buf.extend_from_slice(&tmp[..n]),
                    Err(e) => {
                        let _ = done_tx.send(Err(CoreError::Io(e)));
                        return;
                    }
                }
            }
            let res = if reached_eof {
                if !committed_bg.load(Ordering::Acquire) {
                    // Writer dropped before poll_shutdown: do NOT send PutObject.
                    Err(CoreError::Cancelled)
                } else {
                    helper.put_object_bytes(&bucket, &key, first_buf).await
                }
            } else {
                helper
                    .multipart_upload(
                        &bucket,
                        &key,
                        first_buf,
                        &mut reader,
                        &committed_bg,
                        total_size,
                    )
                    .await
            };
            let _ = done_tx.send(res);
        });

        Ok(Box::new(S3Writer {
            inner: writer,
            committed,
            done_rx: Some(done_rx),
        }))
    }
}

/// CopyObject and CompleteMultipartUpload send the status before they are finished,
/// so a failure can come in the body of a 200 response.
async fn check_success_body(resp: reqwest::Response, operation: &str) -> CoreResult<()> {
    let xml = resp
        .text()
        .await
        .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
    match parse_error_xml(&xml) {
        Some(error) => Err(CoreError::Protocol(format!("S3 {operation}: {error}"))),
        None => Ok(()),
    }
}

/// Code and message of an `<Error>` document.
fn parse_error_xml(xml: &str) -> Option<String> {
    let mut reader = Reader::from_str(xml);
    let mut in_error = false;
    let mut details: Vec<String> = Vec::new();
    let mut tag = Vec::new();
    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) if !in_error => {
                if e.local_name().as_ref() != b"Error" {
                    return None;
                }
                in_error = true;
            }
            Ok(Event::Start(e)) => tag = e.local_name().as_ref().to_vec(),
            Ok(Event::End(_)) => tag.clear(),
            Ok(Event::Text(t)) if tag == b"Code" || tag == b"Message" => {
                details.push(t.unescape().unwrap_or_default().into_owned());
            }
            Ok(Event::Empty(e)) if !in_error => {
                return (e.local_name().as_ref() == b"Error").then(|| "unknown error".into());
            }
            Ok(Event::Eof) | Err(_) => return in_error.then(|| details.join(": ")),
            _ => {}
        }
        buf.clear();
    }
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

struct ListObjectsPage {
    entries: Vec<RemoteEntry>,
    raw_keys: Vec<String>,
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
    let mut in_contents = false;
    let mut in_common_prefix = false;
    let mut tag = String::new();
    let mut key = String::new();
    let mut size: u64 = 0;
    let mut mtime: Option<SystemTime> = None;
    let mut is_truncated_buf = String::new();
    let mut next_token_buf = String::new();
    let mut buf = Vec::new();

    loop {
        match reader.read_event_into(&mut buf) {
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
                if t == "Contents" && in_contents {
                    in_contents = false;
                    raw_keys.push(key.clone());
                    let rel = key.strip_prefix(prefix).unwrap_or(&key);
                    if !rel.is_empty() && !rel.ends_with('/') {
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
                    let trimmed = key.trim_end_matches('/');
                    let rel = trimmed.strip_prefix(prefix).unwrap_or(trimmed);
                    if !rel.is_empty() {
                        entries.push(RemoteEntry {
                            name: rel.to_string(),
                            full_path: format!("/{bucket}/{trimmed}"),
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

struct S3Writer {
    inner: DuplexStream,
    committed: Arc<AtomicBool>,
    done_rx: Option<tokio::sync::oneshot::Receiver<CoreResult<()>>>,
}

impl AsyncWrite for S3Writer {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.committed.store(true, Ordering::Release);
        match Pin::new(&mut self.inner).poll_shutdown(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {
                if let Some(rx) = &mut self.done_rx {
                    match Pin::new(rx).poll(cx) {
                        Poll::Pending => Poll::Pending,
                        Poll::Ready(Ok(Ok(()))) => {
                            self.done_rx = None;
                            Poll::Ready(Ok(()))
                        }
                        Poll::Ready(Ok(Err(e))) => {
                            self.done_rx = None;
                            Poll::Ready(Err(std::io::Error::other(e.to_string())))
                        }
                        Poll::Ready(Err(_)) => {
                            self.done_rx = None;
                            Poll::Ready(Err(std::io::Error::other(
                                "S3 upload ended without a result",
                            )))
                        }
                    }
                } else {
                    Poll::Ready(Ok(()))
                }
            }
        }
    }
}

#[async_trait]
impl RemoteFileSystem for S3FileSystem {
    fn protocol(&self) -> Protocol {
        Protocol::S3
    }

    async fn security_info(&self) -> Option<String> {
        if self.endpoint_base.to_ascii_lowercase().starts_with("https://") {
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

    async fn pwd(&self) -> CoreResult<String> {
        Ok(self.cwd.read().await.clone())
    }

    async fn cd(&self, path: &str) -> CoreResult<String> {
        let target = self.resolve(path).await;
        *self.cwd.write().await = target.clone();
        Ok(target)
    }

    async fn list_dir(&self, path: &str) -> CoreResult<Vec<RemoteEntry>> {
        let target = self.resolve(path).await;
        if target == "/" && self.default_bucket.is_none() {
            return self.list_buckets().await;
        }
        let Some((bucket, key)) = self.split_bucket_key(&target) else {
            return self.list_buckets().await;
        };
        let prefix = if key.is_empty() {
            String::new()
        } else {
            format!("{}/", key.trim_end_matches('/'))
        };

        let mut all_entries = Vec::new();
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

            let resp = self
                .signed_bucket_request(Method::GET, &bucket, "", &query, &sha256_hex(b""))
                .timeout(self.metadata_timeout)
                .send()
                .await
                .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
            if resp.status() == StatusCode::NOT_FOUND {
                return Err(CoreError::NotFound(target));
            }
            if !resp.status().is_success() {
                return Err(CoreError::Protocol(format!(
                    "S3 ListObjectsV2 HTTP {}",
                    resp.status()
                )));
            }
            let xml = resp
                .text()
                .await
                .map_err(|e| CoreError::Protocol(e.to_string()))?;
            let page = parse_list_objects_v2_page(&xml, &bucket, &prefix)?;
            exists |= !page.raw_keys.is_empty();
            all_entries.extend(page.entries);

            if page.is_truncated {
                if let Some(next_tok) = page.next_continuation_token {
                    continuation_token = Some(next_tok);
                    continue;
                }
            }
            break;
        }
        if !exists {
            return Err(CoreError::NotFound(target));
        }

        all_entries.sort_by(|a, b| {
            b.is_dir()
                .cmp(&a.is_dir())
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
        });
        Ok(all_entries)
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
        let resp = self
            .signed_bucket_request(Method::HEAD, &bucket, &key, "", &sha256_hex(b""))
            .timeout(self.metadata_timeout)
            .send()
            .await
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
        if resp.status() == StatusCode::NOT_FOUND {
            // Probe for a virtual directory via ListObjectsV2(prefix="{key}/", max-keys=1)
            let dir_prefix = format!("{}/", key.trim_end_matches('/'));
            let query = format!(
                "list-type=2&max-keys=1&prefix={}",
                percent_encode_rfc3986(&dir_prefix)
            );
            let probe = self
                .signed_bucket_request(Method::GET, &bucket, "", &query, &sha256_hex(b""))
                .timeout(self.metadata_timeout)
                .send()
                .await
                .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
            if probe.status().is_success() {
                let xml = probe
                    .text()
                    .await
                    .map_err(|e| CoreError::Protocol(e.to_string()))?;
                let page = parse_list_objects_v2_page(&xml, &bucket, &dir_prefix)?;
                if !page.raw_keys.is_empty() || !page.entries.is_empty() {
                    let trimmed_key = key.trim_end_matches('/');
                    let name = trimmed_key
                        .rsplit('/')
                        .next()
                        .unwrap_or(trimmed_key)
                        .to_string();
                    return Ok(RemoteEntry {
                        name,
                        full_path: format!("/{bucket}/{trimmed_key}"),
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
            return Err(CoreError::NotFound(target));
        }
        if !resp.status().is_success() {
            return Err(CoreError::Protocol(format!(
                "S3 HeadObject HTTP {}",
                resp.status()
            )));
        }
        let size = resp
            .headers()
            .get("content-length")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let modified = resp
            .headers()
            .get("last-modified")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| chrono::DateTime::parse_from_rfc2822(s).ok())
            .and_then(|dt| {
                let s = dt.timestamp();
                (s >= 0).then(|| UNIX_EPOCH + Duration::from_secs(s as u64))
            });
        let name = key.rsplit('/').next().unwrap_or(&key).to_string();
        Ok(RemoteEntry {
            name,
            full_path: target,
            kind: EntryKind::File,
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
            let _ = self
                .signed_bucket_request(Method::PUT, &bucket, "", "", &sha256_hex(b""))
                .timeout(self.metadata_timeout)
                .send()
                .await;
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
            .ok_or_else(|| CoreError::InvalidPath(target.clone()))?;
        let resp = self
            .signed_bucket_request(Method::DELETE, &bucket, &key, "", &sha256_hex(b""))
            .timeout(self.metadata_timeout)
            .send()
            .await
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
        if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(CoreError::Protocol(format!(
                "S3 DeleteObject HTTP {}",
                resp.status()
            )))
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
        let dir_key = format!("{}/", key.trim_end_matches('/'));

        if recursive {
            let items = self.list_dir(&target).await?;
            for item in items {
                if item.is_dir() {
                    self.remove_dir(&item.full_path, true).await?;
                } else {
                    self.remove_file(&item.full_path).await?;
                }
            }
        } else {
            // Check whether any child objects exist under "{key}/" (excluding the dir marker itself)
            let query = format!(
                "list-type=2&max-keys=2&prefix={}",
                percent_encode_rfc3986(&dir_key)
            );
            let probe = self
                .signed_bucket_request(Method::GET, &bucket, "", &query, &sha256_hex(b""))
                .timeout(self.metadata_timeout)
                .send()
                .await
                .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
            if probe.status().is_success() {
                let xml = probe
                    .text()
                    .await
                    .map_err(|e| CoreError::Protocol(e.to_string()))?;
                let page = parse_list_objects_v2_page(&xml, &bucket, &dir_key)?;
                let has_child = page.raw_keys.iter().any(|k| k != &dir_key);
                if has_child {
                    return Err(CoreError::Protocol("Directory is not empty".into()));
                }
            }
        }

        // Send signed DELETE directly on "{key}/" (never through remove_file which strips trailing '/')
        let resp = self
            .signed_bucket_request(Method::DELETE, &bucket, &dir_key, "", &sha256_hex(b""))
            .timeout(self.metadata_timeout)
            .send()
            .await
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
        if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(CoreError::Protocol(format!(
                "S3 DeleteObject directory marker HTTP {}",
                resp.status()
            )))
        }
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        let (sb, sk) = self
            .split_bucket_key(&src)
            .ok_or_else(|| CoreError::InvalidPath(src.clone()))?;
        let (db, dk) = self
            .split_bucket_key(&dst)
            .ok_or_else(|| CoreError::InvalidPath(dst.clone()))?;
        let copy_src = encode_s3_path(&format!("/{sb}/{sk}"));
        let resp = self
            .signed_bucket_request_with_headers(
                Method::PUT,
                &db,
                &dk,
                "",
                &sha256_hex(b""),
                &[("x-amz-copy-source", copy_src.as_str())],
            )
            .timeout(self.metadata_timeout)
            .send()
            .await
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
        if !resp.status().is_success() {
            return Err(CoreError::Protocol(format!(
                "S3 CopyObject HTTP {}",
                resp.status()
            )));
        }
        check_success_body(resp, "CopyObject").await
    }

    async fn rename(&self, from: &str, to: &str, overwrite: bool) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        if src == dst {
            return Ok(());
        }
        if !overwrite {
            match self.stat(&dst).await {
                Ok(_) => return Err(CoreError::AlreadyExists(dst)),
                Err(CoreError::NotFound(_)) => {}
                Err(e) => return Err(e),
            }
        }
        self.copy_remote(&src, &dst).await?;
        self.remove_file(&src).await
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
        let mut req = self.signed_bucket_request(Method::GET, &bucket, &key, "", &sha256_hex(b""));
        if offset > 0 {
            req = req.header("Range", format!("bytes={offset}-"));
        }
        let resp = req
            .send()
            .await
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Err(CoreError::NotFound(target));
        }
        if offset > 0 {
            if resp.status() != StatusCode::PARTIAL_CONTENT {
                return Err(CoreError::Protocol(format!(
                    "S3 server did not honor Range request (expected HTTP 206, got HTTP {})",
                    resp.status()
                )));
            }
        } else if !resp.status().is_success() && resp.status() != StatusCode::PARTIAL_CONTENT {
            return Err(CoreError::Protocol(format!(
                "S3 GetObject HTTP {}",
                resp.status()
            )));
        }
        let byte_stream = resp.bytes_stream().map_err(std::io::Error::other);
        Ok(Box::new(StreamReader::new(byte_stream)))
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
    use std::sync::Mutex;
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;

    /// Server answering each request by `reply(request line)`, which returns the status and the body.
    /// Returns the file system and the lines of the requests made so far.
    async fn mock_s3(
        reply: fn(&str) -> (u16, String),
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
                    reply(&line)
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
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("PUT"));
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
