use async_trait::async_trait;
use bytes::Bytes;
use futures::TryStreamExt;
use quick_xml::events::Event;
use quick_xml::Reader;
use reqwest::{Client, Method, RequestBuilder, StatusCode};
use rscp_core::{
    join_remote_path, normalize_remote_path, AuthMethod, CoreError, CoreResult, EntryKind,
    FsCapabilities, Protocol, ProxyConfig, RemoteEntry, RemoteFileSystem, SessionConfig,
};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, DuplexStream};
use tokio::sync::RwLock;
use tokio_util::io::{ReaderStream, StreamReader};

fn format_url_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    }
}

pub struct WebDavFileSystem {
    protocol: Protocol,
    client: Client,
    base_url: String,
    base_path: String,
    metadata_timeout: Duration,
    auth: AuthHeader,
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
        let builder = Client::builder()
            .connect_timeout(Duration::from_secs(timeout_secs))
            .read_timeout(Duration::from_secs(timeout_secs.max(30)))
            .danger_accept_invalid_certs(config.accept_invalid_certs);
        let client = apply_proxy(builder, &config.proxy)?
            .build()
            .map_err(|e| CoreError::Protocol(e.to_string()))?;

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
            base_url,
            base_path,
            metadata_timeout,
            auth,
            cwd: RwLock::new(initial.clone()),
        };

        // Verify connectivity via PROPFIND Depth: 0
        let _ = fs.propfind(&initial, "0").await?;
        Ok(fs)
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
            .map_err(|e| CoreError::ConnectionLost(e.to_string()))?;

        match resp.status() {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                return Err(CoreError::AuthFailed(format!("HTTP {}", resp.status())));
            }
            StatusCode::NOT_FOUND => {
                return Err(CoreError::NotFound(remote_path.to_string()));
            }
            s if !s.is_success() && s.as_u16() != 207 => {
                return Err(CoreError::Protocol(format!("WebDAV PROPFIND HTTP {s}")));
            }
            _ => {}
        }

        let xml = resp
            .text()
            .await
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        parse_propfind_xml_with_base(&xml, remote_path, &self.base_path)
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
            return Err(CoreError::Protocol(format!("LOCK failed: HTTP {}", resp.status())));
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

    let mut buf = Vec::new();
    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::Start(e)) => {
                let tag = String::from_utf8_lossy(local_name(e.name().as_ref())).to_ascii_lowercase();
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

struct CommitGuardStream<S> {
    inner: S,
    committed: Arc<AtomicBool>,
    aborted_sent: bool,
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
        match Pin::new(&mut self.inner).poll_next(cx) {
            Poll::Ready(Some(item)) => Poll::Ready(Some(item)),
            Poll::Ready(None) => {
                if self.committed.load(Ordering::Acquire) {
                    Poll::Ready(None)
                } else {
                    self.aborted_sent = true;
                    Poll::Ready(Some(Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "WebDAV upload aborted before shutdown",
                    ))))
                }
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

struct DavWriter {
    inner: DuplexStream,
    committed: Arc<AtomicBool>,
    done_rx: Option<tokio::sync::oneshot::Receiver<CoreResult<()>>>,
}

impl AsyncWrite for DavWriter {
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
                                "WebDAV upload ended without a result",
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
impl RemoteFileSystem for WebDavFileSystem {
    fn protocol(&self) -> Protocol {
        self.protocol
    }

    async fn security_info(&self) -> Option<String> {
        if self.protocol == Protocol::WebDavs || self.base_url.starts_with("https://") {
            Some("HTTPS / TLS (WebDAVS)".into())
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
        items.into_iter().next().ok_or(CoreError::NotFound(target))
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
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        if resp.status().is_success() || resp.status() == StatusCode::METHOD_NOT_ALLOWED {
            Ok(())
        } else {
            Err(CoreError::Protocol(format!("MKCOL failed: HTTP {}", resp.status())))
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
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        if resp.status().is_success() || resp.status() == StatusCode::NOT_FOUND {
            Ok(())
        } else {
            Err(CoreError::Protocol(format!("DELETE failed: HTTP {}", resp.status())))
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
        if src == dst {
            return Ok(());
        }
        let method = Method::from_bytes(b"MOVE").expect("MOVE");
        let resp = self
            .apply_auth(
                self.client
                    .request(method, self.full_url(&src))
                    .timeout(self.metadata_timeout)
                    .header("Destination", self.full_url(&dst))
                    .header("Overwrite", if overwrite { "T" } else { "F" }),
            )
            .send()
            .await
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        if resp.status().is_success() {
            Ok(())
        } else if !overwrite && resp.status() == StatusCode::PRECONDITION_FAILED {
            Err(CoreError::AlreadyExists(dst))
        } else {
            Err(CoreError::Protocol(format!("MOVE failed: HTTP {}", resp.status())))
        }
    }

    async fn copy_remote(&self, from: &str, to: &str) -> CoreResult<()> {
        let src = self.resolve(from).await;
        let dst = self.resolve(to).await;
        let method = Method::from_bytes(b"COPY").expect("COPY");
        let resp = self
            .apply_auth(
                self.client
                    .request(method, self.full_url(&src))
                    .timeout(self.metadata_timeout)
                    .header("Destination", self.full_url(&dst))
                    .header("Overwrite", "T"),
            )
            .send()
            .await
            .map_err(|e| CoreError::Protocol(e.to_string()))?;
        if resp.status().is_success() {
            Ok(())
        } else {
            Err(CoreError::Protocol(format!("COPY failed: HTTP {}", resp.status())))
        }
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
                    "WebDAV server did not honor Range request (expected HTTP 206, got HTTP {})",
                    resp.status()
                )));
            }
        } else if !resp.status().is_success() && resp.status() != StatusCode::PARTIAL_CONTENT {
            return Err(CoreError::Protocol(format!("GET failed: HTTP {}", resp.status())));
        }
        let byte_stream = resp
            .bytes_stream()
            .map_err(std::io::Error::other);
        let reader = StreamReader::new(byte_stream);
        Ok(Box::new(reader))
    }

    async fn open_write(
        &self,
        path: &str,
        _offset: u64,
        _truncate: bool,
    ) -> CoreResult<Box<dyn AsyncWrite + Unpin + Send>> {
        let target = self.resolve(path).await;
        let url = self.full_url(&target);
        let client = self.client.clone();
        let auth = self.auth.clone();
        let (writer, reader) = tokio::io::duplex(256 * 1024);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let committed = Arc::new(AtomicBool::new(false));
        let committed_bg = committed.clone();

        tokio::spawn(async move {
            let stream = CommitGuardStream {
                inner: ReaderStream::new(reader),
                committed: committed_bg,
                aborted_sent: false,
            };
            let body = reqwest::Body::wrap_stream(stream);
            let mut req = client.put(&url).body(body);
            req = match auth {
                AuthHeader::None => req,
                AuthHeader::Basic { user, pass } => req.basic_auth(user, Some(pass)),
                AuthHeader::Bearer(tok) => req.bearer_auth(tok),
            };
            let res = match req.send().await {
                Ok(r) if r.status().is_success() => Ok(()),
                Ok(r) => Err(CoreError::Protocol(format!("PUT failed: HTTP {}", r.status()))),
                Err(e) => Err(CoreError::ConnectionLost(e.to_string())),
            };
            let _ = done_tx.send(res);
        });

        Ok(Box::new(DavWriter {
            inner: writer,
            committed,
            done_rx: Some(done_rx),
        }))
    }
}

#[allow(dead_code)]
fn _bytes_ref(_b: Bytes) {}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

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
}
