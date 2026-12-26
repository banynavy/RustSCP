use crate::error::{CoreError, CoreResult};
use crate::model::ProxyConfig;
use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Establish a TCP connection to `target_host:target_port`, optionally traversing a
/// SOCKS5 (RFC 1928 / RFC 1929) or HTTP CONNECT proxy, bounded by `timeout_secs`.
pub async fn connect_tcp_through_proxy(
    proxy: &ProxyConfig,
    target_host: &str,
    target_port: u16,
    timeout_secs: u64,
) -> CoreResult<TcpStream> {
    let secs = if timeout_secs == 0 { 30 } else { timeout_secs };
    let dur = Duration::from_secs(secs);

    tokio::time::timeout(dur, async {
        match proxy {
            ProxyConfig::None => TcpStream::connect((target_host, target_port))
                .await
                .map_err(|e| {
                    CoreError::ConnectionLost(format!(
                        "TCP connect to {target_host}:{target_port} failed: {e}"
                    ))
                }),
            ProxyConfig::Socks5 {
                host,
                port,
                username,
                password,
            } => {
                connect_socks5(
                    host,
                    *port,
                    username.as_deref(),
                    password.as_deref(),
                    target_host,
                    target_port,
                )
                .await
            }
            ProxyConfig::HttpConnect {
                host,
                port,
                username,
                password,
            } => {
                connect_http(
                    host,
                    *port,
                    username.as_deref(),
                    password.as_deref(),
                    target_host,
                    target_port,
                )
                .await
            }
        }
    })
    .await
    .map_err(|_| {
        CoreError::ConnectionLost(format!(
            "Connection to {target_host}:{target_port} timed out after {secs}s"
        ))
    })?
}

async fn connect_socks5(
    proxy_host: &str,
    proxy_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> CoreResult<TcpStream> {
    if target_host.is_empty() {
        return Err(CoreError::InvalidConfig(
            "Target host must not be empty".into(),
        ));
    }
    let host_bytes = target_host.as_bytes();
    let host_len = u8::try_from(host_bytes.len()).map_err(|_| {
        CoreError::InvalidConfig(format!(
            "Target host exceeds SOCKS5 255-byte domain limit: {target_host}"
        ))
    })?;

    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .map_err(|e| {
            CoreError::ConnectionLost(format!(
                "Failed to connect to SOCKS5 proxy {proxy_host}:{proxy_port}: {e}"
            ))
        })?;

    let has_auth = username.is_some_and(|u| !u.is_empty())
        || password.is_some_and(|p| !p.is_empty());

    // RFC 1928 method negotiation
    if has_auth {
        stream.write_all(&[0x05, 0x02, 0x00, 0x02]).await?;
    } else {
        stream.write_all(&[0x05, 0x01, 0x00]).await?;
    }

    let mut method_reply = [0u8; 2];
    stream.read_exact(&mut method_reply).await?;
    if method_reply[0] != 0x05 {
        return Err(CoreError::Protocol(format!(
            "Invalid SOCKS5 version in greeting reply: 0x{:02x}",
            method_reply[0]
        )));
    }

    match method_reply[1] {
        0x00 => {} // No authentication required
        0x02 => {
            // RFC 1929 username/password subnegotiation
            let user_bytes = username.unwrap_or("").as_bytes();
            let pass_bytes = password.unwrap_or("").as_bytes();
            let user_len = u8::try_from(user_bytes.len()).map_err(|_| {
                CoreError::InvalidConfig("SOCKS5 username exceeds 255 bytes".into())
            })?;
            let pass_len = u8::try_from(pass_bytes.len()).map_err(|_| {
                CoreError::InvalidConfig("SOCKS5 password exceeds 255 bytes".into())
            })?;

            let mut auth_req = Vec::with_capacity(3 + user_bytes.len() + pass_bytes.len());
            auth_req.push(0x01);
            auth_req.push(user_len);
            auth_req.extend_from_slice(user_bytes);
            auth_req.push(pass_len);
            auth_req.extend_from_slice(pass_bytes);
            stream.write_all(&auth_req).await?;

            let mut auth_reply = [0u8; 2];
            stream.read_exact(&mut auth_reply).await?;
            if auth_reply[0] != 0x01 || auth_reply[1] != 0x00 {
                return Err(CoreError::AuthFailed(
                    "SOCKS5 username/password authentication rejected".into(),
                ));
            }
        }
        0xFF => {
            return Err(CoreError::AuthFailed(
                "SOCKS5 proxy rejected all offered authentication methods".into(),
            ));
        }
        other => {
            return Err(CoreError::Protocol(format!(
                "SOCKS5 proxy selected unsupported authentication method 0x{other:02x}"
            )));
        }
    }

    // RFC 1928 CONNECT request with domain ATYP = 0x03
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_len]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&req).await?;

    // Read 4-byte reply header: VER, REP, RSV, ATYP
    let mut reply_hdr = [0u8; 4];
    stream.read_exact(&mut reply_hdr).await?;
    if reply_hdr[0] != 0x05 {
        return Err(CoreError::Protocol(format!(
            "Invalid SOCKS5 version in CONNECT reply: 0x{:02x}",
            reply_hdr[0]
        )));
    }
    if reply_hdr[1] != 0x00 {
        return Err(CoreError::ConnectionLost(format!(
            "SOCKS5 CONNECT to {target_host}:{target_port} failed (REP=0x{:02x})",
            reply_hdr[1]
        )));
    }

    // Drain BND.ADDR + BND.PORT cleanly so the stream is positioned at tunneled data
    match reply_hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream.read_exact(&mut rest).await?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut rest = vec![0u8; usize::from(len_buf[0]) + 2];
            stream.read_exact(&mut rest).await?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream.read_exact(&mut rest).await?;
        }
        atyp => {
            return Err(CoreError::Protocol(format!(
                "SOCKS5 CONNECT reply contained unknown ATYP 0x{atyp:02x}"
            )));
        }
    }

    Ok(stream)
}

async fn connect_http(
    proxy_host: &str,
    proxy_port: u16,
    username: Option<&str>,
    password: Option<&str>,
    target_host: &str,
    target_port: u16,
) -> CoreResult<TcpStream> {
    if target_host.is_empty() {
        return Err(CoreError::InvalidConfig(
            "Target host must not be empty".into(),
        ));
    }

    let mut stream = TcpStream::connect((proxy_host, proxy_port))
        .await
        .map_err(|e| {
            CoreError::ConnectionLost(format!(
                "Failed to connect to HTTP proxy {proxy_host}:{proxy_port}: {e}"
            ))
        })?;

    let mut req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\n"
    );
    if let Some(user) = username.filter(|u| !u.is_empty()) {
        let pass = password.unwrap_or("");
        let encoded = B64.encode(format!("{user}:{pass}"));
        req.push_str("Proxy-Authorization: Basic ");
        req.push_str(&encoded);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await?;

    // Read response header byte-by-byte up to "\r\n\r\n" to avoid over-reading tunneled bytes.
    let mut header_buf = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        let n = stream.read(&mut byte).await?;
        if n == 0 {
            return Err(CoreError::ConnectionLost(
                "HTTP CONNECT proxy closed connection before sending headers".into(),
            ));
        }
        header_buf.push(byte[0]);
        if header_buf.ends_with(b"\r\n\r\n") {
            break;
        }
        if header_buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(CoreError::Protocol(
                "HTTP CONNECT proxy response headers exceeded limit".into(),
            ));
        }
    }

    let header_str = String::from_utf8_lossy(&header_buf);
    let status_line = header_str.lines().next().unwrap_or("");
    let mut parts = status_line.split_whitespace();
    let http_ver = parts.next().unwrap_or("");
    let status_code = parts.next().unwrap_or("");

    if !http_ver.starts_with("HTTP/") {
        return Err(CoreError::Protocol(format!(
            "Malformed HTTP CONNECT proxy response: {status_line}"
        )));
    }
    if status_code == "407" {
        return Err(CoreError::AuthFailed(format!(
            "HTTP CONNECT proxy authentication required: {status_line}"
        )));
    }
    if status_code != "200" {
        return Err(CoreError::ConnectionLost(format!(
            "HTTP CONNECT proxy rejected tunnel: {status_line}"
        )));
    }

    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    async fn spawn_echo_server() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            if let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        });
        port
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn socks5_proxy_connect_and_relay() {
        let target_port = spawn_echo_server().await;
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();

        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();

            // Greeting: VER=5, NMETHODS=2, METHODS=[0, 2]
            let mut hdr = [0u8; 2];
            client.read_exact(&mut hdr).await.unwrap();
            assert_eq!(hdr[0], 0x05);
            let mut methods = vec![0u8; usize::from(hdr[1])];
            client.read_exact(&mut methods).await.unwrap();
            assert!(methods.contains(&0x02));
            // Select username/password auth (0x02)
            client.write_all(&[0x05, 0x02]).await.unwrap();

            // RFC 1929 auth
            let mut auth_hdr = [0u8; 2];
            client.read_exact(&mut auth_hdr).await.unwrap();
            assert_eq!(auth_hdr[0], 0x01);
            let mut user = vec![0u8; usize::from(auth_hdr[1])];
            client.read_exact(&mut user).await.unwrap();
            let mut plen = [0u8; 1];
            client.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; usize::from(plen[0])];
            client.read_exact(&mut pass).await.unwrap();
            assert_eq!(user, b"alice");
            assert_eq!(pass, b"secret");
            client.write_all(&[0x01, 0x00]).await.unwrap();

            // CONNECT request: VER=5, CMD=1, RSV=0, ATYP=3 (domain)
            let mut req_hdr = [0u8; 4];
            client.read_exact(&mut req_hdr).await.unwrap();
            assert_eq!(req_hdr, [0x05, 0x01, 0x00, 0x03]);
            let mut dlen = [0u8; 1];
            client.read_exact(&mut dlen).await.unwrap();
            let mut domain = vec![0u8; usize::from(dlen[0])];
            client.read_exact(&mut domain).await.unwrap();
            let mut port_bytes = [0u8; 2];
            client.read_exact(&mut port_bytes).await.unwrap();
            let dst_host = String::from_utf8(domain).unwrap();
            let dst_port = u16::from_be_bytes(port_bytes);

            let mut upstream = TcpStream::connect((dst_host.as_str(), dst_port))
                .await
                .unwrap();

            // Send success reply with IPv4 bound address 127.0.0.1:0
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();

            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let proxy = ProxyConfig::Socks5 {
            host: "127.0.0.1".into(),
            port: proxy_port,
            username: Some("alice".into()),
            password: Some("secret".into()),
        };

        let mut stream = connect_tcp_through_proxy(&proxy, "127.0.0.1", target_port, 15)
            .await
            .expect("SOCKS5 connect should succeed");

        let payload = b"hello through socks5";
        stream.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed.as_slice(), payload);

        drop(stream);
        proxy_task.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn http_connect_proxy_relay() {
        let target_port = spawn_echo_server().await;
        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_port = proxy_listener.local_addr().unwrap().port();

        let expected_auth = format!("Proxy-Authorization: Basic {}", B64.encode("bob:hunter2"));

        let proxy_task = tokio::spawn(async move {
            let (mut client, _) = proxy_listener.accept().await.unwrap();

            let mut buf = Vec::new();
            let mut b = [0u8; 1];
            loop {
                client.read_exact(&mut b).await.unwrap();
                buf.push(b[0]);
                if buf.ends_with(b"\r\n\r\n") {
                    break;
                }
            }
            let req_text = String::from_utf8(buf).unwrap();
            let first_line = req_text.lines().next().unwrap();
            let expected_connect = format!("CONNECT 127.0.0.1:{target_port} HTTP/1.1");
            assert_eq!(first_line, expected_connect);
            assert!(
                req_text.contains(&expected_auth),
                "missing expected Proxy-Authorization header in: {req_text}"
            );

            let mut upstream = TcpStream::connect(("127.0.0.1", target_port))
                .await
                .unwrap();

            client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .unwrap();

            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        });

        let proxy = ProxyConfig::HttpConnect {
            host: "127.0.0.1".into(),
            port: proxy_port,
            username: Some("bob".into()),
            password: Some("hunter2".into()),
        };

        let mut stream = connect_tcp_through_proxy(&proxy, "127.0.0.1", target_port, 15)
            .await
            .expect("HTTP CONNECT should succeed");

        let payload = b"hello through http connect";
        stream.write_all(payload).await.unwrap();
        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed.as_slice(), payload);

        drop(stream);
        proxy_task.await.unwrap();
    }
}
