//! A small HTTP/1.1 client for plain `http://` on the local network and Unix sockets (a Thread
//! border router's REST API). No TLS: nothing here leaves the home network.

use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// The longest answer read.
pub const MAX_BODY: usize = 64 * 1024;
/// The time a whole request may take.
pub const TIMEOUT: Duration = Duration::from_secs(5);

/// `GET` an `http://host:port/path` (or `unix:/path/to.sock:/path`) URL; returns the body of a
/// 200 answer, `Err` for anything else (204 included: no content).
pub async fn get_text(url: &str, accept: &str) -> Result<String, String> {
    let (status, body) = tokio::time::timeout(TIMEOUT, get(url, accept))
        .await
        .map_err(|_| "timed out".to_owned())??;
    if status != 200 {
        return Err(format!("status {status}"));
    }
    Ok(body)
}

/// `GET path` from an HTTP server on a Unix socket, within `wait`: the status and body of
/// whatever it answers (HomeSM's Thread module's credentials socket).
#[cfg(all(unix, feature = "homesm-module"))]
pub async fn get_unix(
    sock: &std::path::Path,
    path: &str,
    accept: &str,
    wait: Duration,
) -> Result<(u16, String), String> {
    let work = async {
        let stream = tokio::net::UnixStream::connect(sock)
            .await
            .map_err(|e| e.to_string())?;
        exchange(stream, "localhost", path, accept).await
    };
    tokio::time::timeout(wait, work)
        .await
        .map_err(|_| "timed out".to_owned())?
}

async fn get(url: &str, accept: &str) -> Result<(u16, String), String> {
    if let Some(rest) = url.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            let (sock, path) = rest.split_once(":/").ok_or("unix URL needs socket:/path")?;
            let stream = tokio::net::UnixStream::connect(sock)
                .await
                .map_err(|e| e.to_string())?;
            return exchange(stream, "localhost", &format!("/{path}"), accept).await;
        }
        #[cfg(not(unix))]
        {
            let _ = rest;
            return Err("Unix sockets are not available here".into());
        }
    }
    let rest = url.strip_prefix("http://").ok_or("only http:// URLs")?;
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let addr = if host.contains(':') {
        host.to_owned()
    } else {
        format!("{host}:80")
    };
    let stream = tokio::net::TcpStream::connect(&addr)
        .await
        .map_err(|e| e.to_string())?;
    exchange(stream, host, path, accept).await
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
    mut s: S,
    host: &str,
    path: &str,
    accept: &str,
) -> Result<(u16, String), String> {
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: {accept}\r\nConnection: close\r\nUser-Agent: mtsm\r\n\r\n"
    );
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        let n = s.read(&mut chunk).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_BODY + 4096 {
            return Err("answer too large".into());
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let (head, body) = text.split_once("\r\n\r\n").ok_or("malformed answer")?;
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or("malformed answer")?;
    let chunked = head
        .lines()
        .any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding:") && l.contains("chunked"));
    if chunked {
        let mut out = String::new();
        let mut rest = body;
        while let Some((size, after)) = rest.split_once("\r\n") {
            let n = usize::from_str_radix(size.trim(), 16).map_err(|_| "bad chunk")?;
            if n == 0 {
                break;
            }
            out.push_str(after.get(..n).ok_or("short chunk")?);
            rest = after.get(n + 2..).unwrap_or("");
        }
        return Ok((status, out));
    }
    Ok((status, body.to_owned()))
}
