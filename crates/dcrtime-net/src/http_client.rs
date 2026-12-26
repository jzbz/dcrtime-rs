// Copyright (c) 2026 The dcrtime-rs developers
// Use of this source code is governed by an ISC license that can be found in
// the LICENSE file.

//! Pure-Rust synchronous and asynchronous HTTP/1.1 + TLS clients over `rustls`
//! and `dcroxide-tlscrypto`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use dcrtime_api::ErrorReply;
use flate2::read::GzDecoder;
use http_body_util::{BodyExt as _, Full, LengthLimitError, Limited};
use hyper_util::rt::TokioIo;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use tokio::net::TcpStream as AsyncTcpStream;
use tokio_rustls::TlsConnector;

use crate::tls::{build_public_or_skip_client_tls_config, server_name_for_host};

/// Default connect and I/O timeout for HTTP requests.
pub const DEFAULT_HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// Maximum HTTP response payload accepted (8 MiB).
const MAX_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HTTP_LINE_BYTES: usize = 16 * 1024;
const MAX_HTTP_HEADERS: usize = 128;
const MAX_IDLE_CONNS_PER_HOST: usize = 8;
const MAX_POOL_HOSTS: usize = 16;
const IDLE_CONN_TTL: Duration = Duration::from_secs(20);

/// An HTTP response returned by [`SyncHttpClient`] or [`AsyncHttpClient::send`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Numeric HTTP status code (e.g. `200`, `400`, `401`, `500`).
    pub status: u16,
    /// HTTP status reason phrase (e.g. `"200 OK"`, `"401 Unauthorized"`).
    pub status_text: String,
    /// Value of the `Content-Type` response header, if present.
    pub content_type: String,
    /// Decoded response body bytes (gzip-decompressed if `Content-Encoding: gzip`).
    pub body: Vec<u8>,
}

/// An asynchronous HTTP response holding zero-copy [`Bytes`] (returned by
/// [`AsyncHttpClient::send_bytes`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AsyncHttpResponse {
    /// Numeric HTTP status code (e.g. `200`, `400`, `401`, `500`).
    pub status: u16,
    /// HTTP status reason phrase (e.g. `"200 OK"`, `"401 Unauthorized"`).
    pub status_text: String,
    /// Value of the `Content-Type` response header, if present.
    pub content_type: String,
    /// Response body bytes.
    pub body: Bytes,
}

/// Sanitizes and truncates an untrusted HTTP error body for safe display in
/// terminal output or error messages.
///
/// Replaces ASCII control characters (including ANSI ESC `0x1b` and DEL `0x7f`)
/// with spaces, trims surrounding whitespace, and caps output at `max_chars`
/// Unicode scalar values with an ellipsis suffix when truncated.
#[must_use]
pub fn sanitize_error_body(raw: &[u8], max_chars: usize) -> String {
    let text = String::from_utf8_lossy(raw);
    let mut out = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for ch in text.trim().chars() {
        if count >= max_chars {
            truncated = true;
            break;
        }
        if ch.is_control() {
            out.push(' ');
        } else {
            out.push(ch);
        }
        count = count.saturating_add(1);
    }
    let trimmed = out.trim();
    if truncated {
        format!("{trimmed}...")
    } else {
        trimmed.to_string()
    }
}

/// Extracts the `"error"` string from a JSON error response body, matching
/// upstream `getError`.
#[must_use]
pub fn extract_json_error(body: &[u8]) -> Option<String> {
    if let Ok(reply) = serde_json::from_slice::<ErrorReply>(body)
        && !reply.error.is_empty()
    {
        return Some(reply.error);
    }
    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(body)
        && let Some(err) = val.get("error")
    {
        return Some(match err {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        });
    }
    None
}

/// Parsed components of an `http://` or `https://` URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    /// `true` for `https://`, `false` for `http://`.
    pub is_https: bool,
    /// Hostname or IP literal (without IPv6 brackets).
    pub host: String,
    /// TCP port.
    pub port: u16,
    /// Request path and optional query string starting with `/`.
    pub path_and_query: String,
}

impl ParsedUrl {
    /// Returns the socket address (`host:port` or `[ipv6]:port`).
    #[must_use]
    pub fn socket_addr(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Returns the HTTP `Host` header value.
    #[must_use]
    pub fn host_header(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let is_default_port =
            (self.is_https && self.port == 443) || (!self.is_https && self.port == 80);
        if is_default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Parses an `http://` or `https://` URL while rejecting control characters and
/// whitespace.
///
/// # Errors
///
/// Returns an error if the scheme, authority, or port is invalid.
pub fn parse_url(url: &str) -> Result<ParsedUrl, String> {
    let trimmed = url.trim();
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("URL contains invalid control or whitespace characters".to_string());
    }
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(format!("unsupported URL scheme: {trimmed}"));
    };
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) if rest.as_bytes()[idx] == b'?' => (&rest[..idx], format!("/{}", &rest[idx..])),
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    let default_port = if is_https { 443 } else { 80 };
    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6_host, tail)) = after_open.split_once(']') else {
            return Err(format!("unclosed IPv6 bracket in URL: {trimmed}"));
        };
        if ipv6_host.is_empty() {
            return Err(format!("missing host in URL: {trimmed}"));
        }
        let port = if tail.is_empty() {
            default_port
        } else if let Some(p) = tail.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| format!("invalid port in URL: {trimmed}"))?
        } else {
            return Err(format!("invalid authority in URL: {trimmed}"));
        };
        (ipv6_host.to_string(), port)
    } else {
        match authority.rsplit_once(':') {
            Some((h, p)) => {
                let parsed = p
                    .parse::<u16>()
                    .map_err(|_| format!("invalid port in URL: {trimmed}"))?;
                (h.to_string(), parsed)
            }
            None => (authority.to_string(), default_port),
        }
    };
    if host.is_empty() || host.contains(['[', ']']) {
        return Err(format!("missing or invalid host in URL: {trimmed}"));
    }
    Ok(ParsedUrl {
        is_https,
        host,
        port,
        path_and_query,
    })
}

/// Pure-Rust synchronous HTTP/1.1 + TLS client (used by `dcrtime`,
/// `dcrtime_checker`, and `dcrtimed fsck`).
#[derive(Clone)]
pub struct SyncHttpClient {
    tls_default: Arc<ClientConfig>,
    tls12_fallback: Arc<ClientConfig>,
    timeout: Duration,
}

impl SyncHttpClient {
    /// Creates a new synchronous client using `webpki-roots`, an optional
    /// pinned CA certificate PEM, or `skip_verify`.
    ///
    /// # Errors
    ///
    /// Returns an error if `custom_ca_pem` cannot be parsed.
    pub fn new(custom_ca_pem: Option<&[u8]>, skip_verify: bool) -> Result<Self, String> {
        let tls_default =
            build_public_or_skip_client_tls_config(custom_ca_pem, skip_verify, false)?;
        let tls12_fallback =
            build_public_or_skip_client_tls_config(custom_ca_pem, skip_verify, true)?;
        Ok(Self {
            tls_default,
            tls12_fallback,
            timeout: DEFAULT_HTTP_TIMEOUT,
        })
    }

    /// Performs an HTTP `GET` request.
    ///
    /// # Errors
    ///
    /// Returns an error on URL, DNS, TCP, TLS, or HTTP framing failure.
    pub fn get(&self, url: &str) -> Result<HttpResponse, String> {
        self.request("GET", url, None, None, &[])
    }

    /// Performs an HTTP `POST` request with a JSON body.
    ///
    /// # Errors
    ///
    /// Returns an error on URL, DNS, TCP, TLS, or HTTP framing failure.
    pub fn post_json(&self, url: &str, body: &[u8]) -> Result<HttpResponse, String> {
        self.request("POST", url, Some("application/json"), Some(body), &[])
    }

    /// Performs an HTTP `POST` request with an
    /// `application/x-www-form-urlencoded` body.
    ///
    /// # Errors
    ///
    /// Returns an error on URL, DNS, TCP, TLS, or HTTP framing failure.
    pub fn post_form(&self, url: &str, encoded_body: &[u8]) -> Result<HttpResponse, String> {
        self.request(
            "POST",
            url,
            Some("application/x-www-form-urlencoded"),
            Some(encoded_body),
            &[],
        )
    }

    /// Performs an arbitrary HTTP/1.1 request.
    ///
    /// # Errors
    ///
    /// Returns an error on URL, DNS, TCP, TLS, or HTTP framing failure.
    pub fn request(
        &self,
        method: &str,
        url: &str,
        content_type: Option<&str>,
        body: Option<&[u8]>,
        extra_headers: &[(&str, &str)],
    ) -> Result<HttpResponse, String> {
        let parsed = parse_url(url)?;
        let req_bytes = build_http1_request(method, &parsed, content_type, body, extra_headers)?;

        if parsed.is_https {
            let mut tls = self.connect_tls(&parsed)?;
            tls.write_all(&req_bytes)
                .map_err(|err| format!("write request failed: {err}"))?;
            if let Some(b) = body {
                tls.write_all(b)
                    .map_err(|err| format!("write request body failed: {err}"))?;
            }
            tls.flush()
                .map_err(|err| format!("flush request failed: {err}"))?;
            read_http_response(tls)
        } else {
            let mut tcp = dial_tcp(&parsed, self.timeout)?;
            tcp.write_all(&req_bytes)
                .map_err(|err| format!("write request failed: {err}"))?;
            if let Some(b) = body {
                tcp.write_all(b)
                    .map_err(|err| format!("write request body failed: {err}"))?;
            }
            tcp.flush()
                .map_err(|err| format!("flush request failed: {err}"))?;
            read_http_response(tcp)
        }
    }

    fn connect_tls(
        &self,
        parsed: &ParsedUrl,
    ) -> Result<StreamOwned<ClientConnection, TcpStream>, String> {
        let first_stream = dial_tcp(parsed, self.timeout)?;
        match complete_sync_tls(Arc::clone(&self.tls_default), &parsed.host, first_stream) {
            Ok(s) => Ok(s),
            Err((first_err, true)) => Err(first_err),
            Err((first_err, false)) => {
                // Retry once with TLS 1.2-only for legacy TLS 1.2-only Decred
                // servers (such as time.decred.org:49152) that abort when
                // ClientHello advertises TLS 1.3.
                let retry_stream = dial_tcp(parsed, self.timeout)?;
                complete_sync_tls(Arc::clone(&self.tls12_fallback), &parsed.host, retry_stream)
                    .map_err(|(retry_err, _)| {
                        format!("{first_err} (TLS 1.2 fallback: {retry_err})")
                    })
            }
        }
    }
}

fn dial_tcp(parsed: &ParsedUrl, timeout: Duration) -> Result<TcpStream, String> {
    let addr = parsed.socket_addr();
    let addrs: Vec<_> = addr
        .to_socket_addrs()
        .map_err(|err| format!("DNS resolution for {} failed: {err}", parsed.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("no IP addresses resolved for {}", parsed.host));
    }
    let mut last_err = None;
    for sock in addrs {
        match TcpStream::connect_timeout(&sock, timeout) {
            Ok(stream) => {
                let _ = stream.set_read_timeout(Some(timeout));
                let _ = stream.set_write_timeout(Some(timeout));
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Err(err) => last_err = Some(err),
        }
    }
    let msg = last_err
        .map(|e| e.to_string())
        .unwrap_or_else(|| "no reachable address".to_string());
    Err(format!("connect {addr} failed: {msg}"))
}

fn complete_sync_tls(
    tls_cfg: Arc<ClientConfig>,
    host: &str,
    mut stream: TcpStream,
) -> Result<StreamOwned<ClientConnection, TcpStream>, (String, bool)> {
    let server_name = server_name_for_host(host).map_err(|e| (e, false))?;
    let mut conn = ClientConnection::new(tls_cfg, server_name)
        .map_err(|err| (format!("TLS handshake init failed: {err}"), false))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream).map_err(|err| {
            let is_timeout = matches!(
                err.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            );
            (format!("TLS handshake failed: {err}"), is_timeout)
        })?;
    }
    Ok(StreamOwned::new(conn, stream))
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes().all(|b| {
            matches!(
                b,
                b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.'
                | b'^' | b'_' | b'`' | b'|' | b'~'
                | b'0'..=b'9' | b'A'..=b'Z' | b'a'..=b'z'
            )
        })
}

fn is_valid_header_value(s: &str) -> bool {
    s.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f))
}

fn build_http1_request(
    method: &str,
    parsed: &ParsedUrl,
    content_type: Option<&str>,
    body: Option<&[u8]>,
    extra_headers: &[(&str, &str)],
) -> Result<Vec<u8>, String> {
    if !is_http_token(method) {
        return Err("invalid HTTP method".to_string());
    }
    if let Some(ct) = content_type
        && !is_valid_header_value(ct)
    {
        return Err("invalid Content-Type header value".to_string());
    }
    for &(k, v) in extra_headers {
        if k.is_empty() && v.is_empty() {
            continue;
        }
        if !is_http_token(k) {
            return Err("invalid HTTP header name".to_string());
        }
        if !is_valid_header_value(v) {
            return Err("invalid HTTP header value".to_string());
        }
    }

    let mut req = format!(
        "{method} {} HTTP/1.1\r\n\
         Host: {}\r\n\
         User-Agent: dcrtime-rs/0.1.0\r\n\
         Accept-Encoding: gzip\r\n\
         Connection: close\r\n",
        parsed.path_and_query,
        parsed.host_header()
    );
    if let Some(ct) = content_type
        && !ct.is_empty()
    {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Length: {}\r\n", b.len()));
    }
    for &(k, v) in extra_headers {
        if !k.is_empty() && !v.is_empty() {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    req.push_str("\r\n");
    Ok(req.into_bytes())
}

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
    context: &str,
) -> Result<String, String> {
    let mut buf = Vec::new();
    loop {
        let avail = reader
            .fill_buf()
            .map_err(|err| format!("failed to read {context}: {err}"))?;
        if avail.is_empty() {
            break;
        }
        if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
            let take = nl.saturating_add(1);
            if buf.len().saturating_add(take) > max_bytes {
                return Err(format!("{context} exceeds {max_bytes}-byte safety limit"));
            }
            buf.extend_from_slice(&avail[..take]);
            reader.consume(take);
            break;
        }
        let len = avail.len();
        if buf.len().saturating_add(len) > max_bytes {
            return Err(format!("{context} exceeds {max_bytes}-byte safety limit"));
        }
        buf.extend_from_slice(avail);
        reader.consume(len);
    }
    String::from_utf8(buf).map_err(|_| format!("non-UTF8 {context}"))
}

fn read_http_response<R: Read>(reader: R) -> Result<HttpResponse, String> {
    let mut buf_reader = BufReader::new(reader);
    let status_line = read_bounded_line(&mut buf_reader, MAX_HTTP_LINE_BYTES, "HTTP status")?;
    if status_line.is_empty() {
        return Err("connection closed before HTTP status line".to_string());
    }
    if !status_line.ends_with('\n') {
        return Err("unexpected EOF in HTTP status line".to_string());
    }
    let trimmed_status = status_line.trim();
    if trimmed_status.is_empty() {
        return Err("connection closed before HTTP status line".to_string());
    }
    let mut parts = trimmed_status.splitn(3, ' ');
    let _proto = parts.next();
    let status_str = parts
        .next()
        .ok_or_else(|| format!("malformed HTTP status line: {trimmed_status}"))?;
    let status = status_str
        .parse::<u16>()
        .map_err(|_| format!("malformed HTTP status code: {trimmed_status}"))?;
    let reason = parts.next().unwrap_or("");
    let status_text = if reason.is_empty() {
        status.to_string()
    } else {
        format!("{status} {reason}")
    };

    let mut chunked = false;
    let mut is_gzip = false;
    let mut content_len: Option<usize> = None;
    let mut content_type = String::new();
    let mut header_count = 0usize;

    loop {
        let line = read_bounded_line(&mut buf_reader, MAX_HTTP_LINE_BYTES, "HTTP header")?;
        if line.is_empty() {
            return Err("unexpected EOF while reading HTTP response headers".to_string());
        }
        if !line.ends_with('\n') {
            return Err("unexpected EOF in HTTP response header".to_string());
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        header_count = header_count.saturating_add(1);
        if header_count > MAX_HTTP_HEADERS {
            return Err(format!(
                "HTTP response exceeds {MAX_HTTP_HEADERS}-header safety limit"
            ));
        }
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val_raw = v.trim();
            let val_lower = val_raw.to_ascii_lowercase();
            if key == "transfer-encoding" && val_lower.contains("chunked") {
                chunked = true;
            } else if key == "content-encoding" && val_lower.contains("gzip") {
                is_gzip = true;
            } else if key == "content-length" {
                if val_lower.is_empty() || !val_lower.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("malformed Content-Length header: {val_raw}"));
                }
                let n = val_lower
                    .parse::<usize>()
                    .map_err(|_| format!("invalid Content-Length header: {val_raw}"))?;
                if let Some(prev) = content_len
                    && prev != n
                {
                    return Err("conflicting duplicate Content-Length headers".to_string());
                }
                content_len = Some(n);
            } else if key == "content-type" {
                content_type = val_raw.to_string();
            }
        }
    }

    let raw_body = if chunked {
        read_chunked_body(&mut buf_reader)?
    } else if let Some(len) = content_len {
        if len > MAX_BODY_BYTES {
            return Err("HTTP response exceeds maximum allowed size".to_string());
        }
        let mut out = vec![0u8; len];
        buf_reader
            .read_exact(&mut out)
            .map_err(|err| format!("failed to read HTTP body: {err}"))?;
        out
    } else {
        let mut out = Vec::new();
        buf_reader
            .take(u64::try_from(MAX_BODY_BYTES.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut out)
            .map_err(|err| format!("failed to read HTTP body: {err}"))?;
        if out.len() > MAX_BODY_BYTES {
            return Err("HTTP response exceeds maximum allowed size".to_string());
        }
        out
    };

    let body = if is_gzip && !raw_body.is_empty() {
        let gz = GzDecoder::new(&raw_body[..]);
        let mut out = Vec::new();
        gz.take(u64::try_from(MAX_BODY_BYTES.saturating_add(1)).unwrap_or(u64::MAX))
            .read_to_end(&mut out)
            .map_err(|err| format!("failed to decompress gzip body: {err}"))?;
        if out.len() > MAX_BODY_BYTES {
            return Err("HTTP gzip response exceeds maximum allowed size".to_string());
        }
        out
    } else {
        raw_body
    };

    Ok(HttpResponse {
        status,
        status_text,
        content_type,
        body,
    })
}

fn read_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let size_line = read_bounded_line(reader, MAX_HTTP_LINE_BYTES, "HTTP chunk size")?;
        if size_line.is_empty() || !size_line.ends_with('\n') {
            return Err("unexpected EOF in HTTP chunk size line".to_string());
        }
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("invalid chunk length: {hex_part}"));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| format!("invalid chunk length: {hex_part}"))?;
        if chunk_len == 0 {
            let mut trailer_count = 0usize;
            loop {
                let trailer = read_bounded_line(reader, MAX_HTTP_LINE_BYTES, "HTTP chunk trailer")?;
                if trailer.is_empty() || !trailer.ends_with('\n') {
                    return Err("unexpected EOF in HTTP chunk trailer".to_string());
                }
                if trailer == "\r\n" || trailer == "\n" {
                    break;
                }
                trailer_count = trailer_count.saturating_add(1);
                if trailer_count > MAX_HTTP_HEADERS {
                    return Err(format!(
                        "HTTP chunk trailers exceed {MAX_HTTP_HEADERS}-header safety limit"
                    ));
                }
            }
            break;
        }
        if out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err("chunked HTTP response exceeds maximum allowed size".to_string());
        }
        let start = out.len();
        out.resize(start.saturating_add(chunk_len), 0);
        reader
            .read_exact(&mut out[start..])
            .map_err(|err| format!("chunk data read failed: {err}"))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|err| format!("chunk CRLF read failed: {err}"))?;
        if crlf != *b"\r\n" {
            return Err("malformed HTTP chunk terminator".to_string());
        }
    }
    Ok(out)
}

struct PooledConn {
    sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    last_used: Instant,
}

/// Pure-Rust asynchronous HTTPS client built on `tokio-rustls` and `hyper`
/// HTTP/1.1 (used by `dcrtimed` in proxy mode to forward to `storehost`).
///
/// Maintains a small bounded pool of persistent HTTP/1.1 keep-alive connections
/// per upstream host and enforces an 8 MiB response size limit while streaming
/// response frames.
#[derive(Clone)]
pub struct AsyncHttpClient {
    tls_config: Arc<ClientConfig>,
    timeout: Duration,
    pool: Arc<Mutex<HashMap<String, Vec<PooledConn>>>>,
}

impl AsyncHttpClient {
    /// Creates an asynchronous HTTPS client with an explicit `rustls`
    /// [`ClientConfig`].
    #[must_use]
    pub fn with_tls_config(tls_config: Arc<ClientConfig>) -> Self {
        Self {
            tls_config,
            timeout: DEFAULT_HTTP_TIMEOUT,
            pool: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    #[cfg(test)]
    fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn pop_pooled(
        &self,
        pool_key: &str,
    ) -> Option<hyper::client::conn::http1::SendRequest<Full<Bytes>>> {
        let mut map = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let conns = map.get_mut(pool_key)?;
        while let Some(entry) = conns.pop() {
            if entry.last_used.elapsed() < IDLE_CONN_TTL && !entry.sender.is_closed() {
                return Some(entry.sender);
            }
        }
        map.remove(pool_key);
        None
    }

    fn put_pooled(
        &self,
        pool_key: String,
        sender: hyper::client::conn::http1::SendRequest<Full<Bytes>>,
    ) {
        if sender.is_closed() {
            return;
        }
        let mut map = self
            .pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(&pool_key) && map.len() >= MAX_POOL_HOSTS {
            return;
        }
        let conns = map.entry(pool_key).or_default();
        conns.retain(|c| c.last_used.elapsed() < IDLE_CONN_TTL && !c.sender.is_closed());
        if conns.len() < MAX_IDLE_CONNS_PER_HOST {
            conns.push(PooledConn {
                sender,
                last_used: Instant::now(),
            });
        }
    }

    async fn connect_http1(
        &self,
        addr: &str,
        host: &str,
    ) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>, String> {
        let server_name = server_name_for_host(host)?;
        let connector = TlsConnector::from(Arc::clone(&self.tls_config));
        let tcp = AsyncTcpStream::connect(addr)
            .await
            .map_err(|err| format!("connect {addr}: {err}"))?;
        let _ = tcp.set_nodelay(true);
        let tls = connector
            .connect(server_name, tcp)
            .await
            .map_err(|err| format!("TLS handshake with {addr}: {err}"))?;

        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|err| format!("HTTP/1 handshake with {addr}: {err}"))?;

        tokio::spawn(async move {
            let _ = conn.await;
        });

        Ok(sender)
    }

    /// Sends an HTTP/1.1 request over TLS to `url` and returns the full
    /// [`HttpResponse`].
    ///
    /// # Errors
    ///
    /// Returns an error on timeout, URL error, TCP/TLS failure, oversized
    /// response body, or HTTP error.
    pub async fn send(
        &self,
        method: http::Method,
        url: &str,
        content_type: Option<&str>,
        forwarded_for: Option<&str>,
        body: impl Into<Bytes>,
    ) -> Result<HttpResponse, String> {
        let resp = self
            .send_bytes(method, url, content_type, forwarded_for, body)
            .await?;
        Ok(HttpResponse {
            status: resp.status,
            status_text: resp.status_text,
            content_type: resp.content_type,
            body: resp.body.to_vec(),
        })
    }

    /// Sends an HTTP/1.1 request over TLS to `url` and returns the response with
    /// a zero-copy [`Bytes`] body.
    ///
    /// Automatic stale keep-alive reconnection is performed only for idempotent
    /// HTTP methods (per RFC 9112) so non-idempotent `POST` requests are never
    /// executed twice after an ambiguous upstream close.
    ///
    /// # Errors
    ///
    /// Returns an error on timeout, URL error, TCP/TLS failure, oversized
    /// response body, or HTTP error.
    pub async fn send_bytes(
        &self,
        method: http::Method,
        url: &str,
        content_type: Option<&str>,
        forwarded_for: Option<&str>,
        body: impl Into<Bytes>,
    ) -> Result<AsyncHttpResponse, String> {
        let parsed = parse_url(url)?;
        let addr = parsed.socket_addr();
        let pool_key = format!("{}:{}", parsed.host, parsed.port);
        let body_bytes = body.into();
        let client = self.clone();
        let content_type_owned = content_type.map(ToString::to_string);
        let forwarded_for_owned = forwarded_for.map(ToString::to_string);
        let can_retry = method.is_idempotent();
        let display_url = url.split('?').next().unwrap_or(url).to_string();

        tokio::time::timeout(self.timeout, async move {
            let build_req = |body_slice: Bytes| -> Result<http::Request<Full<Bytes>>, String> {
                let mut req_builder = http::Request::builder()
                    .method(method.clone())
                    .uri(&parsed.path_and_query)
                    .header(http::header::HOST, parsed.host_header());
                if let Some(ref ct) = content_type_owned
                    && !ct.is_empty()
                {
                    req_builder = req_builder.header(http::header::CONTENT_TYPE, ct.as_str());
                }
                if let Some(ref xff) = forwarded_for_owned
                    && !xff.is_empty()
                {
                    req_builder = req_builder.header("X-Forwarded-For", xff.as_str());
                }
                req_builder
                    .body(Full::new(body_slice))
                    .map_err(|err| format!("build HTTP request: {err}"))
            };

            // Try to reuse a healthy idle keep-alive connection from the pool first.
            let mut sender_and_reused: Option<(
                hyper::client::conn::http1::SendRequest<Full<Bytes>>,
                bool,
            )> = None;
            while let Some(mut candidate) = client.pop_pooled(&pool_key) {
                if candidate.ready().await.is_ok() {
                    sender_and_reused = Some((candidate, true));
                    break;
                }
            }

            let (mut sender, reused) = match sender_and_reused {
                Some(pair) => pair,
                None => {
                    let mut fresh = client.connect_http1(&addr, &parsed.host).await?;
                    fresh
                        .ready()
                        .await
                        .map_err(|err| format!("HTTP/1 connection not ready for {addr}: {err}"))?;
                    (fresh, false)
                }
            };

            let req = build_req(body_bytes.clone())?;
            let resp = match sender.send_request(req).await {
                Ok(resp) => resp,
                Err(err)
                    if reused
                        && can_retry
                        && (err.is_closed()
                            || err.is_incomplete_message()
                            || err.is_canceled()) =>
                {
                    // Stale keep-alive connection was closed by upstream; reconnect once.
                    let mut fresh = client.connect_http1(&addr, &parsed.host).await?;
                    fresh
                        .ready()
                        .await
                        .map_err(|e| format!("HTTP/1 connection not ready for {addr}: {e}"))?;
                    sender = fresh;
                    let retry_req = build_req(body_bytes)?;
                    sender
                        .send_request(retry_req)
                        .await
                        .map_err(|e| format!("send HTTP request to {addr}: {e}"))?
                }
                Err(err) => {
                    return Err(format!("send HTTP request to {addr}: {err}"));
                }
            };

            let status = resp.status().as_u16();
            let status_text = format!(
                "{status}{}",
                resp.status()
                    .canonical_reason()
                    .map(|r| format!(" {r}"))
                    .unwrap_or_default()
            );
            let content_type = resp
                .headers()
                .get(http::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();

            let server_wants_close = resp.version() == http::Version::HTTP_10
                || resp
                    .headers()
                    .get_all(http::header::CONNECTION)
                    .iter()
                    .filter_map(|v| v.to_str().ok())
                    .any(|v| {
                        v.split(',')
                            .any(|tok| tok.trim().eq_ignore_ascii_case("close"))
                    });

            if let Some(cl_val) = resp
                .headers()
                .get(http::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.trim().parse::<usize>().ok())
                && cl_val > MAX_BODY_BYTES
            {
                return Err("backend response exceeded safety limit".to_string());
            }

            let collected = Limited::new(resp.into_body(), MAX_BODY_BYTES)
                .collect()
                .await
                .map_err(|err| {
                    if err.is::<LengthLimitError>() {
                        "backend response exceeded safety limit".to_string()
                    } else {
                        format!("read response body from {addr}: {err}")
                    }
                })?
                .to_bytes();

            // Return the connection to the pool only after the response body is
            // completely drained and keep-alive remains permitted.
            if !server_wants_close && !sender.is_closed() {
                client.put_pooled(pool_key, sender);
            }

            Ok(AsyncHttpResponse {
                status,
                status_text,
                content_type,
                body: collected,
            })
        })
        .await
        .map_err(|_| format!("HTTP request to {display_url} timed out"))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_urls_and_rejects_injection() {
        let u = parse_url("https://time.decred.org:49152/v2/verify/batch").expect("parse");
        assert!(u.is_https);
        assert_eq!(u.host, "time.decred.org");
        assert_eq!(u.port, 49152);
        assert_eq!(u.path_and_query, "/v2/verify/batch");
        assert_eq!(u.host_header(), "time.decred.org:49152");

        let v6 = parse_url("http://[::1]:8080/api/tx/abc/out").expect("parse v6");
        assert!(!v6.is_https);
        assert_eq!(v6.host, "::1");
        assert_eq!(v6.port, 8080);
        assert_eq!(v6.socket_addr(), "[::1]:8080");

        assert!(parse_url("https://example.com/a\r\nX-Bad: 1").is_err());
    }

    #[test]
    fn decodes_json_error_payloads() {
        assert_eq!(
            extract_json_error(br#"{"error":"not authorized"}"#),
            Some("not authorized".to_string())
        );
        assert_eq!(extract_json_error(b"plain text"), None);
    }

    #[tokio::test]
    async fn async_http_client_reuses_connections_and_enforces_streaming_body_limit() {
        use std::convert::Infallible;
        use std::sync::atomic::{AtomicUsize, Ordering};

        use http::{Request, Response, StatusCode};
        use hyper::body::Incoming;
        use hyper::server::conn::http1 as hyper_h1;
        use hyper::service::service_fn;
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        use crate::cert::gen_cert_pair_pem;
        use crate::tls::{build_https_server_tls_config, build_pinned_client_tls_config};

        let (cert_pem, key_pem) =
            gen_cert_pair_pem("async-client-test", &["127.0.0.1".to_string()]).expect("cert");
        let srv_tls = build_https_server_tls_config(&cert_pem, &key_pem).expect("server tls");
        let acceptor = TlsAcceptor::from(srv_tls);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepted_count = Arc::new(AtomicUsize::new(0));
        let accepted_c = Arc::clone(&accepted_count);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                accepted_c.fetch_add(1, Ordering::SeqCst);
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    let Ok(tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let io = TokioIo::new(tls);
                    let svc = service_fn(|req: Request<Incoming>| async move {
                        let path = req.uri().path().to_string();
                        if path == "/huge" {
                            let payload = vec![b'x'; MAX_BODY_BYTES + 1024];
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .body(Full::new(Bytes::from(payload)))
                                    .unwrap(),
                            );
                        }
                        if path == "/close" {
                            return Ok::<_, Infallible>(
                                Response::builder()
                                    .status(StatusCode::OK)
                                    .header(http::header::CONNECTION, "close")
                                    .body(Full::new(Bytes::from_static(b"bye")))
                                    .unwrap(),
                            );
                        }
                        Ok::<_, Infallible>(
                            Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from_static(b"ok")))
                                .unwrap(),
                        )
                    });
                    let _ = hyper_h1::Builder::new().serve_connection(io, svc).await;
                });
            }
        });

        let cli_tls = build_pinned_client_tls_config(&cert_pem, None, Vec::new()).expect("cli tls");
        let client = AsyncHttpClient::with_tls_config(cli_tls);

        // Three consecutive keep-alive requests reuse a single TCP+TLS connection.
        for _ in 0..3 {
            let resp = client
                .send(
                    http::Method::GET,
                    &format!("https://{addr}/ping"),
                    None,
                    None,
                    Vec::new(),
                )
                .await
                .expect("ping");
            assert_eq!(resp.status, 200);
            assert_eq!(resp.body, b"ok");
        }
        assert_eq!(accepted_count.load(Ordering::SeqCst), 1);

        // A response with Connection: close is not returned to the pool; next call reconnects.
        let close_resp = client
            .send(
                http::Method::GET,
                &format!("https://{addr}/close"),
                None,
                None,
                Vec::new(),
            )
            .await
            .expect("close");
        assert_eq!(close_resp.body, b"bye");
        assert_eq!(accepted_count.load(Ordering::SeqCst), 1);

        let after_close = client
            .send(
                http::Method::GET,
                &format!("https://{addr}/ping"),
                None,
                None,
                Vec::new(),
            )
            .await
            .expect("after close");
        assert_eq!(after_close.body, b"ok");
        assert_eq!(accepted_count.load(Ordering::SeqCst), 2);

        // Oversized upstream body is rejected by streaming Limited check.
        let err = client
            .send(
                http::Method::GET,
                &format!("https://{addr}/huge"),
                None,
                None,
                Vec::new(),
            )
            .await
            .expect_err("oversized body must fail");
        assert_eq!(err, "backend response exceeded safety limit");

        srv_task.abort();
    }

    #[test]
    fn sync_http_client_rejects_crlf_injection_in_method_and_headers() {
        use std::net::TcpListener;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::thread;

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let hits_c = Arc::clone(&hits);
        listener.set_nonblocking(false).unwrap();

        let _srv = thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                hits_c.fetch_add(1, Ordering::SeqCst);
                let mut s = stream;
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
                let _ = s.flush();
            }
        });

        let client = SyncHttpClient::new(None, false).unwrap();
        let url = format!("http://{addr}/test");

        type Case<'a> = (&'a str, Option<&'a str>, &'a [(&'a str, &'a str)]);
        let cases: &[Case<'_>] = &[
            ("GET /evil HTTP/1.1\r\nX-Injected: 1", None, &[]),
            ("", None, &[]),
            ("POST", Some("application/json\r\nX-Injected: 1"), &[]),
            ("GET", None, &[("X-Bad\r\nHeader", "ok")]),
            ("GET", None, &[("X-Bad:Name", "ok")]),
            ("GET", None, &[("X-Ok", "val\r\nX-Injected: 1")]),
            ("GET", None, &[("X-Ok", "val\0nul")]),
        ];

        for &(method, ct, headers) in cases {
            let res = client.request(method, &url, ct, None, headers);
            assert!(
                res.is_err(),
                "expected CRLF/invalid HTTP component to be rejected for method={method:?}, ct={ct:?}, headers={headers:?}, got {res:?}"
            );
        }
        assert_eq!(
            hits.load(Ordering::SeqCst),
            0,
            "rejected requests must never open a TCP connection"
        );
    }

    #[test]
    fn read_http_response_rejects_premature_eof_in_headers() {
        // Connection drops after headers without the terminating blank CRLF line.
        let truncated_after_hdr = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n";
        let res1 = read_http_response(&truncated_after_hdr[..]);
        assert!(
            res1.is_err(),
            "premature EOF before blank header terminator must return Err, got {res1:?}"
        );

        // Connection drops mid-header line without trailing newline.
        let truncated_mid_hdr = b"HTTP/1.1 200 OK\r\nContent-Type: applicat";
        let res2 = read_http_response(&truncated_mid_hdr[..]);
        assert!(
            res2.is_err(),
            "premature EOF mid-header line must return Err, got {res2:?}"
        );

        // Valid empty-body response with terminating blank CRLF line still succeeds.
        let valid = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n";
        let ok = read_http_response(&valid[..]).expect("complete headers must succeed");
        assert_eq!(ok.status, 200);
        assert!(ok.body.is_empty());
    }

    #[test]
    fn read_http_response_rejects_signed_lengths_conflicting_cl_and_truncated_chunk_trailers() {
        // Signed Content-Length rejected.
        let plus_cl = b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok";
        assert!(read_http_response(&plus_cl[..]).is_err());

        // Conflicting duplicate Content-Length rejected.
        let dup_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 3\r\n\r\nok";
        assert!(read_http_response(&dup_cl[..]).is_err());

        // Signed chunk size rejected.
        let plus_chunk =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+2\r\nok\r\n0\r\n\r\n";
        assert!(read_http_response(&plus_chunk[..]).is_err());

        // Premature EOF immediately after 0\r\n (missing final blank CRLF) rejected.
        let trunc_trailer =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n";
        assert!(read_http_response(&trunc_trailer[..]).is_err());

        // Premature EOF mid-trailer without terminating blank line rejected.
        let mid_trailer =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Trail: 1\r\n";
        assert!(read_http_response(&mid_trailer[..]).is_err());

        // Valid chunked body with and without trailer headers succeeds.
        let valid_plain =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
        assert_eq!(
            read_http_response(&valid_plain[..])
                .expect("valid chunked")
                .body,
            b"ok"
        );
        let valid_trailer = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Trail: 1\r\n\r\n";
        assert_eq!(
            read_http_response(&valid_trailer[..])
                .expect("valid trailer")
                .body,
            b"ok"
        );
    }

    #[test]
    fn sanitize_error_body_strips_control_chars_and_truncates() {
        let raw = b"\x1b[31mboom\x00\r\nnext\tline";
        let sanitized = sanitize_error_body(raw, 64);
        assert_eq!(sanitized, "[31mboom   next line");
        assert!(!sanitized.chars().any(char::is_control));
        assert_eq!(sanitize_error_body(b"abcdefghij", 5), "abcde...");
    }

    #[tokio::test]
    async fn async_http_client_retries_only_idempotent_methods_and_redacts_timeout_query() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        use tokio::net::TcpListener;
        use tokio_rustls::TlsAcceptor;

        use crate::cert::gen_cert_pair_pem;
        use crate::tls::{build_https_server_tls_config, build_pinned_client_tls_config};

        let (cert_pem, key_pem) =
            gen_cert_pair_pem("async-retry-test", &["127.0.0.1".to_string()]).expect("cert");
        let srv_tls = build_https_server_tls_config(&cert_pem, &key_pem).expect("server tls");
        let acceptor = TlsAcceptor::from(srv_tls);

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let post_hits = Arc::new(AtomicUsize::new(0));
        let post_hits_c = Arc::clone(&post_hits);
        let retry_get_hits = Arc::new(AtomicUsize::new(0));
        let retry_get_hits_c = Arc::clone(&retry_get_hits);

        let srv_task = tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    break;
                };
                let acc = acceptor.clone();
                let post_c = Arc::clone(&post_hits_c);
                let get_c = Arc::clone(&retry_get_hits_c);
                tokio::spawn(async move {
                    let Ok(mut tls) = acc.accept(tcp).await else {
                        return;
                    };
                    let mut buf = [0u8; 4096];
                    while let Ok(n) = tls.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        let req_str = String::from_utf8_lossy(&buf[..n]);
                        let first_line = req_str.lines().next().unwrap_or("");
                        if first_line.starts_with("GET /warm ") {
                            let _ = tls
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await;
                        } else if first_line.starts_with("POST /submit ") {
                            post_c.fetch_add(1, Ordering::SeqCst);
                            // Send clean TLS close_notify (incomplete HTTP message) after receiving POST.
                            let _ = tls.shutdown().await;
                            break;
                        } else if first_line.starts_with("GET /retry-ok ") {
                            let hit = get_c.fetch_add(1, Ordering::SeqCst);
                            if hit == 0 {
                                // Cleanly close reused keep-alive socket on first attempt.
                                let _ = tls.shutdown().await;
                                break;
                            }
                            let _ = tls
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfixed")
                                .await;
                        } else if first_line.starts_with("GET /slow") {
                            tokio::time::sleep(Duration::from_secs(5)).await;
                            break;
                        } else {
                            break;
                        }
                    }
                });
            }
        });

        let cli_tls = build_pinned_client_tls_config(&cert_pem, None, Vec::new()).expect("cli tls");
        let client =
            AsyncHttpClient::with_tls_config(cli_tls).with_timeout(Duration::from_millis(200));

        // Warm the keep-alive pool, then send a non-idempotent POST that encounters an abrupt close.
        let warm = client
            .send_bytes(
                http::Method::GET,
                &format!("https://{addr}/warm"),
                None,
                None,
                Bytes::new(),
            )
            .await
            .expect("warm");
        assert_eq!(warm.status, 200);

        let post_res = client
            .send_bytes(
                http::Method::POST,
                &format!("https://{addr}/submit"),
                Some("application/json"),
                None,
                Bytes::from_static(b"{}"),
            )
            .await;
        assert!(post_res.is_err(), "abruptly closed POST must error");
        assert_eq!(
            post_hits.load(Ordering::SeqCst),
            1,
            "non-idempotent POST must not be retried on incomplete keep-alive close"
        );

        // Re-warm and confirm idempotent GET still retries once on stale keep-alive close.
        client
            .send_bytes(
                http::Method::GET,
                &format!("https://{addr}/warm"),
                None,
                None,
                Bytes::new(),
            )
            .await
            .expect("re-warm");
        let get_res = client
            .send_bytes(
                http::Method::GET,
                &format!("https://{addr}/retry-ok"),
                None,
                None,
                Bytes::new(),
            )
            .await
            .expect("idempotent GET should retry and succeed");
        assert_eq!(get_res.body.as_ref(), b"fixed");
        assert_eq!(retry_get_hits.load(Ordering::SeqCst), 2);

        // Timeout error must strip query string so secrets like ?apitoken=... never leak.
        let timeout_err = client
            .send_bytes(
                http::Method::GET,
                &format!("https://{addr}/slow?apitoken=super-secret-token"),
                None,
                None,
                Bytes::new(),
            )
            .await
            .expect_err("slow request must time out");
        assert!(timeout_err.contains("/slow"), "{timeout_err}");
        assert!(
            !timeout_err.contains("super-secret-token"),
            "timeout error leaked query secret: {timeout_err}"
        );

        srv_task.abort();
    }
}
