//! Pure-Rust RFC6455 WSS (WebSocket over TLS) byte-stream tunnel (`rustls 0.23` + `ring` RNG).
//!
//! Fail-closed by design:
//! - Rejects `ws://` and any non-`wss://` scheme.
//! - Verifies outer TLS certificate + SAN against the WSS host (`enable_sni = true`, ALPN `http/1.1`).
//! - Verifies HTTP `101 Switching Protocols` and RFC6455 `Sec-WebSocket-Accept` handshake digest.
//! - Preserves any leftover bytes read past `\r\n\r\n` for subsequent `Read` calls.
//! - Never logs raw `X-Stream-Token` credentials.

use std::io::{self, ErrorKind, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::Duration;

#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName};

const WS_MAGIC_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_HEADER_BYTES: usize = 32 * 1024;
const MAX_WS_WRITE_CHUNK: usize = 16 * 1024;
const MAX_WS_FRAME_PAYLOAD: usize = 16 * 1024 * 1024;
const MAX_CONTROL_PAYLOAD: usize = 125;

/// Trait for adjusting socket read timeouts through stream wrappers.
pub trait TimeoutControl {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()>;
}

impl TimeoutControl for TcpStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        TcpStream::set_read_timeout(self, dur)
    }
}

impl<S: TimeoutControl + Read + Write> TimeoutControl for StreamOwned<ClientConnection, S> {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.sock.set_read_timeout(dur)
    }
}

/// Parsed `wss://host[:port]/path` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WssEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub is_ipv6: bool,
}

impl WssEndpoint {
    /// Returns the HTTP/1.1 `Host` header value (omitting default port 443).
    pub fn host_header(&self) -> String {
        let formatted_host = if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == 443 {
            formatted_host
        } else {
            format!("{formatted_host}:{}", self.port)
        }
    }

    /// Returns a safe redacted display URL (`wss://host:port/path`).
    pub fn display_url(&self) -> String {
        let host_part = if self.is_ipv6 {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        format!("wss://{host_part}:{}{}", self.port, self.path)
    }
}

/// Strictly parses a `wss://host[:port][/path]` URL.
///
/// Rejects `ws://`, other schemes, empty host, invalid port, or control/whitespace characters.
pub fn parse_wss_url(raw: &str) -> Result<WssEndpoint, String> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
        format!("[WSS] Refusing URL '{trimmed}' without scheme; must use wss://")
    })?;

    if !scheme.eq_ignore_ascii_case("wss") {
        return Err(format!(
            "[WSS] Plaintext/unsupported scheme '{scheme}://' is forbidden; only wss:// is allowed"
        ));
    }

    if rest.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err("[WSS] Invalid whitespace or control character in wss:// URL".to_string());
    }

    let (authority, path) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let normalized_path = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, normalized_path)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err("[WSS] Empty host in wss:// URL".to_string());
    }
    if authority.contains('@') {
        return Err("[WSS] Userinfo (@) in wss:// URL is not supported".to_string());
    }

    let (host, port, is_ipv6) = if let Some(after_open) = authority.strip_prefix('[') {
        let (ip6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| format!("[WSS] Malformed IPv6 literal in '{authority}'"))?;
        if ip6.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(format!("[WSS] Invalid IPv6 address '[{ip6}]'"));
        }
        let port = if let Some(p_str) = tail.strip_prefix(':') {
            parse_valid_port(p_str)?
        } else if tail.is_empty() {
            443
        } else {
            return Err(format!("[WSS] Unexpected suffix '{tail}' after IPv6 host"));
        };
        (ip6.to_string(), port, true)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        if h.contains(':') {
            return Err(format!(
                "[WSS] IPv6 address must be bracketed in '{authority}'"
            ));
        }
        (h.to_string(), parse_valid_port(p_str)?, false)
    } else {
        (authority.to_string(), 443, false)
    };

    if host.is_empty() {
        return Err("[WSS] Empty host in wss:// URL".to_string());
    }

    // Validate ServerName early so invalid hostnames fail fast.
    let _ = server_name_for_wss_host(&host)?;

    Ok(WssEndpoint {
        host,
        port,
        path,
        is_ipv6,
    })
}

fn parse_valid_port(p_str: &str) -> Result<u16, String> {
    if p_str.is_empty() {
        return Err("[WSS] Empty port in wss:// URL".to_string());
    }
    let p: u16 = p_str
        .parse()
        .map_err(|_| format!("[WSS] Invalid port '{p_str}'"))?;
    if p == 0 {
        return Err("[WSS] Port must be 1..=65535".to_string());
    }
    Ok(p)
}

fn server_name_for_wss_host(host: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(ServerName::IpAddress(ip.into()))
    } else {
        ServerName::try_from(host.to_string())
            .map_err(|e| format!("[WSS] Invalid TLS host '{host}': {e}"))
    }
}

/// Builds the outer WSS `rustls 0.23` TLS config (`enable_sni = true`, ALPN `http/1.1`,
/// strict certificate + SAN verification via `webpki-roots`).
#[allow(deprecated)]
pub fn build_wss_tls_config(
    extra_roots: &[CertificateDer<'static>],
) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra_roots {
        roots
            .add(cert.clone())
            .map_err(|e| format!("[WSS] Invalid extra root certificate: {e}"))?;
    }

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("[WSS] Failed to configure TLS versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    config.enable_sni = true;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[allow(deprecated)]
fn fill_random_bytes(buf: &mut [u8]) -> io::Result<()> {
    default_provider()
        .secure_random
        .fill(buf)
        .map_err(|_| io::Error::new(ErrorKind::Other, "CSPRNG fill failed"))
}

/// Standard FIPS 180-4 SHA-1 (used strictly for RFC6455 `Sec-WebSocket-Accept` handshake).
pub fn sha1_digest(data: &[u8]) -> [u8; 20] {
    let mut h: [u32; 5] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in padded.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for t in 16..80 {
            w[t] = (w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16]).rotate_left(1);
        }

        let [mut a, mut b, mut c, mut d, mut e] = h;
        for (t, &wt) in w.iter().enumerate() {
            let (f, k) = match t {
                0..=19 => ((b & c) | ((!b) & d), 0x5A827999u32),
                20..=39 => (b ^ c ^ d, 0x6ED9EBA1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1BBCDCu32),
                _ => (b ^ c ^ d, 0xCA62C1D6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wt);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
    }

    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Standard RFC 4648 Base64 encoder.
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((input.len() + 2) / 3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);

        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3F) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Computes RFC6455 `Sec-WebSocket-Accept` from a client `Sec-WebSocket-Key`.
pub fn compute_websocket_accept(sec_websocket_key: &str) -> String {
    let mut combined = String::with_capacity(sec_websocket_key.len() + WS_MAGIC_GUID.len());
    combined.push_str(sec_websocket_key);
    combined.push_str(WS_MAGIC_GUID);
    let digest = sha1_digest(combined.as_bytes());
    base64_encode(&digest)
}

fn validate_token(token: &str) -> Result<(), String> {
    if token.contains('\r') || token.contains('\n') || token.contains('\0') {
        return Err("[WSS] Invalid control character in WebSocket token".to_string());
    }
    Ok(())
}

fn build_upgrade_request(endpoint: &WssEndpoint, sec_key: &str, token: Option<&str>) -> Vec<u8> {
    let mut req = format!(
        "GET {} HTTP/1.1\r\n\
         Host: {}\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Key: {sec_key}\r\n\
         Sec-WebSocket-Version: 13\r\n\
         User-Agent: Mozilla/5.0\r\n",
        endpoint.path,
        endpoint.host_header()
    );
    if let Some(tok) = token {
        if !tok.is_empty() {
            req.push_str("X-Stream-Token: ");
            req.push_str(tok);
            req.push_str("\r\n");
        }
    }
    req.push_str("\r\n");
    req.into_bytes()
}

fn parse_and_verify_upgrade_response(header_bytes: &[u8], expected_accept: &str) -> Result<(), String> {
    let header_str = std::str::from_utf8(header_bytes)
        .map_err(|_| "[WSS] Non-UTF8 HTTP upgrade response headers".to_string())?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "[WSS] Empty HTTP upgrade response".to_string())?;

    let mut status_parts = status_line.split_whitespace();
    let http_ver = status_parts.next().unwrap_or("");
    let status_code = status_parts.next().unwrap_or("");
    if !http_ver.eq_ignore_ascii_case("HTTP/1.1") || status_code != "101" {
        return Err(format!(
            "[WSS] Expected HTTP/1.1 101 Switching Protocols, got '{status_line}'"
        ));
    }

    let mut upgrade_ok = false;
    let mut connection_ok = false;
    let mut accept_val: Option<&str> = None;

    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name_trimmed = name.trim();
        let val_trimmed = value.trim();

        if name_trimmed.eq_ignore_ascii_case("upgrade") {
            if val_trimmed
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("websocket"))
            {
                upgrade_ok = true;
            }
        } else if name_trimmed.eq_ignore_ascii_case("connection") {
            if val_trimmed
                .split(',')
                .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
            {
                connection_ok = true;
            }
        } else if name_trimmed.eq_ignore_ascii_case("sec-websocket-accept") {
            accept_val = Some(val_trimmed);
        }
    }

    if !upgrade_ok {
        return Err("[WSS] Missing or invalid 'Upgrade: websocket' header".to_string());
    }
    if !connection_ok {
        return Err("[WSS] Missing or invalid 'Connection: Upgrade' header".to_string());
    }
    let Some(got_accept) = accept_val else {
        return Err("[WSS] Missing 'Sec-WebSocket-Accept' header".to_string());
    };
    if got_accept != expected_accept {
        return Err(format!(
            "[WSS] Invalid Sec-WebSocket-Accept (expected {expected_accept}, got {got_accept})"
        ));
    }

    Ok(())
}

/// Decoded single WebSocket frame.
enum DecodedFrame {
    Data { fin: bool, opcode: u8, payload: Vec<u8> },
    Ping(Vec<u8>),
    Pong,
    Close,
}

/// RFC6455 WebSocket stream exposing `std::io::Read + std::io::Write` as a raw byte pipe.
///
/// Handles frame masking on writes (<= 16 KiB binary frames), frame decoding (7/16/64-bit lengths),
/// `0x0` continuation frames, automatic masked `Pong (0xA)` replies to `Ping (0x9)`,
/// `Close (0x8)` -> `Ok(0)`, and preserves leftover bytes read past the HTTP `101` response.
pub struct WsByteStream<S: Read + Write> {
    inner: S,
    raw_buf: Vec<u8>,
    payload_buf: Vec<u8>,
    payload_pos: usize,
    expecting_continuation: bool,
    peer_closed: bool,
}

impl<S: Read + Write> WsByteStream<S> {
    /// Performs the RFC6455 HTTP/1.1 Upgrade handshake over an already-connected transport `inner`.
    pub fn handshake(
        mut inner: S,
        endpoint: &WssEndpoint,
        token: Option<&str>,
    ) -> Result<Self, String> {
        if let Some(tok) = token {
            validate_token(tok)?;
        }

        let mut key_raw = [0u8; 16];
        fill_random_bytes(&mut key_raw).map_err(|e| format!("[WSS] CSPRNG error: {e}"))?;
        let sec_key = base64_encode(&key_raw);
        let expected_accept = compute_websocket_accept(&sec_key);

        let req_bytes = build_upgrade_request(endpoint, &sec_key, token);
        inner
            .write_all(&req_bytes)
            .and_then(|_| inner.flush())
            .map_err(|e| format!("[WSS] Failed to send HTTP Upgrade request: {e}"))?;

        let mut resp_buf = Vec::with_capacity(2048);
        let mut chunk = [0u8; 1024];
        let header_end = loop {
            if let Some(pos) = find_header_terminator(&resp_buf) {
                break pos;
            }
            if resp_buf.len() >= MAX_HTTP_HEADER_BYTES {
                return Err("[WSS] HTTP upgrade response exceeded maximum header size".to_string());
            }
            match inner.read(&mut chunk) {
                Ok(0) => {
                    return Err("[WSS] Peer closed connection during WebSocket upgrade".to_string());
                }
                Ok(n) => resp_buf.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("[WSS] Read failed during WebSocket upgrade: {e}")),
            }
        };

        parse_and_verify_upgrade_response(&resp_buf[..header_end], &expected_accept)?;

        // Preserve any bytes already read past `\r\n\r\n` for subsequent WebSocket frame decoding.
        let leftover = resp_buf[header_end + 4..].to_vec();

        Ok(Self {
            inner,
            raw_buf: leftover,
            payload_buf: Vec::with_capacity(8192),
            payload_pos: 0,
            expecting_continuation: false,
            peer_closed: false,
        })
    }

    /// Sends a masked RFC6455 Ping (`0x9`) control frame and flushes the underlying stream.
    pub fn send_ping(&mut self) -> io::Result<()> {
        self.write_frame(0x9, b"")?;
        self.inner.flush()
    }

    /// Writes one masked RFC6455 frame (`FIN=1`) to `self.inner`.
    fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> io::Result<()> {
        let mut mask = [0u8; 4];
        fill_random_bytes(&mut mask)?;

        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push(0x80 | (opcode & 0x0F));

        let len = payload.len();
        if len <= 125 {
            frame.push(0x80 | (len as u8));
        } else if len <= 65535 {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);

        let offset = frame.len();
        frame.extend_from_slice(payload);
        for (i, b) in frame[offset..].iter_mut().enumerate() {
            *b ^= mask[i & 3];
        }

        self.inner.write_all(&frame)
    }

    /// Attempts to decode one complete WebSocket frame from `self.raw_buf`.
    /// Returns `Ok(None)` if more raw bytes are needed.
    fn try_decode_frame(&mut self) -> io::Result<Option<DecodedFrame>> {
        if self.raw_buf.len() < 2 {
            return Ok(None);
        }

        let b0 = self.raw_buf[0];
        let b1 = self.raw_buf[1];
        let fin = (b0 & 0x80) != 0;
        let rsv = b0 & 0x70;
        let opcode = b0 & 0x0F;
        if rsv != 0 {
            return Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unexpected WebSocket RSV bits: {rsv:#x}"),
            ));
        }

        let masked = (b1 & 0x80) != 0;
        let len7 = b1 & 0x7F;
        let mut cursor = 2usize;

        let payload_len: usize = match len7 {
            0..=125 => len7 as usize,
            126 => {
                if self.raw_buf.len() < cursor + 2 {
                    return Ok(None);
                }
                let n = u16::from_be_bytes([self.raw_buf[cursor], self.raw_buf[cursor + 1]]);
                cursor += 2;
                n as usize
            }
            127 => {
                if self.raw_buf.len() < cursor + 8 {
                    return Ok(None);
                }
                let n = u64::from_be_bytes([
                    self.raw_buf[cursor],
                    self.raw_buf[cursor + 1],
                    self.raw_buf[cursor + 2],
                    self.raw_buf[cursor + 3],
                    self.raw_buf[cursor + 4],
                    self.raw_buf[cursor + 5],
                    self.raw_buf[cursor + 6],
                    self.raw_buf[cursor + 7],
                ]);
                cursor += 8;
                if n > MAX_WS_FRAME_PAYLOAD as u64 {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        format!("WebSocket frame too large: {n} bytes"),
                    ));
                }
                n as usize
            }
            _ => unreachable!(),
        };

        let is_control = (opcode & 0x08) != 0;
        if is_control {
            if !fin {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "fragmented WebSocket control frame",
                ));
            }
            if payload_len > MAX_CONTROL_PAYLOAD {
                return Err(io::Error::new(
                    ErrorKind::InvalidData,
                    "WebSocket control frame payload > 125 bytes",
                ));
            }
        }

        let mask_len = if masked { 4 } else { 0 };
        let total_len = cursor + mask_len + payload_len;
        if self.raw_buf.len() < total_len {
            return Ok(None);
        }

        let mask = if masked {
            let m = [
                self.raw_buf[cursor],
                self.raw_buf[cursor + 1],
                self.raw_buf[cursor + 2],
                self.raw_buf[cursor + 3],
            ];
            cursor += 4;
            Some(m)
        } else {
            None
        };

        let mut payload = self.raw_buf[cursor..cursor + payload_len].to_vec();
        if let Some(m) = mask {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= m[i & 3];
            }
        }

        self.raw_buf.drain(..total_len);

        match opcode {
            0x0 | 0x1 | 0x2 => Ok(Some(DecodedFrame::Data {
                fin,
                opcode,
                payload,
            })),
            0x8 => Ok(Some(DecodedFrame::Close)),
            0x9 => Ok(Some(DecodedFrame::Ping(payload))),
            0xA => Ok(Some(DecodedFrame::Pong)),
            other => Err(io::Error::new(
                ErrorKind::InvalidData,
                format!("unsupported WebSocket opcode {other:#x}"),
            )),
        }
    }

    fn drain_payload_into(&mut self, out: &mut [u8]) -> usize {
        let avail = self.payload_buf.len() - self.payload_pos;
        let to_copy = avail.min(out.len());
        out[..to_copy].copy_from_slice(&self.payload_buf[self.payload_pos..self.payload_pos + to_copy]);
        self.payload_pos += to_copy;
        if self.payload_pos == self.payload_buf.len() {
            self.payload_buf.clear();
            self.payload_pos = 0;
        }
        to_copy
    }
}

impl<S: Read + Write + TimeoutControl> TimeoutControl for WsByteStream<S> {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(dur)
    }
}

impl<S: Read + Write> Read for WsByteStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.payload_pos < self.payload_buf.len() {
            return Ok(self.drain_payload_into(buf));
        }
        if self.peer_closed {
            return Ok(0);
        }

        let mut tmp = [0u8; 8192];
        loop {
            while let Some(frame) = self.try_decode_frame()? {
                match frame {
                    DecodedFrame::Data {
                        fin,
                        opcode,
                        payload,
                    } => {
                        if opcode == 0x0 {
                            if !self.expecting_continuation {
                                return Err(io::Error::new(
                                    ErrorKind::InvalidData,
                                    "unexpected WebSocket continuation frame",
                                ));
                            }
                            self.expecting_continuation = !fin;
                        } else {
                            if self.expecting_continuation {
                                return Err(io::Error::new(
                                    ErrorKind::InvalidData,
                                    "expected continuation frame before new data frame",
                                ));
                            }
                            self.expecting_continuation = !fin;
                        }
                        if !payload.is_empty() {
                            self.payload_buf.extend_from_slice(&payload);
                            return Ok(self.drain_payload_into(buf));
                        }
                    }
                    DecodedFrame::Ping(ping_payload) => {
                        self.write_frame(0xA, &ping_payload)?;
                        self.inner.flush()?;
                    }
                    DecodedFrame::Pong => {}
                    DecodedFrame::Close => {
                        self.peer_closed = true;
                        let _ = self.write_frame(0x8, b"");
                        let _ = self.inner.flush();
                        return Ok(0);
                    }
                }
            }

            match self.inner.read(&mut tmp) {
                Ok(0) => {
                    self.peer_closed = true;
                    return Ok(0);
                }
                Ok(n) => self.raw_buf.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
    }
}

impl<S: Read + Write> Write for WsByteStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        if self.peer_closed {
            return Err(io::Error::new(
                ErrorKind::BrokenPipe,
                "WebSocket stream already closed",
            ));
        }
        for chunk in buf.chunks(MAX_WS_WRITE_CHUNK) {
            self.write_frame(0x2, chunk)?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn find_header_terminator(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Connects directly over TCP + fail-closed outer `rustls` TLS (`enable_sni = true`,
/// ALPN `http/1.1`, SAN verification against `endpoint.host`) and performs the RFC6455 WSS upgrade.
pub fn connect_wss_tunnel(
    endpoint: &WssEndpoint,
    token: Option<&str>,
    tls_config: &Arc<ClientConfig>,
) -> Result<WsByteStream<StreamOwned<ClientConnection, TcpStream>>, String> {
    let addrs: Vec<_> = (endpoint.host.as_str(), endpoint.port)
        .to_socket_addrs()
        .map_err(|e| format!("[WSS] DNS resolution failed for {}:{} ({e})", endpoint.host, endpoint.port))?
        .collect();
    if addrs.is_empty() {
        return Err(format!(
            "[WSS] No IP addresses resolved for {}:{}",
            endpoint.host, endpoint.port
        ));
    }

    let mut tcp_opt = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(15)) {
            Ok(sock) => {
                let _ = sock.set_nodelay(true);
                let _ = sock.set_read_timeout(Some(Duration::from_secs(30)));
                let _ = sock.set_write_timeout(Some(Duration::from_secs(30)));
                tcp_opt = Some(sock);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        format!(
            "[WSS] TCP connect to {}:{} failed: {}",
            endpoint.host,
            endpoint.port,
            last_err.map(|e| e.to_string()).unwrap_or_default()
        )
    })?;

    let server_name = server_name_for_wss_host(&endpoint.host)?;
    let conn = ClientConnection::new(Arc::clone(tls_config), server_name)
        .map_err(|e| format!("[WSS] Outer TLS ClientConnection init failed: {e}"))?;
    let mut tls = StreamOwned::new(conn, tcp);

    while tls.conn.is_handshaking() {
        tls.conn
            .complete_io(&mut tls.sock)
            .map_err(|e| format!("[WSS] Outer TLS handshake failed: {e}"))?;
    }

    WsByteStream::handshake(tls, endpoint, token)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn encode_test_frame(fin: bool, opcode: u8, masked: bool, mask: [u8; 4], payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.push((if fin { 0x80 } else { 0x00 }) | (opcode & 0x0F));
        let mask_bit = if masked { 0x80 } else { 0x00 };
        if payload.len() <= 125 {
            out.push(mask_bit | (payload.len() as u8));
        } else if payload.len() <= 65535 {
            out.push(mask_bit | 126);
            out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            out.push(mask_bit | 127);
            out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        if masked {
            out.extend_from_slice(&mask);
            for (i, &b) in payload.iter().enumerate() {
                out.push(b ^ mask[i & 3]);
            }
        } else {
            out.extend_from_slice(payload);
        }
        out
    }

    fn read_test_frame<R: Read>(r: &mut R) -> (bool, u8, bool, Vec<u8>) {
        let mut hdr = [0u8; 2];
        r.read_exact(&mut hdr).unwrap();
        let fin = (hdr[0] & 0x80) != 0;
        let opcode = hdr[0] & 0x0F;
        let masked = (hdr[1] & 0x80) != 0;
        let len7 = hdr[1] & 0x7F;
        let len = match len7 {
            0..=125 => len7 as usize,
            126 => {
                let mut b = [0u8; 2];
                r.read_exact(&mut b).unwrap();
                u16::from_be_bytes(b) as usize
            }
            127 => {
                let mut b = [0u8; 8];
                r.read_exact(&mut b).unwrap();
                u64::from_be_bytes(b) as usize
            }
            _ => unreachable!(),
        };
        let mut mask = [0u8; 4];
        if masked {
            r.read_exact(&mut mask).unwrap();
        }
        let mut payload = vec![0u8; len];
        r.read_exact(&mut payload).unwrap();
        if masked {
            for (i, b) in payload.iter_mut().enumerate() {
                *b ^= mask[i & 3];
            }
        }
        (fin, opcode, masked, payload)
    }

    #[test]
    fn rejects_non_wss_and_invalid_urls() {
        assert!(parse_wss_url("ws://pool.example.com/ws").is_err());
        assert!(parse_wss_url("http://pool.example.com/ws").is_err());
        assert!(parse_wss_url("https://pool.example.com/ws").is_err());
        assert!(parse_wss_url("pool.example.com/ws").is_err());
        assert!(parse_wss_url("wss://").is_err());
        assert!(parse_wss_url("wss:///ws").is_err());
        assert!(parse_wss_url("wss://example.com:0/ws").is_err());
        assert!(parse_wss_url("wss://example.com:99999/ws").is_err());
        assert!(parse_wss_url("wss://example.com:abc/ws").is_err());

        let ep = parse_wss_url("wss://pool.example.com/stratum?v=1").unwrap();
        assert_eq!(ep.host, "pool.example.com");
        assert_eq!(ep.port, 443);
        assert_eq!(ep.path, "/stratum?v=1");
        assert_eq!(ep.host_header(), "pool.example.com");

        let ep_custom = parse_wss_url("WSS://pool.example.com:8443").unwrap();
        assert_eq!(ep_custom.port, 8443);
        assert_eq!(ep_custom.path, "/");
        assert_eq!(ep_custom.host_header(), "pool.example.com:8443");

        let ep_v6 = parse_wss_url("wss://[2001:db8::1]:9443/tunnel").unwrap();
        assert!(ep_v6.is_ipv6);
        assert_eq!(ep_v6.host, "2001:db8::1");
        assert_eq!(ep_v6.port, 9443);
        assert_eq!(ep_v6.host_header(), "[2001:db8::1]:9443");
    }

    #[test]
    fn rfc6455_websocket_accept_vector() {
        assert_eq!(
            compute_websocket_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        );
    }

    #[test]
    fn wss_tls_config_enables_sni_and_http11_alpn() {
        let cfg = build_wss_tls_config(&[]).unwrap();
        assert!(cfg.enable_sni);
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }

    #[test]
    fn masked_frame_roundtrip_including_16bit_and_64bit_lengths() {
        let ep = parse_wss_url("wss://127.0.0.1:443/ws").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            // Read upgrade request
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            while find_header_terminator(&req_buf).is_none() {
                let n = sock.read(&mut tmp).unwrap();
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let req_str = std::str::from_utf8(&req_buf).unwrap();
            let key = req_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim())
                })
                .unwrap();
            let accept = compute_websocket_accept(key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 upgrade: WebSocket\r\n\
                 connection: upgrade\r\n\
                 sec-websocket-accept: {accept}\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).unwrap();

            // Receive >16 KiB payload written in chunks <= 16 KiB, echo back as single large frame.
            let mut total_rx = Vec::new();
            while total_rx.len() < 70_000 {
                let (fin, opcode, masked, payload) = read_test_frame(&mut sock);
                assert!(fin);
                assert_eq!(opcode, 0x2);
                assert!(masked, "client-to-server frames MUST be masked");
                assert!(payload.len() <= MAX_WS_WRITE_CHUNK);
                total_rx.extend_from_slice(&payload);
            }
            // Echo back as 64-bit length frame (> 65535 bytes)
            let echo = encode_test_frame(true, 0x2, false, [0; 4], &total_rx);
            sock.write_all(&echo).unwrap();
            // Send Close frame
            let close = encode_test_frame(true, 0x8, false, [0; 4], &[]);
            sock.write_all(&close).unwrap();
        });

        let tcp = TcpStream::connect(addr).unwrap();
        let mut ws = WsByteStream::handshake(tcp, &ep, Some("secret-tok")).unwrap();

        let data: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        ws.write_all(&data).unwrap();
        ws.flush().unwrap();

        let mut received = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = ws.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            received.extend_from_slice(&buf[..n]);
        }
        assert_eq!(received, data);
        srv.join().unwrap();
    }

    #[test]
    fn ping_auto_pong_continuation_and_trailing_101_bytes_over_loopback() {
        let ep = parse_wss_url("wss://127.0.0.1:443/tunnel").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut req_buf = Vec::new();
            let mut tmp = [0u8; 512];
            while find_header_terminator(&req_buf).is_none() {
                let n = sock.read(&mut tmp).unwrap();
                req_buf.extend_from_slice(&tmp[..n]);
            }
            let req_str = std::str::from_utf8(&req_buf).unwrap();
            assert!(req_str.contains("X-Stream-Token: tok-123\r\n"));

            let key = req_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.trim().eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim())
                })
                .unwrap();
            let accept = compute_websocket_accept(key);

            // Coalesce 101 response + Ping frame + fragmented Binary (0x2 FIN=0) + Pong + Continuation (0x0 FIN=1)
            let mut combined = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\r\n"
            )
            .into_bytes();
            combined.extend_from_slice(&encode_test_frame(true, 0x9, false, [0; 4], b"hb1"));
            combined.extend_from_slice(&encode_test_frame(false, 0x2, false, [0; 4], b"hello "));
            combined.extend_from_slice(&encode_test_frame(true, 0xA, false, [0; 4], b"ignored"));
            combined.extend_from_slice(&encode_test_frame(true, 0x0, false, [0; 4], b"world!"));
            sock.write_all(&combined).unwrap();

            // Server MUST receive masked Pong(0xA) with "hb1"
            let (fin, op, masked, pong_payload) = read_test_frame(&mut sock);
            assert!(fin);
            assert_eq!(op, 0xA);
            assert!(masked);
            assert_eq!(pong_payload, b"hb1");

            // Also read client-initiated Ping(0x9)
            let (fin2, op2, masked2, ping_payload) = read_test_frame(&mut sock);
            assert!(fin2);
            assert_eq!(op2, 0x9);
            assert!(masked2);
            assert!(ping_payload.is_empty());

            // Close cleanly
            sock.write_all(&encode_test_frame(true, 0x8, false, [0; 4], &[]))
                .unwrap();
        });

        let tcp = TcpStream::connect(addr).unwrap();
        let mut ws = WsByteStream::handshake(tcp, &ep, Some("tok-123")).unwrap();

        let mut msg = vec![0u8; 12];
        ws.read_exact(&mut msg).unwrap();
        assert_eq!(&msg, b"hello world!");

        ws.send_ping().unwrap();
        let mut eof_buf = [0u8; 16];
        assert_eq!(ws.read(&mut eof_buf).unwrap(), 0);

        srv.join().unwrap();
    }

    #[test]
    fn rejects_bad_upgrade_status_and_bad_accept_digest() {
        assert!(parse_and_verify_upgrade_response(
            b"HTTP/1.1 403 Forbidden\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        )
        .is_err());

        assert!(parse_and_verify_upgrade_response(
            b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: WRONG=\r\n",
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        )
        .is_err());

        assert!(parse_and_verify_upgrade_response(
            b"HTTP/1.1 101 Switching Protocols\r\nUPGRADE: WebSocket\r\nCONNECTION: keep-alive, Upgrade\r\nSEC-WEBSOCKET-ACCEPT: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n",
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        )
        .is_ok());
    }

    #[test]
    fn preserves_partial_frame_across_wouldblock_reads() {
        struct SplitMock {
            chunks: std::collections::VecDeque<io::Result<Vec<u8>>>,
            written: Vec<u8>,
        }
        impl Read for SplitMock {
            fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                match self.chunks.pop_front() {
                    Some(Ok(data)) => {
                        let n = data.len().min(buf.len());
                        buf[..n].copy_from_slice(&data[..n]);
                        if n < data.len() {
                            self.chunks.push_front(Ok(data[n..].to_vec()));
                        }
                        Ok(n)
                    }
                    Some(Err(e)) => Err(e),
                    None => Ok(0),
                }
            }
        }
        impl Write for SplitMock {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.written.extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let frame = encode_test_frame(true, 0x2, false, [0; 4], b"split-payload");
        let mut chunks = std::collections::VecDeque::new();
        chunks.push_back(Ok(frame[..3].to_vec()));
        chunks.push_back(Err(io::Error::new(ErrorKind::WouldBlock, "timeout")));
        chunks.push_back(Ok(frame[3..].to_vec()));

        let mut ws = WsByteStream {
            inner: SplitMock {
                chunks,
                written: Vec::new(),
            },
            raw_buf: Vec::new(),
            payload_buf: Vec::new(),
            payload_pos: 0,
            expecting_continuation: false,
            peer_closed: false,
        };

        let mut out = [0u8; 32];
        let err = ws.read(&mut out).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::WouldBlock);
        let n = ws.read(&mut out).unwrap();
        assert_eq!(&out[..n], b"split-payload");
    }
}
