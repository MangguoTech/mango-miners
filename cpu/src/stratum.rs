//! Fail-closed pure-Rust Stratum-over-TLS (`rustls 0.23` + `ring` + `webpki-roots`) client
//! matching `tnn-miner-mango` (`net_xelis_stratum.cpp`) Kryptex XEL JSON-RPC & 112B blob layout.

use std::collections::HashMap;
use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

#[allow(deprecated)]
use rustls::crypto::ring::default_provider;
use rustls::{ClientConfig, ClientConnection, RootCertStore, StreamOwned};
use rustls_pki_types::{CertificateDer, ServerName};
use serde_json::{json, Value};

use crate::ffi::XELIS_V3_TEMPLATE_SIZE;
use crate::target::{format_nonce_le_hex, hex_decode_into, target_from_difficulty};
use crate::ws_tunnel::{
    build_wss_tls_config, connect_wss_tunnel, TimeoutControl, WsByteStream, WssEndpoint,
};

const SUBSCRIBE_ID: u64 = 1;
const AUTHORIZE_ID: u64 = 2;
const JOB_TIMEOUT_SECS: u64 = 90;
const WS_PING_INTERVAL_SECS: u64 = 30;
const MAX_PACKET_BUFFER: usize = 1024 * 1024;

#[derive(Clone)]
pub struct WssTunnelConfig {
    pub endpoint: WssEndpoint,
    pub token: Option<String>,
}

impl std::fmt::Debug for WssTunnelConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WssTunnelConfig")
            .field("endpoint", &self.endpoint)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

enum TransportStream {
    Direct(TcpStream),
    Wss(WsByteStream<StreamOwned<ClientConnection, TcpStream>>),
}

impl Read for TransportStream {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Self::Direct(s) => s.read(buf),
            Self::Wss(ws) => ws.read(buf),
        }
    }
}

impl Write for TransportStream {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Direct(s) => s.write(buf),
            Self::Wss(ws) => ws.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Self::Direct(s) => s.flush(),
            Self::Wss(ws) => ws.flush(),
        }
    }
}

impl TransportStream {
    fn set_read_timeout(&mut self, dur: Option<Duration>) -> std::io::Result<()> {
        match self {
            Self::Direct(s) => s.set_read_timeout(dur),
            Self::Wss(ws) => TimeoutControl::set_read_timeout(ws, dur),
        }
    }

    fn send_ws_ping(&mut self) -> std::io::Result<()> {
        match self {
            Self::Direct(_) => Ok(()),
            Self::Wss(ws) => ws.send_ping(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StratumEndpoint {
    pub host: String,
    pub port: u16,
    pub verify_host: String,
}

impl StratumEndpoint {
    pub fn display_addr(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

#[derive(Debug, Clone)]
pub struct MiningJob {
    pub seq: u64,
    pub job_id: String,
    pub template: [u8; XELIS_V3_TEMPLATE_SIZE],
    pub difficulty: u64,
    pub target_le: [u64; 4],
    pub submit_user: String,
}

#[derive(Debug, Clone)]
pub struct ShareSubmission {
    pub submit_user: String,
    pub job_id: String,
    pub nonce: u64,
}

pub struct SharedMinerState {
    pub rig_name: String,
    pub pool_display: String,
    pub wallet: String,
    pub arch_name: String,
    pub threads: usize,
    pub started_at: Instant,
    pub abort: AtomicBool,
    pub connected: AtomicBool,
    pub job_seq: AtomicU64,
    pub current_job: RwLock<Option<Arc<MiningJob>>>,
    pub total_hashes: AtomicU64,
    pub accepted_shares: AtomicU64,
    pub rejected_shares: AtomicU64,
    pub difficulty: AtomicU64,
    pub pool_latency_ms: AtomicU64,
    hashrate_1m_bits: AtomicU64,
    hashrate_1h_bits: AtomicU64,
}

impl SharedMinerState {
    pub fn new(
        rig_name: String,
        pool_display: String,
        wallet: String,
        arch_name: String,
        threads: usize,
    ) -> Self {
        Self {
            rig_name,
            pool_display,
            wallet,
            arch_name,
            threads,
            started_at: Instant::now(),
            abort: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            job_seq: AtomicU64::new(0),
            current_job: RwLock::new(None),
            total_hashes: AtomicU64::new(0),
            accepted_shares: AtomicU64::new(0),
            rejected_shares: AtomicU64::new(0),
            difficulty: AtomicU64::new(0),
            pool_latency_ms: AtomicU64::new(0),
            hashrate_1m_bits: AtomicU64::new(0.0_f64.to_bits()),
            hashrate_1h_bits: AtomicU64::new(0.0_f64.to_bits()),
        }
    }

    pub fn set_hashrates(&self, h1m: f64, h1h: f64) {
        self.hashrate_1m_bits
            .store(h1m.to_bits(), Ordering::Relaxed);
        self.hashrate_1h_bits
            .store(h1h.to_bits(), Ordering::Relaxed);
    }

    pub fn hashrate_1m(&self) -> f64 {
        f64::from_bits(self.hashrate_1m_bits.load(Ordering::Relaxed))
    }

    pub fn hashrate_1h(&self) -> f64 {
        f64::from_bits(self.hashrate_1h_bits.load(Ordering::Relaxed))
    }
}

/// Parses and validates `--daemon-address` + `--port` + `--tls-verify-host`.
///
/// Enforces fail-closed TLS: only `stratum+ssl://` and `stratum+tls://` are accepted.
/// `stratum+tcp://` and schemeless endpoints are rejected.
pub fn parse_stratum_endpoint(
    daemon_address: &str,
    port_override: Option<u16>,
    tls_verify_host: Option<&str>,
) -> Result<StratumEndpoint, String> {
    let trimmed = daemon_address.trim();
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(|| {
        format!(
            "[TLS] Refusing endpoint '{trimmed}' without TLS scheme; use stratum+ssl:// or stratum+tls://"
        )
    })?;

    let scheme_lower = scheme.to_ascii_lowercase();
    match scheme_lower.as_str() {
        "stratum+ssl" | "stratum+tls" => {}
        "stratum+tcp" => {
            return Err(
                "[TLS] Plaintext Xelis Stratum (stratum+tcp://) is disabled; use stratum+ssl://"
                    .to_string(),
            );
        }
        _ => {
            return Err(format!(
                "[TLS] Unsupported Stratum scheme '{scheme}://'; use stratum+ssl:// or stratum+tls://"
            ));
        }
    }

    let authority = rest.split('/').next().unwrap_or("").trim();
    if authority.is_empty() {
        return Err("[TLS] Missing host in --daemon-address".to_string());
    }

    let (host, url_port) = if let Some(after_open) = authority.strip_prefix('[') {
        let (ip6, tail) = after_open
            .split_once(']')
            .ok_or_else(|| format!("[TLS] Malformed IPv6 host in '{authority}'"))?;
        let p = if let Some(port_str) = tail.strip_prefix(':') {
            Some(
                port_str
                    .parse::<u16>()
                    .map_err(|_| format!("[TLS] Invalid port '{port_str}'"))?,
            )
        } else if tail.is_empty() {
            None
        } else {
            return Err(format!("[TLS] Unexpected suffix '{tail}' after IPv6 host"));
        };
        (ip6.to_string(), p)
    } else if let Some((h, p_str)) = authority.rsplit_once(':') {
        let p = p_str
            .parse::<u16>()
            .map_err(|_| format!("[TLS] Invalid port '{p_str}'"))?;
        (h.to_string(), Some(p))
    } else {
        (authority.to_string(), None)
    };

    if host.is_empty() {
        return Err("[TLS] Empty pool hostname".to_string());
    }

    let port = port_override
        .or(url_port)
        .ok_or_else(|| "[TLS] Missing pool port (specify :PORT or --port)".to_string())?;
    if port == 0 {
        return Err("[TLS] Port must be 1..=65535".to_string());
    }

    let verify_host = match tls_verify_host.map(str::trim).filter(|s| !s.is_empty()) {
        Some(vh) => vh.to_string(),
        None => {
            if host.parse::<IpAddr>().is_ok() {
                return Err(format!(
                    "[TLS] Refusing TLS connection to IP {host} without --tls-verify-host"
                ));
            }
            host.clone()
        }
    };

    Ok(StratumEndpoint {
        host,
        port,
        verify_host,
    })
}

pub fn server_name_for_host(host: &str) -> Result<ServerName<'static>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        Ok(ServerName::IpAddress(ip.into()))
    } else {
        ServerName::try_from(host.to_string())
            .map_err(|e| format!("[TLS] Invalid TLS verify host '{host}': {e}"))
    }
}

/// Builds a `rustls 0.23` client config with `ring` CryptoProvider, `webpki-roots`,
/// strict certificate + SAN verification, and `enable_sni = false`.
#[allow(deprecated)]
pub fn build_tls_config(extra_roots: &[CertificateDer<'static>]) -> Result<Arc<ClientConfig>, String> {
    let provider = Arc::new(default_provider());
    let mut roots = RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    for cert in extra_roots {
        roots
            .add(cert.clone())
            .map_err(|e| format!("[TLS] Invalid extra root certificate: {e}"))?;
    }

    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("[TLS] Failed to configure TLS versions: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();

    config.enable_sni = false;
    Ok(Arc::new(config))
}

/// Mutable Stratum protocol state for one connection, maintaining the 112-byte
/// (224 hex-char) Xelis template identically to `tnn-miner-mango`.
pub struct StratumSession {
    endpoint: StratumEndpoint,
    wallet: String,
    worker: String,
    password: String,
    template_hex: [u8; XELIS_V3_TEMPLATE_SIZE * 2],
    job_id: Option<String>,
    job_height: u64,
    difficulty: u64,
    next_submit_id: u64,
    pending_submits: HashMap<u64, Instant>,
    printed_connected_banner: bool,
    pub last_job_at: Instant,
}

impl StratumSession {
    pub fn new(endpoint: StratumEndpoint, wallet: String, worker: String, password: String) -> Self {
        Self {
            endpoint,
            wallet,
            worker,
            password,
            template_hex: [b'0'; XELIS_V3_TEMPLATE_SIZE * 2],
            job_id: None,
            job_height: 0,
            difficulty: 0,
            next_submit_id: 1000,
            pending_submits: HashMap::new(),
            printed_connected_banner: false,
            last_job_at: Instant::now(),
        }
    }

    fn is_kryptex_style(&self) -> bool {
        self.wallet.contains('/') || self.wallet.starts_with("krx")
    }

    pub fn submit_user(&self) -> &str {
        if self.is_kryptex_style() || self.worker.is_empty() {
            &self.wallet
        } else {
            &self.worker
        }
    }

    pub fn subscribe_json(&self) -> Value {
        json!({
            "id": SUBSCRIBE_ID,
            "method": "mining.subscribe",
            "params": [crate::MINER_USER_AGENT, ["xel/v3"]]
        })
    }

    pub fn authorize_json(&self) -> Value {
        if self.is_kryptex_style() {
            json!({
                "id": AUTHORIZE_ID,
                "method": "mining.authorize",
                "params": [self.wallet, self.password]
            })
        } else {
            json!({
                "id": AUTHORIZE_ID,
                "method": "mining.authorize",
                "params": [self.wallet, self.worker, self.password]
            })
        }
    }

    pub fn next_submit_json(&mut self, sub: &ShareSubmission) -> Value {
        let id = self.next_submit_id;
        self.next_submit_id += 1;
        self.pending_submits.insert(id, Instant::now());
        json!({
            "id": id,
            "method": "mining.submit",
            "params": [
                sub.submit_user,
                sub.job_id,
                format_nonce_le_hex(sub.nonce)
            ]
        })
    }

    pub fn decode_template(&self) -> Result<[u8; XELIS_V3_TEMPLATE_SIZE], String> {
        let hex_str = std::str::from_utf8(&self.template_hex)
            .map_err(|e| format!("non-utf8 template hex: {e}"))?;
        let mut out = [0u8; XELIS_V3_TEMPLATE_SIZE];
        hex_decode_into(hex_str, &mut out)?;
        Ok(out)
    }

    fn publish_job(&self, shared: &SharedMinerState) -> Result<(), String> {
        let Some(ref job_id) = self.job_id else {
            return Ok(());
        };
        let template = self.decode_template()?;
        let seq = shared.job_seq.fetch_add(1, Ordering::AcqRel) + 1;
        let diff = self.difficulty;
        let job = Arc::new(MiningJob {
            seq,
            job_id: job_id.clone(),
            template,
            difficulty: diff,
            target_le: target_from_difficulty(diff),
            submit_user: self.submit_user().to_string(),
        });
        shared.difficulty.store(diff, Ordering::Relaxed);
        if let Ok(mut guard) = shared.current_job.write() {
            *guard = Some(job);
        }
        shared.connected.store(true, Ordering::Release);
        Ok(())
    }

    /// Processes a single JSON-RPC line from the server.
    /// Returns `(maybe_pong_reply, response_id_if_response)`.
    pub fn handle_line(
        &mut self,
        line: &str,
        shared: Option<&SharedMinerState>,
        quiet: bool,
    ) -> Result<(Option<String>, Option<u64>), String> {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Ok((None, None));
        }
        if trimmed == "ping~{}" {
            return Ok((Some("pong~{}\n".to_string()), None));
        }

        let rpc: Value =
            serde_json::from_str(trimmed).map_err(|e| format!("JSON parse error: {e}"))?;
        let obj = rpc
            .as_object()
            .ok_or_else(|| "JSON-RPC packet is not an object".to_string())?;

        if let Some(method_val) = obj.get("method") {
            let method = method_val
                .as_str()
                .ok_or_else(|| "method is not a string".to_string())?;

            if method == "mining.ping" {
                let id_val = obj.get("id").cloned().unwrap_or(Value::Null);
                let pong = json!({
                    "id": id_val,
                    "method": "mining.pong"
                });
                return Ok((Some(format!("{pong}\n")), None));
            }

            self.handle_notification(method, obj, shared, quiet)?;
            return Ok((None, None));
        }

        let resp_id = obj.get("id").and_then(Value::as_u64);
        if let Some(id) = resp_id {
            self.handle_response(id, obj, shared, quiet)?;
        }
        Ok((None, resp_id))
    }

    fn handle_notification(
        &mut self,
        method: &str,
        obj: &serde_json::Map<String, Value>,
        shared: Option<&SharedMinerState>,
        quiet: bool,
    ) -> Result<(), String> {
        let params = obj
            .get("params")
            .and_then(Value::as_array)
            .ok_or_else(|| format!("missing params array in {method}"))?;

        match method {
            "mining.notify" => {
                if self.job_height > 0
                    && params.get(4).and_then(Value::as_bool) == Some(false)
                {
                    self.last_job_at = Instant::now();
                    return Ok(());
                }

                let job_id = params
                    .first()
                    .and_then(Value::as_str)
                    .ok_or_else(|| "mining.notify missing params[0] jobId".to_string())?;
                let ts_str = params
                    .get(1)
                    .and_then(Value::as_str)
                    .ok_or_else(|| "mining.notify missing params[1] timestamp".to_string())?;
                let header_str = params
                    .get(2)
                    .and_then(Value::as_str)
                    .ok_or_else(|| "mining.notify missing params[2] header".to_string())?;

                self.last_job_at = Instant::now();

                // [64..80]: zero-left-padded big-endian timestamp hex
                self.template_hex[64..80].fill(b'0');
                let ts_bytes = ts_str.as_bytes();
                if !ts_bytes.is_empty() && ts_bytes.len() <= 16 {
                    let start = 64 + 16 - ts_bytes.len();
                    self.template_hex[start..80].copy_from_slice(ts_bytes);
                }

                // [0..64]: 32-byte header work hash
                if header_str.len() >= 64 {
                    self.template_hex[0..64].copy_from_slice(&header_str.as_bytes()[..64]);
                }

                self.job_id = Some(job_id.to_string());
                self.job_height += 1;

                if !quiet {
                    println!("Stratum: new job received (id={job_id})");
                    if !self.printed_connected_banner {
                        self.printed_connected_banner = true;
                        println!(
                            "Mining at: {} to wallet {}",
                            self.endpoint.display_addr(),
                            self.wallet
                        );
                        println!("Dev fee: 0.00% of your hashrate");
                    }
                }

                if let Some(s) = shared {
                    self.publish_job(s)?;
                }
            }
            "mining.set_difficulty" => {
                let diff_val = params
                    .first()
                    .ok_or_else(|| "mining.set_difficulty missing params[0]".to_string())?;
                let parsed_diff = if let Some(u) = diff_val.as_u64() {
                    u
                } else if let Some(i) = diff_val.as_i64() {
                    u64::try_from(i).unwrap_or(0)
                } else if let Some(f) = diff_val.as_f64() {
                    if f > 0.0 {
                        f as u64
                    } else {
                        0
                    }
                } else {
                    0
                };

                if parsed_diff > 0 {
                    self.difficulty = parsed_diff;
                    if !quiet {
                        println!("[XELIS-SSL] Difficulty set to {parsed_diff}");
                    }
                    if let Some(s) = shared {
                        self.publish_job(s)?;
                    }
                }
            }
            "mining.set_extranonce" => {
                let en_str = params
                    .first()
                    .and_then(Value::as_str)
                    .ok_or_else(|| "mining.set_extranonce missing params[0]".to_string())?;
                let en_len = en_str.len().min(64);
                self.template_hex[96..160].fill(b'0');
                if en_len > 0 {
                    self.template_hex[96..96 + en_len].copy_from_slice(&en_str.as_bytes()[..en_len]);
                }
                self.job_height += 1;
                if let Some(s) = shared {
                    self.publish_job(s)?;
                }
            }
            "mining.print" => {
                let level = params.first().and_then(Value::as_u64).unwrap_or(0);
                if level != 3 && !quiet {
                    let msg = params.get(1).and_then(Value::as_str).unwrap_or("");
                    let label = match level {
                        0 => "INFO",
                        1 => "WARNING",
                        2 => "ERROR",
                        _ => "MSG",
                    };
                    println!("Stratum {label}: {msg}");
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn handle_response(
        &mut self,
        id: u64,
        obj: &serde_json::Map<String, Value>,
        shared: Option<&SharedMinerState>,
        quiet: bool,
    ) -> Result<(), String> {
        match id {
            SUBSCRIBE_ID => {
                let result = obj
                    .get("result")
                    .and_then(Value::as_array)
                    .ok_or_else(|| format!("mining.subscribe failed: {obj:?}"))?;
                let extra_nonce_str = result.get(1).and_then(Value::as_str).unwrap_or("");
                let en_len = result
                    .get(2)
                    .and_then(Value::as_i64)
                    .unwrap_or(0)
                    .clamp(0, 32) as usize;
                let pub_key_str = result.get(3).and_then(Value::as_str).unwrap_or("");

                self.template_hex[96..160].fill(b'0');
                if en_len > 0 && extra_nonce_str.len() >= en_len * 2 {
                    self.template_hex[96..96 + en_len * 2]
                        .copy_from_slice(&extra_nonce_str.as_bytes()[..en_len * 2]);
                }
                if pub_key_str.len() >= 64 {
                    self.template_hex[160..224].copy_from_slice(&pub_key_str.as_bytes()[..64]);
                }
                if !quiet {
                    println!("[XELIS-SSL] Subscribed (extra_nonce_bytes={en_len})");
                }
            }
            AUTHORIZE_ID => {
                let ok = obj
                    .get("result")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                if !ok {
                    let err_msg = obj
                        .get("error")
                        .and_then(|e| e.get("message").or(Some(e)))
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "authorization rejected".to_string());
                    return Err(format!("[XELIS-SSL] Authorize failed: {err_msg}"));
                }
                if !quiet {
                    println!("[XELIS-SSL] Authorized worker {}", self.submit_user());
                }
            }
            other => {
                if let Some(sent_at) = self.pending_submits.remove(&other) {
                    let rtt = sent_at.elapsed().as_millis().max(1) as u64;
                    if let Some(s) = shared {
                        s.pool_latency_ms.store(rtt, Ordering::Relaxed);
                    }
                    let accepted = obj
                        .get("result")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    if accepted {
                        if let Some(s) = shared {
                            s.accepted_shares.fetch_add(1, Ordering::Relaxed);
                        }
                        if !quiet {
                            println!("Stratum: share accepted ({rtt} ms)");
                        }
                    } else {
                        if let Some(s) = shared {
                            s.rejected_shares.fetch_add(1, Ordering::Relaxed);
                        }
                        let err_msg = obj
                            .get("error")
                            .and_then(|e| e.get("message").and_then(Value::as_str))
                            .unwrap_or("Unknown error");
                        if !quiet {
                            eprintln!("Stratum: share rejected: {err_msg}");
                        }
                    }
                }
            }
        }
        Ok(())
    }
}

fn connect_direct_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
    // Direct connection only; proxy environment variables (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY)
    // are strictly ignored.
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("DNS resolution failed for {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("No IP addresses resolved for {host}:{port}"));
    }

    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(15)) {
            Ok(sock) => {
                let _ = sock.set_nodelay(true);
                let _ = sock.set_write_timeout(Some(Duration::from_secs(30)));
                let _ = sock.set_read_timeout(Some(Duration::from_secs(30)));
                return Ok(sock);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(format!(
        "TCP connect to {host}:{port} failed: {}",
        last_err.map(|e| e.to_string()).unwrap_or_default()
    ))
}

fn complete_tls_handshake<T: Read + Write>(
    stream: &mut StreamOwned<ClientConnection, T>,
) -> Result<(String, String), String> {
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .map_err(|e| format!("[TLS] Handshake failed: {e}"))?;
    }
    let proto = stream
        .conn
        .protocol_version()
        .map(|v| format!("{v:?}"))
        .unwrap_or_else(|| "TLS".to_string());
    let cipher = stream
        .conn
        .negotiated_cipher_suite()
        .map(|c| format!("{:?}", c.suite()))
        .unwrap_or_else(|| "UNKNOWN".to_string());
    Ok((proto, cipher))
}

fn write_json_line<T: Read + Write>(
    stream: &mut StreamOwned<ClientConnection, T>,
    val: &Value,
) -> Result<(), String> {
    let mut line = serde_json::to_string(val).map_err(|e| format!("JSON serialize: {e}"))?;
    line.push('\n');
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("TLS write failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("TLS flush failed: {e}"))?;
    Ok(())
}

fn wait_for_response_id<T: Read + Write>(
    stream: &mut StreamOwned<ClientConnection, T>,
    read_buf: &mut Vec<u8>,
    session: &mut StratumSession,
    shared: &SharedMinerState,
    wanted_id: u64,
) -> Result<(), String> {
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(30);

    loop {
        if shared.abort.load(Ordering::Relaxed) {
            return Err("aborted".to_string());
        }
        if Instant::now() >= deadline {
            return Err(format!("timed out waiting for Stratum response id={wanted_id}"));
        }

        while let Some(pos) = read_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = read_buf.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            let (pong, resp_id) = session.handle_line(&line, Some(shared), false)?;
            if let Some(p) = pong {
                stream
                    .write_all(p.as_bytes())
                    .and_then(|_| stream.flush())
                    .map_err(|e| format!("TLS pong write failed: {e}"))?;
            }
            if resp_id == Some(wanted_id) {
                return Ok(());
            }
        }

        match stream.read(&mut chunk) {
            Ok(0) => return Err("Stratum server closed connection during handshake".to_string()),
            Ok(n) => {
                if read_buf.len() + n > MAX_PACKET_BUFFER {
                    return Err("Stratum packet buffer overflow".to_string());
                }
                read_buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(format!("TLS read error during handshake: {e}")),
        }
    }
}

fn run_single_session(
    endpoint: &StratumEndpoint,
    wss_tunnel: Option<(&WssTunnelConfig, &Arc<ClientConfig>)>,
    wallet: &str,
    worker: &str,
    password: &str,
    tls_config: &Arc<ClientConfig>,
    shared: &Arc<SharedMinerState>,
    submit_rx: &Receiver<ShareSubmission>,
) -> Result<(), String> {
    let server_name = server_name_for_host(&endpoint.verify_host)?;
    let (transport, via_wss) = match wss_tunnel {
        Some((wss_cfg, wss_tls_cfg)) => {
            let ws = connect_wss_tunnel(
                &wss_cfg.endpoint,
                wss_cfg.token.as_deref(),
                wss_tls_cfg,
            )?;
            println!(
                "[WSS] Tunnel connected {} (token={}, verified=true)",
                wss_cfg.endpoint.display_url(),
                wss_cfg.token.is_some()
            );
            (TransportStream::Wss(ws), true)
        }
        None => {
            let tcp = connect_direct_tcp(&endpoint.host, endpoint.port)?;
            (TransportStream::Direct(tcp), false)
        }
    };
    let conn = ClientConnection::new(Arc::clone(tls_config), server_name)
        .map_err(|e| format!("[TLS] ClientConnection init failed: {e}"))?;
    let mut stream = StreamOwned::new(conn, transport);

    let (proto, cipher) = complete_tls_handshake(&mut stream)?;
    println!(
        "[TLS] Connected {}:{} ({}{} {} sni=\"\" verify_host=\"{}\" verified=true)",
        endpoint.host,
        endpoint.port,
        if via_wss { "via=wss " } else { "" },
        proto,
        cipher,
        endpoint.verify_host
    );

    let mut session = StratumSession::new(
        endpoint.clone(),
        wallet.to_string(),
        worker.to_string(),
        password.to_string(),
    );
    let mut read_buf = Vec::with_capacity(8192);

    // Clear stale shares queued while disconnected.
    while submit_rx.try_recv().is_ok() {}

    // 1. Subscribe
    write_json_line(&mut stream, &session.subscribe_json())?;
    wait_for_response_id(&mut stream, &mut read_buf, &mut session, shared, SUBSCRIBE_ID)?;

    // 2. Authorize
    write_json_line(&mut stream, &session.authorize_json())?;
    wait_for_response_id(&mut stream, &mut read_buf, &mut session, shared, AUTHORIZE_ID)?;

    session.last_job_at = Instant::now();
    let mut last_ws_ping = Instant::now();

    // Short read timeout so outbound shares flush within <= 50ms on a single TLS owner thread.
    let _ = stream
        .sock
        .set_read_timeout(Some(Duration::from_millis(50)));

    let mut chunk = [0u8; 4096];
    while !shared.abort.load(Ordering::Relaxed) {
        while let Ok(sub) = submit_rx.try_recv() {
            let msg = session.next_submit_json(&sub);
            write_json_line(&mut stream, &msg)?;
        }

        if via_wss && last_ws_ping.elapsed() >= Duration::from_secs(WS_PING_INTERVAL_SECS) {
            stream
                .sock
                .send_ws_ping()
                .map_err(|e| format!("[WSS] Keepalive ping failed: {e}"))?;
            last_ws_ping = Instant::now();
        }

        if session.last_job_at.elapsed().as_secs() > JOB_TIMEOUT_SECS {
            return Err("Stratum job timeout (90s)".to_string());
        }

        while let Some(pos) = read_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = read_buf.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            match session.handle_line(&line, Some(shared), false) {
                Ok((Some(pong), _)) => {
                    stream
                        .write_all(pong.as_bytes())
                        .and_then(|_| stream.flush())
                        .map_err(|e| format!("TLS pong write failed: {e}"))?;
                }
                Ok((None, _)) => {}
                Err(e) => {
                    eprintln!("[XELIS-SSL] Line handling error: {e}");
                }
            }
        }

        match stream.read(&mut chunk) {
            Ok(0) => return Err("Stratum connection closed by peer".to_string()),
            Ok(n) => {
                if read_buf.len() + n > MAX_PACKET_BUFFER {
                    return Err("Stratum packet buffer overflow".to_string());
                }
                read_buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(format!("TLS read error: {e}")),
        }
    }

    Ok(())
}

/// Spawns the background Stratum TLS client thread and returns the share submission channel.
pub fn spawn_stratum_client(
    endpoint: StratumEndpoint,
    wss_tunnel: Option<WssTunnelConfig>,
    wallet: String,
    worker: String,
    password: String,
    shared: Arc<SharedMinerState>,
) -> Result<(Sender<ShareSubmission>, std::thread::JoinHandle<()>), String> {
    let tls_config = build_tls_config(&[])?;
    let wss_tls_config = if wss_tunnel.is_some() {
        Some(build_wss_tls_config(&[])?)
    } else {
        None
    };
    let (tx, rx) = mpsc::channel::<ShareSubmission>();

    let handle = std::thread::Builder::new()
        .name("stratum-tls".to_string())
        .spawn(move || {
            let mut backoff_secs = 2u64;
            while !shared.abort.load(Ordering::Relaxed) {
                let session_start = Instant::now();
                let wss_ref = match (&wss_tunnel, &wss_tls_config) {
                    (Some(cfg), Some(tls)) => Some((cfg, tls)),
                    _ => None,
                };
                match run_single_session(
                    &endpoint,
                    wss_ref,
                    &wallet,
                    &worker,
                    &password,
                    &tls_config,
                    &shared,
                    &rx,
                ) {
                    Ok(()) => break,
                    Err(e) => {
                        shared.connected.store(false, Ordering::Release);
                        if shared.abort.load(Ordering::Relaxed) {
                            break;
                        }
                        if session_start.elapsed() > Duration::from_secs(60) {
                            backoff_secs = 2;
                        }
                        eprintln!(
                            "[XELIS-SSL] Disconnected ({e}); reconnecting in {backoff_secs}s..."
                        );
                        let mut waited = 0u64;
                        while waited < backoff_secs * 10 && !shared.abort.load(Ordering::Relaxed) {
                            std::thread::sleep(Duration::from_millis(100));
                            waited += 1;
                        }
                        backoff_secs = (backoff_secs * 2).min(30);
                    }
                }
            }
            shared.connected.store(false, Ordering::Release);
        })
        .map_err(|e| format!("failed to spawn stratum-tls thread: {e}"))?;

    Ok((tx, handle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_plaintext_and_missing_verify_host_on_ip() {
        assert!(parse_stratum_endpoint("stratum+tcp://pool.example.com:8019", None, None).is_err());
        assert!(parse_stratum_endpoint("pool.example.com:8019", None, None).is_err());
        assert!(parse_stratum_endpoint("stratum+ssl://203.0.113.10:8019", None, None).is_err());

        let ok_ip = parse_stratum_endpoint(
            "stratum+ssl://203.0.113.10",
            Some(8019),
            Some("xel.kryptex.network"),
        )
        .unwrap();
        assert_eq!(ok_ip.host, "203.0.113.10");
        assert_eq!(ok_ip.port, 8019);
        assert_eq!(ok_ip.verify_host, "xel.kryptex.network");

        let ok_dns = parse_stratum_endpoint("stratum+tls://xel.kryptex.network:8019", None, None)
            .unwrap();
        assert_eq!(ok_dns.verify_host, "xel.kryptex.network");
    }

    #[test]
    fn tls_config_disables_sni() {
        let cfg = build_tls_config(&[]).unwrap();
        assert!(!cfg.enable_sni);
    }

    #[test]
    fn kryptex_stratum_112b_template_assembly_exact() {
        let ep = parse_stratum_endpoint(
            "stratum+ssl://203.0.113.10:8019",
            None,
            Some("xel.kryptex.network"),
        )
        .unwrap();
        let mut sess = StratumSession::new(
            ep,
            "krxXJ123/rig1".to_string(),
            String::new(),
            "x".to_string(),
        );

        let sub_req = sess.subscribe_json();
        assert_eq!(sub_req["method"], "mining.subscribe");
        assert_eq!(sub_req["params"][1][0], "xel/v3");

        let auth_req = sess.authorize_json();
        assert_eq!(auth_req["method"], "mining.authorize");
        assert_eq!(auth_req["params"], json!(["krxXJ123/rig1", "x"]));

        // Subscribe response: extranonce = "aabbccdd" (4 bytes), pubkey = 32 * 0x11
        let pubkey = "11".repeat(32);
        let sub_resp = json!({
            "id": 1,
            "result": ["sub1", "aabbccdd", 4, pubkey]
        })
        .to_string();
        sess.handle_line(&sub_resp, None, true).unwrap();

        // Set difficulty
        let diff_msg = json!({
            "method": "mining.set_difficulty",
            "params": [200000]
        })
        .to_string();
        sess.handle_line(&diff_msg, None, true).unwrap();
        assert_eq!(sess.difficulty, 200000);

        // Notify with 11-char timestamp (odd length) and 64-char header hash
        let header = "22".repeat(32);
        let notify_msg = json!({
            "method": "mining.notify",
            "params": ["job42", "193b5a7c123", header, true]
        })
        .to_string();
        sess.handle_line(&notify_msg, None, true).unwrap();

        let tpl = sess.decode_template().unwrap();
        assert_eq!(&tpl[0..32], &[0x22u8; 32]);
        // Timestamp "00000193b5a7c123"
        assert_eq!(
            &tpl[32..40],
            &[0x00, 0x00, 0x01, 0x93, 0xb5, 0xa7, 0xc1, 0x23]
        );
        // Nonce slot zeroed in template
        assert_eq!(&tpl[40..48], &[0u8; 8]);
        // Extranonce 4 bytes at [48..52], zero-padded through [80]
        assert_eq!(&tpl[48..52], &[0xaa, 0xbb, 0xcc, 0xdd]);
        assert_eq!(&tpl[52..80], &[0u8; 28]);
        // Pool pubkey at [80..112]
        assert_eq!(&tpl[80..112], &[0x11u8; 32]);

        // Set extranonce updates [48..80]
        let en_msg = json!({
            "method": "mining.set_extranonce",
            "params": ["deadbeefcafebabe"]
        })
        .to_string();
        sess.handle_line(&en_msg, None, true).unwrap();
        let tpl2 = sess.decode_template().unwrap();
        assert_eq!(
            &tpl2[48..56],
            &[0xde, 0xad, 0xbe, 0xef, 0xca, 0xfe, 0xba, 0xbe]
        );
        assert_eq!(&tpl2[56..80], &[0u8; 24]);

        // Submit JSON format
        let submit = sess.next_submit_json(&ShareSubmission {
            submit_user: sess.submit_user().to_string(),
            job_id: "job42".to_string(),
            nonce: 0x0102030405060708,
        });
        assert_eq!(submit["method"], "mining.submit");
        assert_eq!(
            submit["params"],
            json!(["krxXJ123/rig1", "job42", "0807060504030201"])
        );
    }
}
