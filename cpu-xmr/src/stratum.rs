//! Fail-closed pure-Rust Monero CryptoNote JSON-RPC 2.0 Stratum-over-TLS (`rustls 0.23` + `ring`)
//! with optional pure-Rust RFC6455 `:443 WSS` outer stealth tunnel.

use std::collections::{HashMap, HashSet};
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

use crate::randomx::RxEngine;
use crate::target::{
    format_nonce32_hex, hex_decode_into, hex_decode_vec, hex_encode_lower, RxTarget,
    CRYPTONOTE_MIN_BLOB_LEN,
};
use crate::ws_tunnel::{
    build_wss_tls_config, connect_wss_tunnel, TimeoutControl, WsByteStream, WssEndpoint,
};

const LOGIN_ID: u64 = 1;
const JOB_TIMEOUT_SECS: u64 = 240;
const KEEPALIVED_INTERVAL_SECS: u64 = 60;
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
    pub rx_epoch: u64,
    pub job_id: String,
    pub blob: Vec<u8>,
    pub target: RxTarget,
    #[allow(dead_code)]
    pub height: u64,
}

#[derive(Debug, Clone)]
pub struct ShareSubmission {
    pub job_id: String,
    pub nonce: u32,
    pub result_hash: [u8; 32],
}

pub struct SharedMinerState {
    pub rig_name: String,
    pub pool_display: String,
    pub wallet: String,
    pub threads: usize,
    pub started_at: Instant,
    pub abort: AtomicBool,
    pub connected: AtomicBool,
    pub epoch_paused: AtomicBool,
    pub job_seq: AtomicU64,
    pub current_job: RwLock<Option<Arc<MiningJob>>>,
    pub arch_label: RwLock<String>,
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
        arch_label: String,
        threads: usize,
    ) -> Self {
        Self {
            rig_name,
            pool_display,
            wallet,
            threads,
            started_at: Instant::now(),
            abort: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            epoch_paused: AtomicBool::new(false),
            job_seq: AtomicU64::new(0),
            current_job: RwLock::new(None),
            arch_label: RwLock::new(arch_label),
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

    pub fn set_arch_label(&self, label: String) {
        if let Ok(mut g) = self.arch_label.write() {
            *g = label;
        }
    }

    pub fn arch_label_string(&self) -> String {
        self.arch_label
            .read()
            .map(|g| g.clone())
            .unwrap_or_else(|_| "rx/0".to_string())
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
                "[TLS] Plaintext Monero Stratum (stratum+tcp://) is disabled; use stratum+ssl://"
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

#[derive(Debug, Clone)]
pub struct ParsedCryptoNoteJob {
    pub job_id: String,
    pub blob: Vec<u8>,
    pub seed_hash: [u8; 32],
    pub target: RxTarget,
    pub height: u64,
}

pub fn parse_cryptonote_job_value(v: &Value) -> Result<ParsedCryptoNoteJob, String> {
    let obj = v
        .as_object()
        .ok_or_else(|| "CryptoNote job is not a JSON object".to_string())?;

    if let Some(algo) = obj.get("algo").and_then(Value::as_str) {
        if !algo.eq_ignore_ascii_case("rx/0") && !algo.eq_ignore_ascii_case("randomx") {
            return Err(format!("unsupported RandomX pool algo '{algo}'"));
        }
    }

    let job_id = obj
        .get("job_id")
        .and_then(Value::as_str)
        .ok_or_else(|| "job missing job_id".to_string())?
        .to_string();
    let blob_hex = obj
        .get("blob")
        .and_then(Value::as_str)
        .ok_or_else(|| "job missing blob".to_string())?;
    let seed_hex = obj
        .get("seed_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| "job missing seed_hash".to_string())?;
    let target_hex = obj
        .get("target")
        .and_then(Value::as_str)
        .ok_or_else(|| "job missing target".to_string())?;
    let height = obj.get("height").and_then(Value::as_u64).unwrap_or(0);

    let blob = hex_decode_vec(blob_hex.trim())?;
    if blob.len() < CRYPTONOTE_MIN_BLOB_LEN {
        return Err(format!(
            "CryptoNote blob too short ({} bytes < {CRYPTONOTE_MIN_BLOB_LEN})",
            blob.len()
        ));
    }

    let mut seed_hash = [0u8; 32];
    hex_decode_into(seed_hex.trim(), &mut seed_hash)?;
    let target = RxTarget::from_hex(target_hex)?;

    Ok(ParsedCryptoNoteJob {
        job_id,
        blob,
        seed_hash,
        target,
        height,
    })
}

pub struct CryptoNoteSession {
    endpoint: StratumEndpoint,
    wallet: String,
    worker: String,
    password: String,
    session_id: Option<String>,
    next_req_id: u64,
    pending_submits: HashMap<u64, Instant>,
    pending_keepalived: HashSet<u64>,
    printed_connected_banner: bool,
    pub last_job_at: Instant,
    pub last_tx_at: Instant,
}

impl CryptoNoteSession {
    pub fn new(endpoint: StratumEndpoint, wallet: String, worker: String, password: String) -> Self {
        let now = Instant::now();
        Self {
            endpoint,
            wallet,
            worker,
            password,
            session_id: None,
            next_req_id: 100,
            pending_submits: HashMap::new(),
            pending_keepalived: HashSet::new(),
            printed_connected_banner: false,
            last_job_at: now,
            last_tx_at: now,
        }
    }

    pub fn effective_login(&self) -> String {
        if self.wallet.contains('/') || self.wallet.contains('.') || self.worker.is_empty() {
            self.wallet.clone()
        } else {
            format!("{}.{}", self.wallet, self.worker)
        }
    }

    pub fn login_json(&self) -> Value {
        let mut params = serde_json::Map::new();
        params.insert("login".to_string(), json!(self.effective_login()));
        params.insert("pass".to_string(), json!(self.password));
        params.insert("agent".to_string(), json!(crate::MINER_USER_AGENT));
        params.insert("algo".to_string(), json!(["rx/0"]));
        if !self.worker.is_empty() {
            params.insert("rig_id".to_string(), json!(self.worker));
        }
        json!({
            "id": LOGIN_ID,
            "jsonrpc": "2.0",
            "method": "login",
            "params": Value::Object(params)
        })
    }

    pub fn next_keepalived_json(&mut self) -> Option<Value> {
        let sid = self.session_id.as_ref()?.clone();
        let id = self.next_req_id;
        self.next_req_id += 1;
        self.pending_keepalived.insert(id);
        self.last_tx_at = Instant::now();
        Some(json!({
            "id": id,
            "jsonrpc": "2.0",
            "method": "keepalived",
            "params": { "id": sid }
        }))
    }

    pub fn next_submit_json(&mut self, sub: &ShareSubmission) -> Option<Value> {
        let sid = self.session_id.as_ref()?.clone();
        let id = self.next_req_id;
        self.next_req_id += 1;
        self.pending_submits.insert(id, Instant::now());
        self.last_tx_at = Instant::now();
        Some(json!({
            "id": id,
            "jsonrpc": "2.0",
            "method": "submit",
            "params": {
                "id": sid,
                "job_id": sub.job_id,
                "nonce": format_nonce32_hex(sub.nonce),
                "result": hex_encode_lower(&sub.result_hash)
            }
        }))
    }

    fn apply_parsed_job(
        &mut self,
        parsed: ParsedCryptoNoteJob,
        rx_engine: Option<&RxEngine>,
        shared: Option<&SharedMinerState>,
        quiet: bool,
    ) -> Result<(), String> {
        self.last_job_at = Instant::now();

        let rx_epoch = if let Some(engine) = rx_engine {
            // Only pause workers when seed_hash actually transitions across an active epoch.
            let prev_epoch = engine.current_epoch();
            let will_reinit = prev_epoch > 0 && engine.needs_reinit(&parsed.seed_hash);
            if will_reinit {
                if let Some(s) = shared {
                    s.epoch_paused.store(true, Ordering::Release);
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let res = engine.ensure_seed(&parsed.seed_hash);
            if will_reinit {
                if let Some(s) = shared {
                    s.epoch_paused.store(false, Ordering::Release);
                }
            }
            let (ep, summary, arch_label, switched) = res?;
            if let Some(s) = shared {
                s.set_arch_label(arch_label);
            }
            if (switched || prev_epoch == 0) && !quiet {
                println!(
                    "[RX] Epoch {ep} ready: seed={}..{} | {}",
                    hex_encode_lower(&parsed.seed_hash[..6]),
                    hex_encode_lower(&parsed.seed_hash[28..32]),
                    summary
                );
            }
            ep
        } else {
            1
        };

        if !quiet {
            println!(
                "Stratum: new job (id={} height={} diff={})",
                parsed.job_id, parsed.height, parsed.target.difficulty
            );
            if !self.printed_connected_banner {
                self.printed_connected_banner = true;
                println!(
                    "Mining at: {} to wallet {}",
                    self.endpoint.display_addr(),
                    self.effective_login()
                );
                println!("Dev fee: 0.00% of your hashrate");
            }
        }

        if let Some(s) = shared {
            let seq = s.job_seq.fetch_add(1, Ordering::AcqRel) + 1;
            let diff = parsed.target.difficulty;
            let job = Arc::new(MiningJob {
                seq,
                rx_epoch,
                job_id: parsed.job_id,
                blob: parsed.blob,
                target: parsed.target,
                height: parsed.height,
            });
            s.difficulty.store(diff, Ordering::Relaxed);
            if let Ok(mut guard) = s.current_job.write() {
                *guard = Some(job);
            }
            s.connected.store(true, Ordering::Release);
        }

        Ok(())
    }

    pub fn handle_line(
        &mut self,
        line: &str,
        rx_engine: Option<&RxEngine>,
        shared: Option<&SharedMinerState>,
        quiet: bool,
    ) -> Result<Option<u64>, String> {
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            return Ok(None);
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
            if method == "job" {
                let params = obj
                    .get("params")
                    .ok_or_else(|| "job notification missing params".to_string())?;
                if let Some(sid) = params.get("id").and_then(Value::as_str) {
                    if !sid.is_empty() {
                        self.session_id = Some(sid.to_string());
                    }
                }
                let parsed = parse_cryptonote_job_value(params)?;
                self.apply_parsed_job(parsed, rx_engine, shared, quiet)?;
            }
            return Ok(None);
        }

        let resp_id = obj.get("id").and_then(Value::as_u64);
        if let Some(id) = resp_id {
            match id {
                LOGIN_ID => {
                    if let Some(err) = obj.get("error").filter(|v| !v.is_null()) {
                        return Err(format!("[XMR-SSL] Login rejected: {err}"));
                    }
                    let result = obj
                        .get("result")
                        .and_then(Value::as_object)
                        .ok_or_else(|| format!("[XMR-SSL] Missing result in login response: {obj:?}"))?;
                    let sid = result
                        .get("id")
                        .and_then(Value::as_str)
                        .ok_or_else(|| "[XMR-SSL] Login response missing result.id".to_string())?;
                    self.session_id = Some(sid.to_string());
                    if !quiet {
                        println!("[XMR-SSL] Logged in (session_id={sid}, user={})", self.effective_login());
                    }
                    if let Some(job_val) = result.get("job").filter(|v| !v.is_null()) {
                        let parsed = parse_cryptonote_job_value(job_val)?;
                        self.apply_parsed_job(parsed, rx_engine, shared, quiet)?;
                    }
                }
                other => {
                    if self.pending_keepalived.remove(&other) {
                        return Ok(Some(other));
                    }
                    if let Some(sent_at) = self.pending_submits.remove(&other) {
                        let rtt = sent_at.elapsed().as_millis().max(1) as u64;
                        if let Some(s) = shared {
                            s.pool_latency_ms.store(rtt, Ordering::Relaxed);
                        }
                        let err_val = obj.get("error").filter(|v| !v.is_null());
                        let status_ok = obj
                            .get("result")
                            .and_then(|r| r.get("status").and_then(Value::as_str))
                            .map(|st| st.eq_ignore_ascii_case("ok"))
                            .unwrap_or(false);
                        let ok = err_val.is_none() && (status_ok || obj.get("result").map(|v| !v.is_null()).unwrap_or(false));
                        if ok {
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
                            let msg = err_val
                                .map(|e| {
                                    e.get("message")
                                        .and_then(Value::as_str)
                                        .map(|s| s.to_string())
                                        .unwrap_or_else(|| e.to_string())
                                })
                                .unwrap_or_else(|| "unknown error".to_string());
                            if !quiet {
                                eprintln!("Stratum: share rejected: {msg}");
                            }
                        }
                    }
                }
            }
        }

        Ok(resp_id)
    }
}

fn connect_direct_tcp(host: &str, port: u16) -> Result<TcpStream, String> {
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

fn wait_for_login_response<T: Read + Write>(
    stream: &mut StreamOwned<ClientConnection, T>,
    read_buf: &mut Vec<u8>,
    session: &mut CryptoNoteSession,
    rx_engine: &RxEngine,
    shared: &SharedMinerState,
) -> Result<(), String> {
    let mut chunk = [0u8; 4096];
    let deadline = Instant::now() + Duration::from_secs(30);

    loop {
        if shared.abort.load(Ordering::Relaxed) {
            return Err("aborted".to_string());
        }
        if Instant::now() >= deadline {
            return Err("timed out waiting for Stratum login response".to_string());
        }

        while let Some(pos) = read_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = read_buf.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            if session.handle_line(&line, Some(rx_engine), Some(shared), false)? == Some(LOGIN_ID) {
                return Ok(());
            }
        }

        match stream.read(&mut chunk) {
            Ok(0) => return Err("Stratum server closed connection during login".to_string()),
            Ok(n) => {
                if read_buf.len() + n > MAX_PACKET_BUFFER {
                    return Err("Stratum packet buffer overflow".to_string());
                }
                read_buf.extend_from_slice(&chunk[..n]);
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(e) => return Err(format!("TLS read error during login: {e}")),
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
    rx_engine: &Arc<RxEngine>,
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

    let mut session = CryptoNoteSession::new(
        endpoint.clone(),
        wallet.to_string(),
        worker.to_string(),
        password.to_string(),
    );
    let mut read_buf = Vec::with_capacity(8192);

    while submit_rx.try_recv().is_ok() {}

    write_json_line(&mut stream, &session.login_json())?;
    wait_for_login_response(&mut stream, &mut read_buf, &mut session, rx_engine, shared)?;

    session.last_job_at = Instant::now();
    session.last_tx_at = Instant::now();
    let mut last_ws_ping = Instant::now();

    let _ = stream
        .sock
        .set_read_timeout(Some(Duration::from_millis(50)));

    let mut chunk = [0u8; 4096];
    while !shared.abort.load(Ordering::Relaxed) {
        while let Ok(sub) = submit_rx.try_recv() {
            if let Some(msg) = session.next_submit_json(&sub) {
                write_json_line(&mut stream, &msg)?;
            }
        }

        if session.last_tx_at.elapsed() >= Duration::from_secs(KEEPALIVED_INTERVAL_SECS) {
            if let Some(ka) = session.next_keepalived_json() {
                write_json_line(&mut stream, &ka)?;
            }
        }

        if via_wss && last_ws_ping.elapsed() >= Duration::from_secs(WS_PING_INTERVAL_SECS) {
            stream
                .sock
                .send_ws_ping()
                .map_err(|e| format!("[WSS] Keepalive ping failed: {e}"))?;
            last_ws_ping = Instant::now();
        }

        if session.last_job_at.elapsed().as_secs() > JOB_TIMEOUT_SECS {
            return Err("Stratum job timeout (240s)".to_string());
        }

        while let Some(pos) = read_buf.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = read_buf.drain(..=pos).collect();
            let line = String::from_utf8_lossy(&line_bytes);
            if let Err(e) = session.handle_line(&line, Some(rx_engine), Some(shared), false) {
                eprintln!("[XMR-SSL] Line handling error: {e}");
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

/// Spawns the background CryptoNote Stratum TLS client thread.
pub fn spawn_stratum_client(
    endpoint: StratumEndpoint,
    wss_tunnel: Option<WssTunnelConfig>,
    wallet: String,
    worker: String,
    password: String,
    rx_engine: Arc<RxEngine>,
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
                    &rx_engine,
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
                            "[XMR-SSL] Disconnected ({e}); reconnecting in {backoff_secs}s..."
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
        assert!(parse_stratum_endpoint("stratum+tcp://pool.example.com:8029", None, None).is_err());
        assert!(parse_stratum_endpoint("pool.example.com:8029", None, None).is_err());
        assert!(parse_stratum_endpoint("stratum+ssl://203.0.113.10:8029", None, None).is_err());

        let ok_ip = parse_stratum_endpoint(
            "stratum+ssl://203.0.113.10",
            Some(8029),
            Some("xmr.kryptex.network"),
        )
        .unwrap();
        assert_eq!(ok_ip.host, "203.0.113.10");
        assert_eq!(ok_ip.port, 8029);
        assert_eq!(ok_ip.verify_host, "xmr.kryptex.network");
    }

    #[test]
    fn parses_cryptonote_login_job_and_submit() {
        let ep = parse_stratum_endpoint(
            "stratum+ssl://203.0.113.10:8029",
            None,
            Some("xmr.kryptex.network"),
        )
        .unwrap();
        let mut sess = CryptoNoteSession::new(
            ep,
            "krxABC/node1".to_string(),
            "node1".to_string(),
            "x".to_string(),
        );
        let login_req = sess.login_json();
        assert_eq!(login_req["method"], "login");
        assert_eq!(login_req["params"]["algo"], json!(["rx/0"]));
        assert_eq!(login_req["params"]["login"], "krxABC/node1");

        let login_resp = json!({
            "id": 1,
            "jsonrpc": "2.0",
            "result": {
                "id": "sess-42",
                "job": {
                    "job_id": "5af3ceb5de7b",
                    "blob": "1010d08cebd80646e01546cae97ae96fbcbfdc90b0e2d47a56161762995ff3037163154ef0274500000000f0f192bf2d9e5688726b8c14b17f6b469fbabc5baa7857a60072465fdc41badf07",
                    "seed_hash": "cd7a247b85fc90c9e6c3db2022534bda5975da1bba8a69cfcf241537790d8a25",
                    "target": "f1290000",
                    "height": 3824964,
                    "algo": "rx/0"
                },
                "status": "OK"
            },
            "error": null
        })
        .to_string();

        assert_eq!(sess.handle_line(&login_resp, None, None, true).unwrap(), Some(1));
        assert_eq!(sess.session_id.as_deref(), Some("sess-42"));

        let sub = sess
            .next_submit_json(&ShareSubmission {
                job_id: "5af3ceb5de7b".to_string(),
                nonce: 0x01020304,
                result_hash: [0x11u8; 32],
            })
            .unwrap();
        assert_eq!(sub["method"], "submit");
        assert_eq!(sub["params"]["id"], "sess-42");
        assert_eq!(sub["params"]["nonce"], "04030201");
        assert_eq!(sub["params"]["result"], "11".repeat(32));

        let id = sub["id"].as_u64().unwrap();
        let sub_resp = json!({
            "id": id,
            "jsonrpc": "2.0",
            "result": {"status": "OK"},
            "error": null
        })
        .to_string();
        let state = SharedMinerState::new(
            "node1".to_string(),
            "203.0.113.10:8029".to_string(),
            "krxABC/node1".to_string(),
            "rx/0".to_string(),
            4,
        );
        sess.handle_line(&sub_resp, None, Some(&state), true).unwrap();
        assert_eq!(state.accepted_shares.load(Ordering::Relaxed), 1);
        assert_eq!(state.rejected_shares.load(Ordering::Relaxed), 0);
    }
}
