//! Rolling 1min/1hr hashrate tracker, periodic console reporter, and MangoHub-compatible
//! `std::net::TcpListener` HTTP API (`GET /api/v2/status`, `GET /healthz`).

use std::collections::VecDeque;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::stratum::SharedMinerState;

pub struct HashrateTracker {
    samples: VecDeque<(Instant, u64)>,
}

impl HashrateTracker {
    pub fn new() -> Self {
        let mut samples = VecDeque::with_capacity(3610);
        samples.push_back((Instant::now(), 0));
        Self { samples }
    }

    pub fn record(&mut self, now: Instant, total_hashes: u64) -> (f64, f64) {
        self.samples.push_back((now, total_hashes));
        let cutoff_1h = now.checked_sub(Duration::from_secs(3600));
        while self.samples.len() > 2 {
            if let Some(c) = cutoff_1h {
                if self.samples[1].0 <= c {
                    self.samples.pop_front();
                    continue;
                }
            }
            break;
        }

        let h1m = self.rate_over(now, total_hashes, Duration::from_secs(60));
        let h1h = self.rate_over(now, total_hashes, Duration::from_secs(3600));
        (h1m, h1h)
    }

    fn rate_over(&self, now: Instant, total_hashes: u64, window: Duration) -> f64 {
        let target_time = match now.checked_sub(window) {
            Some(t) => t,
            None => self.samples.front().map(|s| s.0).unwrap_or(now),
        };

        let anchor = self
            .samples
            .iter()
            .rev()
            .find(|(ts, _)| *ts <= target_time)
            .or_else(|| self.samples.front());

        let Some((anchor_ts, anchor_hashes)) = anchor else {
            return 0.0;
        };
        let dt = now.saturating_duration_since(*anchor_ts).as_secs_f64();
        if dt < 0.25 {
            return 0.0;
        }
        total_hashes.saturating_sub(*anchor_hashes) as f64 / dt
    }
}

pub fn build_status_json(shared: &SharedMinerState) -> Value {
    let uptime = shared.started_at.elapsed().as_secs();
    let accepted = shared.accepted_shares.load(Ordering::Relaxed);
    let rejected = shared.rejected_shares.load(Ordering::Relaxed);
    let total_shares = accepted.saturating_add(rejected);
    let diff = shared.difficulty.load(Ordering::Relaxed) as f64;
    let latency = shared.pool_latency_ms.load(Ordering::Relaxed);
    let h1m = shared.hashrate_1m();
    let h1h = {
        let v = shared.hashrate_1h();
        if v > 0.0 {
            v
        } else {
            h1m
        }
    };

    json!({
        "rig_name": shared.rig_name,
        "miner": crate::MINER_USER_AGENT,
        "miner_version": crate::MINER_VERSION,
        "mining_time": uptime,
        "total_cpu_workers": shared.threads,
        "total_gpu_workers": 0,
        "total_workers": shared.threads,
        "cpu_devices": [{
            "id": 0,
            "model": shared.arch_name,
            "threads": shared.threads
        }],
        "gpu_devices": [],
        "algorithms": [{
            "id": 0,
            "name": "XelisHashV3",
            "pool": {
                "pool": shared.pool_display,
                "wallet": shared.wallet,
                "uptime": uptime,
                "difficulty": diff,
                "latency": latency
            },
            "shares": {
                "total": total_shares,
                "accepted": accepted,
                "rejected": rejected
            },
            "hashrate": {
                "1min": h1m,
                "1hr": h1h,
                "cpu": {
                    "total": h1m
                },
                "gpu": {
                    "total": 0.0
                }
            }
        }]
    })
}

fn write_http_json(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_http_client(mut stream: TcpStream, shared: &SharedMinerState) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

    let mut buf = [0u8; 4096];
    let n = match stream.read(&mut buf) {
        Ok(0) | Err(_) => return,
        Ok(n) => n,
    };

    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_path = parts.next().unwrap_or("/");
    let path = raw_path.split('?').next().unwrap_or(raw_path);

    if method != "GET" {
        write_http_json(&mut stream, "405 Method Not Allowed", r#"{"error":"method not allowed"}"#);
        return;
    }

    match path {
        "/healthz" => {
            write_http_json(&mut stream, "200 OK", r#"{"status":"ok"}"#);
        }
        "/api/v2/status" => {
            let body = build_status_json(shared).to_string();
            write_http_json(&mut stream, "200 OK", &body);
        }
        _ => {
            write_http_json(&mut stream, "404 Not Found", r#"{"error":"not found"}"#);
        }
    }
}

pub fn spawn_http_api(
    bind_ip: String,
    port: u16,
    shared: Arc<SharedMinerState>,
) -> Result<Option<std::thread::JoinHandle<()>>, String> {
    if port == 0 {
        return Ok(None);
    }

    let addr = format!("{bind_ip}:{port}");
    let listener =
        TcpListener::bind(&addr).map_err(|e| format!("failed to bind API at {addr}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set API listener nonblocking: {e}"))?;
    println!("[API] Listening on http://{addr} (/api/v2/status, /healthz)");

    let handle = std::thread::Builder::new()
        .name("http-api".to_string())
        .spawn(move || {
            while !shared.abort.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => handle_http_client(stream, &shared),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    Err(e) => {
                        eprintln!("[API] Accept error: {e}");
                        std::thread::sleep(Duration::from_millis(200));
                    }
                }
            }
        })
        .map_err(|e| format!("failed to spawn http-api thread: {e}"))?;

    Ok(Some(handle))
}

pub fn spawn_metrics_reporter(
    report_interval_secs: u64,
    shared: Arc<SharedMinerState>,
) -> Result<std::thread::JoinHandle<()>, String> {
    std::thread::Builder::new()
        .name("metrics-report".to_string())
        .spawn(move || {
            let mut tracker = HashrateTracker::new();
            let mut last_print = Instant::now();
            while !shared.abort.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_secs(1));
                let now = Instant::now();
                let total = shared.total_hashes.load(Ordering::Relaxed);
                let (h1m, h1h) = tracker.record(now, total);
                shared.set_hashrates(h1m, h1h);

                if last_print.elapsed() >= Duration::from_secs(report_interval_secs) {
                    last_print = now;
                    let acc = shared.accepted_shares.load(Ordering::Relaxed);
                    let rej = shared.rejected_shares.load(Ordering::Relaxed);
                    let diff = shared.difficulty.load(Ordering::Relaxed);
                    let lat = shared.pool_latency_ms.load(Ordering::Relaxed);
                    println!(
                        "[HASHRATE] 1m={:.2} H/s 1h={:.2} H/s | shares={}/{} (rej={}) | diff={} | rtt={}ms",
                        h1m,
                        h1h,
                        acc,
                        acc + rej,
                        rej,
                        diff,
                        lat
                    );
                }
            }
        })
        .map_err(|e| format!("failed to spawn metrics-report thread: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mangohub_status_schema_matches_contract() {
        let shared = SharedMinerState::new(
            "node-krx-1".to_string(),
            "203.0.113.10:8019".to_string(),
            "krxABC/node-krx-1".to_string(),
            "zen5".to_string(),
            16,
        );
        shared.accepted_shares.store(42, Ordering::Relaxed);
        shared.rejected_shares.store(1, Ordering::Relaxed);
        shared.difficulty.store(500_000, Ordering::Relaxed);
        shared.pool_latency_ms.store(18, Ordering::Relaxed);
        shared.set_hashrates(12345.5, 12000.0);

        let v = build_status_json(&shared);
        assert_eq!(v["miner"], "xelis-miner-mango/0.1.0-mango");
        assert_eq!(v["total_cpu_workers"], 16);
        assert_eq!(v["total_gpu_workers"], 0);
        assert_eq!(v["total_workers"], 16);

        let alg = &v["algorithms"][0];
        assert_eq!(alg["name"], "XelisHashV3");
        assert_eq!(alg["pool"]["pool"], "203.0.113.10:8019");
        assert_eq!(alg["pool"]["wallet"], "krxABC/node-krx-1");
        assert_eq!(alg["pool"]["difficulty"], 500000.0);
        assert_eq!(alg["pool"]["latency"], 18);
        assert_eq!(alg["shares"]["accepted"], 42);
        assert_eq!(alg["shares"]["rejected"], 1);
        assert_eq!(alg["shares"]["total"], 43);
        assert_eq!(alg["hashrate"]["1min"], 12345.5);
        assert_eq!(alg["hashrate"]["1hr"], 12000.0);
        assert_eq!(alg["hashrate"]["cpu"]["total"], 12345.5);
    }

    #[test]
    fn hashrate_window_tracks_rolling_rates() {
        let mut tracker = HashrateTracker::new();
        let t0 = tracker.samples[0].0;
        let (h1m, h1h) = tracker.record(t0 + Duration::from_secs(10), 10_000);
        assert!((h1m - 1000.0).abs() < 1.0);
        assert!((h1h - 1000.0).abs() < 1.0);
    }

    #[test]
    fn http_api_serves_healthz_and_status_over_tcp() {
        let shared = Arc::new(SharedMinerState::new(
            "test-rig".to_string(),
            "127.0.0.1:8019".to_string(),
            "krxTEST/test-rig".to_string(),
            "avx2".to_string(),
            4,
        ));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let shared_srv = Arc::clone(&shared);
        let srv = std::thread::spawn(move || {
            for _ in 0..2 {
                let (stream, _) = listener.accept().unwrap();
                handle_http_client(stream, &shared_srv);
            }
        });

        let mut c1 = TcpStream::connect(addr).unwrap();
        c1.write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut r1 = String::new();
        c1.read_to_string(&mut r1).unwrap();
        assert!(r1.starts_with("HTTP/1.1 200 OK"));
        assert!(r1.contains(r#"{"status":"ok"}"#));

        let mut c2 = TcpStream::connect(addr).unwrap();
        c2.write_all(b"GET /api/v2/status HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
        let mut r2 = String::new();
        c2.read_to_string(&mut r2).unwrap();
        assert!(r2.starts_with("HTTP/1.1 200 OK"));
        let (_, body) = r2.split_once("\r\n\r\n").unwrap();
        let parsed: Value = serde_json::from_str(body).unwrap();
        assert_eq!(parsed["miner"], "xelis-miner-mango/0.1.0-mango");
        assert_eq!(parsed["algorithms"][0]["name"], "XelisHashV3");

        srv.join().unwrap();
    }
}
