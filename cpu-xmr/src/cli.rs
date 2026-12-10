//! Zero-bloat CLI parser consistent with `xelis-miner-mango` flags and systemd/supervisord templates.

use std::fmt;

use crate::randomx::RxMode;

#[derive(Clone)]
pub struct CliConfig {
    pub daemon_address: String,
    pub port: Option<u16>,
    pub tls_verify_host: Option<String>,
    pub ws_tunnel: Option<String>,
    pub ws_token: Option<String>,
    pub wallet: String,
    pub worker: Option<String>,
    pub password: String,
    pub threads: usize,
    pub init_threads: usize,
    pub no_pin: bool,
    pub rx_mode: RxMode,
    pub use_hugepages: bool,
    pub use_thp: bool,
    pub use_jit: bool,
    pub use_hard_aes: bool,
    pub use_msr: bool,
    pub profile: bool,
    pub api_bind: String,
    pub api_port: u16,
    pub report_interval_secs: u64,
    pub test_rx: bool,
    pub bench_rx_secs: Option<u64>,
}

impl fmt::Debug for CliConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CliConfig")
            .field("daemon_address", &self.daemon_address)
            .field("port", &self.port)
            .field("tls_verify_host", &self.tls_verify_host)
            .field("ws_tunnel", &self.ws_tunnel)
            .field("ws_token", &self.ws_token.as_ref().map(|_| "<redacted>"))
            .field("wallet", &self.wallet)
            .field("worker", &self.worker)
            .field("threads", &self.threads)
            .field("init_threads", &self.init_threads)
            .field("no_pin", &self.no_pin)
            .field("rx_mode", &self.rx_mode)
            .field("use_hugepages", &self.use_hugepages)
            .field("use_thp", &self.use_thp)
            .field("use_jit", &self.use_jit)
            .field("use_hard_aes", &self.use_hard_aes)
            .field("use_msr", &self.use_msr)
            .field("profile", &self.profile)
            .field("api_bind", &self.api_bind)
            .field("api_port", &self.api_port)
            .field("report_interval_secs", &self.report_interval_secs)
            .field("test_rx", &self.test_rx)
            .field("bench_rx_secs", &self.bench_rx_secs)
            .finish()
    }
}

impl Default for CliConfig {
    fn default() -> Self {
        let total_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            daemon_address: String::new(),
            port: None,
            tls_verify_host: None,
            ws_tunnel: None,
            ws_token: None,
            wallet: String::new(),
            worker: None,
            password: "x".to_string(),
            threads: total_cpus,
            init_threads: total_cpus,
            no_pin: false,
            rx_mode: RxMode::Auto,
            use_hugepages: true,
            use_thp: true,
            use_jit: true,
            use_hard_aes: true,
            use_msr: cfg!(target_os = "linux"),
            profile: false,
            api_bind: "127.0.0.1".to_string(),
            api_port: 0,
            report_interval_secs: 60,
            test_rx: false,
            bench_rx_secs: None,
        }
    }
}

pub fn print_help() {
    println!(
        "xmr-miner-mango {} (Zero-DevFee Pure-Rust Control Plane + Optimized RandomX Engine)\n\
         \n\
         USAGE:\n\
           xmr-miner-mango [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --rx-0, --randomx               Mine Monero RandomX rx/0 (default)\n\
           --daemon-address <URL>          Pool URL (stratum+ssl://host[:port] or stratum+tls://host[:port])\n\
           --port <PORT>                   Pool port (overrides or supplies port for --daemon-address)\n\
           --tls-verify-host <HOST>        Expected certificate SAN hostname (required for IP pool hosts)\n\
           --ws-tunnel <WSS_URL>           Tunnel inner Stratum TLS inside an RFC6455 WSS stream\n\
           --ws-token <TOKEN>              Optional X-Stream-Token header for --ws-tunnel\n\
           --ws-token-file <PATH>          Read X-Stream-Token from file (trimmed)\n\
           --wallet <WALLET>               Wallet or Kryptex krx.../worker string\n\
           --worker <NAME>                 Optional worker / rig_id name\n\
           --password <PASS>               Pool password (default: x)\n\
           --threads <N>                   Mining thread count (default: CPU count)\n\
           --init-threads <N>              Parallel dataset init threads (default: all CPUs)\n\
           --rx-mode <auto|fast|light>     RandomX memory mode (default: auto; >=2600 MiB avail => fast)\n\
           --no-hugepages                  Disable HugeTLB / Large Pages allocation\n\
           --no-thp                        Disable Linux transparent hugepages (MADV_HUGEPAGE)\n\
           --no-jit                        Disable RandomX JIT compiler (fallback interpreter)\n\
           --no-aes                        Disable hardware AES-NI / VAES acceleration\n\
           --no-pin                        Disable physical-core-first worker thread pinning\n\
           --msr                           Enable Linux /dev/cpu/*/msr prefetcher tuning (default on Linux root)\n\
           --no-msr                        Disable MSR prefetcher tuning\n\
           --no-gpu --no-lock              Accepted drop-in compatibility flags (no-op)\n\
           --profile                       Print 1-thread stage timing breakdown during --bench-rx\n\
           --api-bind <IP>                 HTTP status API bind IP (default: 127.0.0.1)\n\
           --api-port <PORT>               HTTP status API port (0 = disabled, default: 0)\n\
           --report-interval <SECS>        Hashrate log interval in seconds (default: 60)\n\
           --test-rx                       Run official RandomX v1.2.3 consensus test vectors and exit 0/1\n\
           --bench-rx [SECS]               Run offline multi-thread RandomX benchmark (default: 5s)\n\
           -h, --help                      Show help\n\
           -V, --version                   Show version",
        crate::MINER_VERSION
    );
}

#[derive(Debug)]
pub enum ParseOutcome {
    Run(CliConfig),
    ExitZero,
}

pub fn parse_args<I>(args: I) -> Result<ParseOutcome, String>
where
    I: IntoIterator<Item = String>,
{
    let raw: Vec<String> = args.into_iter().collect();
    let mut cfg = CliConfig::default();
    let mut ws_token_inline: Option<String> = None;
    let mut ws_token_file: Option<String> = None;
    let mut i = 0usize;

    while i < raw.len() {
        let arg = &raw[i];
        let (flag, inline_val) = match arg.split_once('=') {
            Some((k, v)) if k.starts_with("--") => (k, Some(v)),
            _ => (arg.as_str(), None),
        };

        let next_val = |idx: &mut usize, inline: Option<&str>, name: &str| -> Result<String, String> {
            if let Some(v) = inline {
                return Ok(v.to_string());
            }
            *idx += 1;
            raw.get(*idx)
                .cloned()
                .ok_or_else(|| format!("missing value for {name}"))
        };

        match flag {
            "-h" | "--help" => {
                print_help();
                return Ok(ParseOutcome::ExitZero);
            }
            "-V" | "--version" => {
                println!("{}", crate::MINER_USER_AGENT);
                return Ok(ParseOutcome::ExitZero);
            }
            "--rx-0" | "--randomx" | "--no-gpu" | "--no-lock" => {}
            "--msr" => {
                cfg.use_msr = true;
            }
            "--no-msr" => {
                cfg.use_msr = false;
            }
            "--no-pin" => {
                cfg.no_pin = true;
            }
            "--no-hugepages" => {
                cfg.use_hugepages = false;
            }
            "--no-thp" => {
                cfg.use_thp = false;
            }
            "--no-jit" => {
                cfg.use_jit = false;
            }
            "--no-aes" => {
                cfg.use_hard_aes = false;
            }
            "--profile" => {
                cfg.profile = true;
            }
            "--rx-mode" => {
                let v = next_val(&mut i, inline_val, "--rx-mode")?;
                cfg.rx_mode = RxMode::parse(&v)?;
            }
            "--daemon-address" => {
                cfg.daemon_address = next_val(&mut i, inline_val, "--daemon-address")?;
            }
            "--ws-tunnel" => {
                let v = next_val(&mut i, inline_val, "--ws-tunnel")?;
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    return Err("--ws-tunnel cannot be empty".to_string());
                }
                cfg.ws_tunnel = Some(trimmed.to_string());
            }
            "--ws-token" => {
                let v = next_val(&mut i, inline_val, "--ws-token")?;
                let trimmed = v.trim();
                if trimmed.is_empty() {
                    return Err("--ws-token cannot be empty".to_string());
                }
                ws_token_inline = Some(trimmed.to_string());
            }
            "--ws-token-file" => {
                let path = next_val(&mut i, inline_val, "--ws-token-file")?;
                if path.trim().is_empty() {
                    return Err("--ws-token-file path cannot be empty".to_string());
                }
                ws_token_file = Some(path);
            }
            "--port" => {
                let v = next_val(&mut i, inline_val, "--port")?;
                let p: u16 = v
                    .parse()
                    .map_err(|_| format!("invalid --port '{v}'"))?;
                if p == 0 {
                    return Err("--port must be 1..=65535".to_string());
                }
                cfg.port = Some(p);
            }
            "--tls-verify-host" => {
                let v = next_val(&mut i, inline_val, "--tls-verify-host")?;
                if !v.is_empty() {
                    cfg.tls_verify_host = Some(v);
                }
            }
            "--wallet" => {
                cfg.wallet = next_val(&mut i, inline_val, "--wallet")?;
            }
            "--worker" => {
                let v = next_val(&mut i, inline_val, "--worker")?;
                if !v.is_empty() {
                    cfg.worker = Some(v);
                }
            }
            "--password" => {
                cfg.password = next_val(&mut i, inline_val, "--password")?;
            }
            "--threads" => {
                let v = next_val(&mut i, inline_val, "--threads")?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --threads '{v}'"))?;
                if n == 0 {
                    return Err("--threads must be >= 1".to_string());
                }
                cfg.threads = n;
                if cfg.init_threads < n {
                    cfg.init_threads = n;
                }
            }
            "--init-threads" => {
                let v = next_val(&mut i, inline_val, "--init-threads")?;
                let n: usize = v
                    .parse()
                    .map_err(|_| format!("invalid --init-threads '{v}'"))?;
                if n == 0 {
                    return Err("--init-threads must be >= 1".to_string());
                }
                cfg.init_threads = n;
            }
            "--api-bind" => {
                cfg.api_bind = next_val(&mut i, inline_val, "--api-bind")?;
            }
            "--api-port" => {
                let v = next_val(&mut i, inline_val, "--api-port")?;
                cfg.api_port = v
                    .parse()
                    .map_err(|_| format!("invalid --api-port '{v}'"))?;
            }
            "--report-interval" => {
                let v = next_val(&mut i, inline_val, "--report-interval")?;
                let s: u64 = v
                    .parse()
                    .map_err(|_| format!("invalid --report-interval '{v}'"))?;
                cfg.report_interval_secs = s.max(1);
            }
            "--test-rx" => {
                cfg.test_rx = true;
            }
            "--bench-rx" => {
                if let Some(v) = inline_val {
                    let secs: u64 = v
                        .parse()
                        .map_err(|_| format!("invalid --bench-rx '{v}'"))?;
                    cfg.bench_rx_secs = Some(secs.max(1));
                } else if let Some(next) = raw.get(i + 1) {
                    if !next.starts_with('-') {
                        if let Ok(secs) = next.parse::<u64>() {
                            cfg.bench_rx_secs = Some(secs.max(1));
                            i += 1;
                        } else {
                            cfg.bench_rx_secs = Some(5);
                        }
                    } else {
                        cfg.bench_rx_secs = Some(5);
                    }
                } else {
                    cfg.bench_rx_secs = Some(5);
                }
            }
            other => {
                return Err(format!("unknown argument '{other}' (use --help for usage)"));
            }
        }
        i += 1;
    }

    if ws_token_inline.is_some() && ws_token_file.is_some() {
        return Err("cannot specify both --ws-token and --ws-token-file".to_string());
    }
    cfg.ws_token = if let Some(tok) = ws_token_inline {
        Some(tok)
    } else if let Some(path) = ws_token_file {
        let contents = std::fs::read_to_string(&path)
            .map_err(|e| format!("failed to read --ws-token-file '{path}': {e}"))?;
        let trimmed = contents.trim();
        if trimmed.is_empty() {
            return Err(format!("--ws-token-file '{path}' is empty"));
        }
        Some(trimmed.to_string())
    } else {
        None
    };

    if !cfg.test_rx && cfg.bench_rx_secs.is_none() {
        if cfg.daemon_address.is_empty() {
            return Err("missing required --daemon-address".to_string());
        }
        if cfg.wallet.is_empty() {
            return Err("missing required --wallet".to_string());
        }
    }

    Ok(ParseOutcome::Run(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_xmr_cli_flags_and_bench() {
        let ParseOutcome::Run(cfg) = parse_args(
            [
                "--rx-0",
                "--daemon-address",
                "stratum+ssl://203.0.113.10",
                "--port",
                "8029",
                "--tls-verify-host",
                "xmr.kryptex.network",
                "--wallet",
                "krxABC/node1",
                "--threads",
                "4",
                "--init-threads",
                "8",
                "--rx-mode",
                "fast",
                "--no-hugepages",
                "--no-thp",
                "--no-msr",
                "--api-port",
                "21550",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(cfg.rx_mode, RxMode::Fast);
        assert!(!cfg.use_hugepages);
        assert!(!cfg.use_thp);
        assert!(!cfg.use_msr);
        assert_eq!(cfg.threads, 4);
        assert_eq!(cfg.init_threads, 8);
        assert_eq!(cfg.port, Some(8029));

        let ParseOutcome::Run(b) = parse_args(
            ["--bench-rx", "8", "--rx-mode", "light", "--profile"]
                .into_iter()
                .map(String::from),
        )
        .unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(b.bench_rx_secs, Some(8));
        assert_eq!(b.rx_mode, RxMode::Light);
        assert!(b.profile);
    }
}
