//! Zero-bloat CLI parser compatible with `tnn-miner-mango` systemd/supervisord flags.

use crate::ffi::{XelisArch, XelisDispatch};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoOr<T> {
    Auto,
    Fixed(T),
}

#[derive(Debug, Clone)]
pub struct CliConfig {
    pub daemon_address: String,
    pub port: Option<u16>,
    pub tls_verify_host: Option<String>,
    pub wallet: String,
    pub worker: Option<String>,
    pub password: String,
    pub threads: usize,
    pub lanes: AutoOr<usize>,
    pub dispatch: AutoOr<XelisDispatch>,
    pub arch: AutoOr<XelisArch>,
    pub nt_stage1: bool,
    pub api_bind: String,
    pub api_port: u16,
    pub report_interval_secs: u64,
    pub test_xelis: bool,
    pub bench_xelis_secs: Option<u64>,
}

impl Default for CliConfig {
    fn default() -> Self {
        let threads = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            daemon_address: String::new(),
            port: None,
            tls_verify_host: None,
            wallet: String::new(),
            worker: None,
            password: "x".to_string(),
            threads,
            lanes: AutoOr::Auto,
            dispatch: AutoOr::Auto,
            arch: AutoOr::Auto,
            nt_stage1: false,
            api_bind: "127.0.0.1".to_string(),
            api_port: 0,
            report_interval_secs: 60,
            test_xelis: false,
            bench_xelis_secs: None,
        }
    }
}

pub fn print_help() {
    println!(
        "xelis-miner-mango {} (Zero-DevFee Pure-Rust Control Plane + C AVX/Zen5 Kernel)\n\
         \n\
         USAGE:\n\
           xelis-miner-mango [OPTIONS]\n\
         \n\
         OPTIONS:\n\
           --xel-v3                        Mine XelisHashV3 (default)\n\
           --daemon-address <URL>          Pool URL (stratum+ssl://host[:port] or stratum+tls://host[:port])\n\
           --port <PORT>                   Pool port (overrides or supplies port for --daemon-address)\n\
           --tls-verify-host <HOST>        Expected certificate SAN hostname (required for IP pool hosts)\n\
           --wallet <WALLET>               Wallet or Kryptex krx.../worker string\n\
           --worker <NAME>                 Optional worker name (for non-krx wallets)\n\
           --password <PASS>               Pool password (default: x)\n\
           --threads <N>                   Mining thread count (default: CPU count)\n\
           --lanes <auto|1|2|3|4>          SIMD batch lanes per thread (default: auto)\n\
           --dispatch <auto|goto|outlined|branchless> Stage-3 kernel dispatch mode (default: auto)\n\
           --arch <auto|sse4|avx2|skx|icelake|zen4|zen5> ISA kernel override (default: auto)\n\
           --nt-stage1                     Enable non-temporal Stage-1 stores\n\
           --no-gpu --no-lock --no-msr     Accepted drop-in compatibility flags (no-op)\n\
           --api-bind <IP>                 HTTP status API bind IP (default: 127.0.0.1)\n\
           --api-port <PORT>               HTTP status API port (0 = disabled, default: 0)\n\
           --report-interval <SECS>        Hashrate log interval in seconds (default: 60)\n\
           --test-xelis                    Run kernel self-test and exit 0/1\n\
           --bench-xelis [SECS]            Run offline multi-thread lane/dispatch + stage profiler (default: 3s)\n\
           -h, --help                      Show help\n\
           -V, --version                   Show version",
        crate::MINER_VERSION
    );
}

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
            "--xel-v3" | "--no-gpu" | "--no-lock" | "--no-msr" => {}
            "--nt-stage1" => {
                cfg.nt_stage1 = true;
            }
            "--daemon-address" => {
                cfg.daemon_address = next_val(&mut i, inline_val, "--daemon-address")?;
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
            }
            "--lanes" => {
                let v = next_val(&mut i, inline_val, "--lanes")?;
                cfg.lanes = if v.eq_ignore_ascii_case("auto") {
                    AutoOr::Auto
                } else {
                    let l: usize = v
                        .parse()
                        .map_err(|_| format!("invalid --lanes '{v}' (expected auto|1|2|3|4)"))?;
                    if !(1..=4).contains(&l) {
                        return Err(format!("invalid --lanes '{v}' (must be 1..=4)"));
                    }
                    AutoOr::Fixed(l)
                };
            }
            "--dispatch" => {
                let v = next_val(&mut i, inline_val, "--dispatch")?;
                cfg.dispatch = if v.eq_ignore_ascii_case("auto") {
                    AutoOr::Auto
                } else {
                    AutoOr::Fixed(XelisDispatch::parse(&v)?)
                };
            }
            "--arch" => {
                let v = next_val(&mut i, inline_val, "--arch")?;
                cfg.arch = if v.eq_ignore_ascii_case("auto") {
                    AutoOr::Auto
                } else {
                    AutoOr::Fixed(XelisArch::parse(&v)?)
                };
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
            "--test-xelis" => {
                cfg.test_xelis = true;
            }
            "--bench-xelis" => {
                if let Some(v) = inline_val {
                    let secs: u64 = v
                        .parse()
                        .map_err(|_| format!("invalid --bench-xelis '{v}'"))?;
                    cfg.bench_xelis_secs = Some(secs.max(1));
                } else if let Some(next) = raw.get(i + 1) {
                    if !next.starts_with('-') {
                        if let Ok(secs) = next.parse::<u64>() {
                            cfg.bench_xelis_secs = Some(secs.max(1));
                            i += 1;
                        } else {
                            cfg.bench_xelis_secs = Some(3);
                        }
                    } else {
                        cfg.bench_xelis_secs = Some(3);
                    }
                } else {
                    cfg.bench_xelis_secs = Some(3);
                }
            }
            other => {
                return Err(format!("unknown argument '{other}' (use --help for usage)"));
            }
        }
        i += 1;
    }

    if !cfg.test_xelis && cfg.bench_xelis_secs.is_none() {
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
    fn parses_systemd_flags_and_bench_optional_arg() {
        let args = vec![
            "--xel-v3",
            "--daemon-address",
            "stratum+ssl://203.0.113.10",
            "--port",
            "8019",
            "--tls-verify-host",
            "xel.kryptex.network",
            "--wallet",
            "krxABC/node1",
            "--threads",
            "8",
            "--lanes",
            "auto",
            "--dispatch",
            "branchless",
            "--no-gpu",
            "--no-lock",
            "--no-msr",
            "--api-bind",
            "127.0.0.1",
            "--api-port",
            "21550",
            "--report-interval",
            "30",
        ]
        .into_iter()
        .map(String::from);

        let ParseOutcome::Run(cfg) = parse_args(args).unwrap() else {
            panic!("expected Run");
        };
        assert_eq!(cfg.daemon_address, "stratum+ssl://203.0.113.10");
        assert_eq!(cfg.port, Some(8019));
        assert_eq!(cfg.tls_verify_host.as_deref(), Some("xel.kryptex.network"));
        assert_eq!(cfg.wallet, "krxABC/node1");
        assert_eq!(cfg.threads, 8);
        assert_eq!(cfg.lanes, AutoOr::Auto);
        assert_eq!(cfg.dispatch, AutoOr::Fixed(XelisDispatch::Branchless));
        assert_eq!(cfg.api_port, 21550);
        assert_eq!(cfg.report_interval_secs, 30);

        let ParseOutcome::Run(bench_default) =
            parse_args(["--bench-xelis", "--threads", "4"].into_iter().map(String::from)).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(bench_default.bench_xelis_secs, Some(3));
        assert_eq!(bench_default.threads, 4);

        let ParseOutcome::Run(bench_5) =
            parse_args(["--bench-xelis", "5"].into_iter().map(String::from)).unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(bench_5.bench_xelis_secs, Some(5));

        let ParseOutcome::Run(zen4_outlined) = parse_args(
            [
                "--bench-xelis",
                "--arch",
                "zen4",
                "--dispatch",
                "outlined",
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap()
        else {
            panic!("expected Run");
        };
        assert_eq!(zen4_outlined.arch, AutoOr::Fixed(XelisArch::Zen4));
        assert_eq!(
            zen4_outlined.dispatch,
            AutoOr::Fixed(XelisDispatch::Outlined)
        );
    }
}
