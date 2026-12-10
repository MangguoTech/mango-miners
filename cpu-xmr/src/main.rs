//! `xmr-miner-mango` — Zero-DevFee Pure-Rust Control Plane + Optimized RandomX Engine.

mod affinity;
mod api;
mod cli;
mod msr;
mod randomx;
mod stratum;
mod target;
mod worker;
mod ws_tunnel;

use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use cli::{parse_args, ParseOutcome};
use msr::apply_randomx_msr;
use randomx::{run_selftest, RxEngine, RxRuntimeOptions};
use stratum::{parse_stratum_endpoint, spawn_stratum_client, SharedMinerState, WssTunnelConfig};
use worker::{run_bench_rx, spawn_workers};
use ws_tunnel::parse_wss_url;

pub const MINER_VERSION: &str = "0.2.0-mango";
pub const MINER_USER_AGENT: &str = "xmr-miner-mango/0.2.0-mango";

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("ERROR: {e}");
            ExitCode::from(1)
        }
    }
}

fn run() -> Result<ExitCode, String> {
    let cfg = match parse_args(std::env::args().skip(1))? {
        ParseOutcome::ExitZero => return Ok(ExitCode::SUCCESS),
        ParseOutcome::Run(c) => c,
    };

    let rx_opts = RxRuntimeOptions {
        mode: cfg.rx_mode,
        use_hugepages: cfg.use_hugepages,
        use_thp: cfg.use_thp,
        use_jit: cfg.use_jit,
        use_hard_aes: cfg.use_hard_aes,
    };

    if cfg.test_rx {
        match run_selftest(rx_opts) {
            Ok(flags_desc) => {
                println!("[SELFTEST] PASS ({flags_desc})");
                return Ok(ExitCode::SUCCESS);
            }
            Err(e) => {
                eprintln!("[SELFTEST] FAIL: {e}");
                return Ok(ExitCode::from(1));
            }
        }
    }

    if let Some(secs) = cfg.bench_rx_secs {
        run_bench_rx(
            cfg.threads,
            cfg.init_threads,
            rx_opts,
            cfg.no_pin,
            cfg.use_msr,
            cfg.profile,
            secs,
        )?;
        return Ok(ExitCode::SUCCESS);
    }

    let endpoint = parse_stratum_endpoint(
        &cfg.daemon_address,
        cfg.port,
        cfg.tls_verify_host.as_deref(),
    )?;
    let wss_tunnel = match cfg.ws_tunnel.as_deref() {
        Some(url) => Some(WssTunnelConfig {
            endpoint: parse_wss_url(url)?,
            token: cfg.ws_token.clone(),
        }),
        None => None,
    };

    let worker_name = cfg.worker.clone().unwrap_or_else(|| {
        cfg.wallet
            .split_once('/')
            .map(|(_, w)| w.to_string())
            .unwrap_or_else(|| "xmr-miner-mango".to_string())
    });

    let rx_engine = RxEngine::new(rx_opts, cfg.init_threads);
    let shared = Arc::new(SharedMinerState::new(
        worker_name.clone(),
        endpoint.display_addr(),
        cfg.wallet.clone(),
        format!("rx/0-{}", cfg.rx_mode.as_str()),
        cfg.threads,
    ));

    let api_handle = api::spawn_http_api(cfg.api_bind.clone(), cfg.api_port, Arc::clone(&shared))?;
    let report_handle = api::spawn_metrics_reporter(cfg.report_interval_secs, Arc::clone(&shared))?;
    let (submit_tx, stratum_handle) = spawn_stratum_client(
        endpoint,
        wss_tunnel,
        cfg.wallet,
        worker_name,
        cfg.password,
        Arc::clone(&rx_engine),
        Arc::clone(&shared),
    )?;
    let (mapped_cpus, worker_handles) = spawn_workers(
        cfg.threads,
        cfg.no_pin,
        Arc::clone(&rx_engine),
        Arc::clone(&shared),
        submit_tx,
    )?;
    let _msr_guard = apply_randomx_msr(cfg.use_msr, &mapped_cpus);

    for h in worker_handles {
        let _ = h.join();
    }
    shared.abort.store(true, Ordering::Release);
    let _ = stratum_handle.join();
    let _ = report_handle.join();
    if let Some(h) = api_handle {
        let _ = h.join();
    }

    Ok(ExitCode::SUCCESS)
}
