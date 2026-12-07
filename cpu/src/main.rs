//! `xelis-miner-mango` — Pure-Rust control plane + C AVX/Zen5 XelisHashV3 kernel.

mod affinity;
mod api;
mod cli;
mod ffi;
mod stratum;
mod target;
mod worker;
mod ws_tunnel;

use std::process::ExitCode;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use cli::{parse_args, AutoOr, ParseOutcome};
use ffi::{arch_display_name, detect_arch, kernel_selftest};
use stratum::{parse_stratum_endpoint, spawn_stratum_client, SharedMinerState, WssTunnelConfig};
use worker::{resolve_tuning, run_bench_xelis, spawn_workers};
use ws_tunnel::parse_wss_url;

pub const MINER_VERSION: &str = "0.2.0-mango";
pub const MINER_USER_AGENT: &str = "xelis-miner-mango/0.2.0-mango";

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

    let arch = match cfg.arch {
        AutoOr::Auto => detect_arch(),
        AutoOr::Fixed(a) => a,
    };

    if cfg.test_xelis {
        let rc = kernel_selftest(arch);
        if rc == 0 {
            println!(
                "[SELFTEST] PASS (arch={})",
                arch_display_name(arch)
            );
            return Ok(ExitCode::SUCCESS);
        } else {
            eprintln!(
                "[SELFTEST] FAIL (arch={}, code={rc})",
                arch_display_name(arch)
            );
            return Ok(ExitCode::from(1));
        }
    }

    if let Some(secs) = cfg.bench_xelis_secs {
        run_bench_xelis(cfg.threads, arch, cfg.nt_stage1, secs)?;
        return Ok(ExitCode::SUCCESS);
    }

    // Validate Stratum TLS and optional WSS tunnel endpoints BEFORE auto-tuning so invalid URLs fail fast.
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

    let (lanes, dispatch) = resolve_tuning(
        cfg.threads,
        arch,
        cfg.nt_stage1,
        cfg.lanes,
        cfg.dispatch,
    )?;

    let worker_name = cfg.worker.clone().unwrap_or_else(|| {
        cfg.wallet
            .split_once('/')
            .map(|(_, w)| w.to_string())
            .unwrap_or_else(|| "xelis-miner-mango".to_string())
    });

    let shared = Arc::new(SharedMinerState::new(
        worker_name.clone(),
        endpoint.display_addr(),
        cfg.wallet.clone(),
        arch_display_name(arch),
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
        Arc::clone(&shared),
    )?;
    let worker_handles = spawn_workers(
        cfg.threads,
        arch,
        lanes,
        dispatch,
        cfg.nt_stage1,
        cfg.no_pin,
        Arc::clone(&shared),
        submit_tx,
    )?;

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
