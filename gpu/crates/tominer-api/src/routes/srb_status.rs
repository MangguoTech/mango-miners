//! SRBMiner-compatible status (`GET /api/v2/status`) and liveness (`GET /healthz`) handlers.

use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::response::{IntoResponse, Response};
use axum::Json;
use http::StatusCode;
use serde::Serialize;
use serde_json::{json, Value};

use crate::state::ApiState;

#[derive(Debug, Serialize)]
struct HealthzBody {
    status: &'static str,
}

/// `GET /healthz` -> `200 {"status":"ok"}` (unauthenticated).
pub async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, Json(HealthzBody { status: "ok" }))
}

fn strip_scheme(url: &str) -> &str {
    url.split_once("://").map(|(_, rest)| rest).unwrap_or(url)
}

fn pcie_bus_decimal(pci: &str, fallback: u32) -> u32 {
    let parts: Vec<&str> = pci.split(':').collect();
    if parts.len() == 3 {
        if let Ok(bus) = u32::from_str_radix(parts[1], 16) {
            return bus;
        }
    }
    fallback
}

/// `GET /api/v2/status` -> SRBMiner / MangoHub / tray-compatible telemetry JSON (unauthenticated).
pub async fn srb_status(State(state): State<Arc<ApiState>>) -> Response {
    let snap = state.snapshot.load();

    let gpu_devices: Vec<Value> = snap
        .gpus
        .iter()
        .map(|g| {
            let pci_str = g.pci_bus_id.as_str();
            let model_slug = g.name.to_ascii_lowercase().replace(' ', "_");
            json!({
                "id": g.id,
                "topology_id": pci_str,
                "bus_id": pcie_bus_decimal(pci_str, g.id),
                "device": format!("gpu{}", g.id),
                "vendor": g.vendor.to_string(),
                "model": model_slug,
                "fan_speed_percent": g.sensors.fan_pct.unwrap_or(0),
                "core_clock": g.sensors.core_clock_mhz.unwrap_or(0),
                "memory_clock": g.sensors.mem_clock_mhz.unwrap_or(0),
                "temperature": g.sensors.temperature_c.map(|t| t.round() as i64).unwrap_or(0),
                "asic_power": g.sensors.power_w.map(|w| w.round() as i64).unwrap_or(0),
                "off_temperature": 100
            })
        })
        .collect();

    let total_hs = if snap.hashrate_1m > 0.0 {
        snap.hashrate_1m
    } else {
        snap.hashrate
    };
    let h1h = if snap.hashrate_1h > 0.0 {
        snap.hashrate_1h
    } else {
        total_hs
    };

    let mut gpu_hr_map: serde_json::Map<String, Value> = serde_json::Map::new();
    let mut gpu_acc: BTreeMap<String, u64> = BTreeMap::new();
    let mut gpu_rej: BTreeMap<String, u64> = BTreeMap::new();
    let mut gpu_err: BTreeMap<String, u64> = BTreeMap::new();
    let mut gpu_eff: BTreeMap<String, f64> = BTreeMap::new();
    let mut gpu_hs_sum = 0.0_f64;

    for g in &snap.gpus {
        let key = format!("gpu{}", g.id);
        gpu_hs_sum += g.hashrate;
        gpu_hr_map.insert(key.clone(), json!(g.hashrate));
        gpu_acc.insert(key.clone(), g.accepted_shares);
        gpu_rej.insert(key.clone(), g.invalid_shares);
        gpu_err.insert(key.clone(), g.compute_errors);
        let eff = match g.sensors.power_w {
            Some(w) if w > 0.0 => g.hashrate / w,
            _ => g.hashrate_per_watt.unwrap_or(0.0),
        };
        gpu_eff.insert(key, eff);
    }
    if !snap.gpus.is_empty() && gpu_hs_sum == 0.0 && total_hs > 0.0 && snap.gpus.len() == 1 {
        gpu_hr_map.insert("gpu0".to_string(), json!(total_hs));
        gpu_hs_sum = total_hs;
    }
    gpu_hr_map.insert("total".to_string(), json!(gpu_hs_sum));

    let body = json!({
        "rig_name": if snap.pool.worker.is_empty() { "tominer-mango" } else { snap.pool.worker.as_str() },
        "miner": format!("tominer-mango/{}", snap.version),
        "miner_version": snap.version,
        "mining_time": snap.uptime,
        "total_cpu_workers": 0,
        "total_gpu_workers": snap.gpus.len(),
        "total_workers": snap.gpus.len(),
        "cpu_devices": [],
        "gpu_devices": gpu_devices,
        "algorithms": [{
            "id": 0,
            "name": "pearlhash",
            "pool": {
                "pool": strip_scheme(&snap.pool.url),
                "wallet": snap.pool.user,
                "uptime": snap.uptime,
                "difficulty": snap.pool.difficulty.unwrap_or(0.0),
                "latency": snap.pool.ping_ms.unwrap_or(0)
            },
            "shares": {
                "total": snap.accepted_shares.saturating_add(snap.invalid_shares),
                "accepted": snap.accepted_shares,
                "rejected": snap.invalid_shares
            },
            "hashrate": {
                "1min": total_hs,
                "1hr": h1h,
                "cpu": { "total": 0.0 },
                "gpu": gpu_hr_map
            },
            "gpu_accepted_shares": gpu_acc,
            "gpu_rejected_shares": gpu_rej,
            "gpu_compute_errors": gpu_err,
            "gpu_efficiency": gpu_eff
        }]
    });

    (StatusCode::OK, Json(body)).into_response()
}
