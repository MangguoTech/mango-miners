//! Worker threads, startup `(lanes x dispatch)` auto-tuner, and `--bench-xelis` profiler.

use std::os::raw::c_int;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use crate::affinity::{discover_ordered_cpus, pin_current_thread};

use crate::cli::AutoOr;
use crate::ffi::{
    arch_display_name, profile_batch, xelis_v3_hash_batch, ScratchpadSlab, XelisArch,
    XelisDispatch, XELIS_V3_HASH_SIZE, XELIS_V3_MAX_LANES, XELIS_V3_TEMPLATE_SIZE,
};
use crate::stratum::{MiningJob, ShareSubmission, SharedMinerState};
use crate::target::{encode_nonce, hash_meets_target};

#[derive(Debug, Clone)]
pub struct TuningResult {
    pub lanes: usize,
    pub dispatch: XelisDispatch,
    pub total_hs: f64,
    pub slab_mode: String,
}

#[derive(Debug, Clone)]
struct BenchConfig {
    lanes: usize,
    dispatch: XelisDispatch,
    warmup: Duration,
    measure: Duration,
}

fn dispatch_to_code(d: XelisDispatch) -> usize {
    match d {
        XelisDispatch::Goto => 0,
        XelisDispatch::Branchless => 1,
        XelisDispatch::Outlined => 2,
    }
}

fn dispatch_from_code(code: usize) -> XelisDispatch {
    match code {
        0 => XelisDispatch::Goto,
        1 => XelisDispatch::Branchless,
        _ => XelisDispatch::Outlined,
    }
}

/// Runs offline multi-thread `(lanes 1..4) x (goto, outlined)` sweep and single-thread
/// stage1/3/4 profiler breakdown (`xelis_v3_profile_batch`), printing formatted tables.
pub fn run_bench_xelis(
    threads: usize,
    arch: XelisArch,
    nt_stage1: bool,
    secs_per_point: u64,
) -> Result<(), String> {
    println!(
        "=== xelis-miner-mango --bench-xelis ===\n\
         Arch: {} | Threads: {} | NT-Stage1: {} | Duration: {}s/point",
        arch_display_name(arch),
        threads,
        nt_stage1,
        secs_per_point
    );

    println!("\n[1/2] Multi-thread throughput sweep ({threads} threads):");
    println!(
        "{:<8} {:<12} {:<14} {:>14} {:>14}",
        "Lanes", "Dispatch", "Slab", "Total H/s", "Per-Thread H/s"
    );
    println!("{}", "-".repeat(67));

    let mut configs = Vec::new();
    for lanes in 1..=XELIS_V3_MAX_LANES {
        for dispatch in [XelisDispatch::Goto, XelisDispatch::Outlined] {
            configs.push(BenchConfig {
                lanes,
                dispatch,
                warmup: Duration::from_millis(300),
                measure: Duration::from_secs(secs_per_point),
            });
        }
    }

    let results = run_parallel_sweep(threads, arch, nt_stage1, &configs)?;
    let mut best: Option<TuningResult> = None;
    for r in &results {
        println!(
            "{:<8} {:<12} {:<14} {:>14.2} {:>14.2}",
            r.lanes,
            r.dispatch.as_str(),
            r.slab_mode,
            r.total_hs,
            r.total_hs / (threads as f64)
        );
        if best.as_ref().map(|b| r.total_hs > b.total_hs).unwrap_or(true) {
            best = Some(r.clone());
        }
    }

    // Allocate probe_slab ONLY after sweep slabs are completely freed.
    let probe_slab = ScratchpadSlab::alloc(XELIS_V3_MAX_LANES)?;
    let probe_pads = probe_slab.pad_ptrs();

    println!(
        "\n[2/2] Stage micro-profiler breakdown (1 thread, slab={}, xelis_v3_profile_batch):",
        probe_slab.mode()
    );
    println!(
        "{:<8} {:<12} {:>13} {:>13} {:>13} {:>13}",
        "Lanes", "Dispatch", "Stage1 us/h", "Stage3 us/h", "Stage4 us/h", "1T Total H/s"
    );
    println!("{}", "-".repeat(78));

    let profile_iters = 200usize;
    for lanes in 1..=XELIS_V3_MAX_LANES {
        for dispatch in [XelisDispatch::Goto, XelisDispatch::Outlined] {
            let prof = profile_batch(
                &probe_pads[..lanes],
                lanes,
                arch,
                dispatch,
                nt_stage1,
                profile_iters,
            );
            println!(
                "{:<8} {:<12} {:>13.2} {:>13.2} {:>13.2} {:>13.2}",
                lanes,
                dispatch.as_str(),
                prof.stage1_us_per_hash,
                prof.stage3_us_per_hash,
                prof.stage4_us_per_hash,
                prof.total_hs
            );
        }
    }

    if let Some(b) = best {
        println!(
            "\nBest multi-thread config: --lanes {} --dispatch {} ({:.2} H/s, slab={})",
            b.lanes,
            b.dispatch.as_str(),
            b.total_hs,
            b.slab_mode
        );
    }

    Ok(())
}

fn run_parallel_sweep(
    threads: usize,
    arch: XelisArch,
    nt_stage1: bool,
    configs: &[BenchConfig],
) -> Result<Vec<TuningResult>, String> {
    // Group configs by `lanes` (preserving order) so each `lanes` group uses ONE shared
    // slab of `threads * lanes` pads and releases it completely before the next `lanes` group.
    let mut groups: Vec<(usize, Vec<(usize, BenchConfig)>)> = Vec::new();
    for (idx, cfg) in configs.iter().enumerate() {
        if let Some((_, list)) = groups.iter_mut().find(|(l, _)| *l == cfg.lanes) {
            list.push((idx, cfg.clone()));
        } else {
            groups.push((cfg.lanes, vec![(idx, cfg.clone())]));
        }
    }

    let mut ordered_out: Vec<Option<TuningResult>> = vec![None; configs.len()];

    for (lanes, group_cfgs) in groups {
        let slab = Arc::new(ScratchpadSlab::alloc(threads * lanes)?);
        let slab_mode = slab.mode().to_string();

        let start_barrier = Arc::new(Barrier::new(threads + 1));
        let end_barrier = Arc::new(Barrier::new(threads + 1));
        let stop_flag = Arc::new(AtomicUsize::new(0));
        let measuring_flag = Arc::new(AtomicUsize::new(0));
        let hash_counter = Arc::new(AtomicU64::new(0));
        let active_dispatch = Arc::new(AtomicUsize::new(0));

        let mut handles = Vec::with_capacity(threads);
        for tid_idx in 0..threads {
            let tid = tid_idx + 1;
            let thread_pads = ScratchpadSlab::thread_pads(&slab, tid_idx * lanes, lanes)?;
            let sb = Arc::clone(&start_barrier);
            let eb = Arc::clone(&end_barrier);
            let stop = Arc::clone(&stop_flag);
            let measuring = Arc::clone(&measuring_flag);
            let counter = Arc::clone(&hash_counter);
            let disp_atom = Arc::clone(&active_dispatch);
            let num_configs = group_cfgs.len();

            let h = std::thread::Builder::new()
                .name(format!("bench-{tid}"))
                .spawn(move || {
                    let mut inputs = [[0u8; XELIS_V3_TEMPLATE_SIZE]; XELIS_V3_MAX_LANES];
                    let mut hashes = [[0u8; XELIS_V3_HASH_SIZE]; XELIS_V3_MAX_LANES];
                    let mut nonce_base = 1u64;
                    let nt_flag: c_int = if nt_stage1 { 1 } else { 0 };

                    for _ in 0..num_configs {
                        sb.wait();
                        let dispatch = dispatch_from_code(disp_atom.load(Ordering::Acquire));

                        while stop.load(Ordering::Relaxed) == 0 {
                            for l in 0..lanes {
                                let n = encode_nonce(nonce_base, tid);
                                nonce_base = nonce_base.wrapping_add(1);
                                inputs[l][40..48].copy_from_slice(&n.to_le_bytes());
                            }
                            unsafe {
                                xelis_v3_hash_batch(
                                    inputs.as_ptr() as *const u8,
                                    thread_pads.as_ptr(),
                                    hashes.as_mut_ptr() as *mut u8,
                                    lanes as c_int,
                                    arch,
                                    dispatch,
                                    nt_flag,
                                );
                            }
                            if measuring.load(Ordering::Relaxed) != 0 {
                                counter.fetch_add(lanes as u64, Ordering::Relaxed);
                            }
                        }
                        eb.wait();
                    }
                })
                .map_err(|e| format!("failed to spawn bench thread {tid}: {e}"))?;
            handles.push(h);
        }

        for (orig_idx, cfg) in group_cfgs {
            active_dispatch.store(dispatch_to_code(cfg.dispatch), Ordering::Release);
            stop_flag.store(0, Ordering::Release);
            measuring_flag.store(0, Ordering::Release);
            hash_counter.store(0, Ordering::Release);

            start_barrier.wait();
            std::thread::sleep(cfg.warmup);
            measuring_flag.store(1, Ordering::Release);
            let t0 = Instant::now();
            std::thread::sleep(cfg.measure);
            measuring_flag.store(0, Ordering::Release);
            let elapsed = t0.elapsed().as_secs_f64();
            let measured = hash_counter.load(Ordering::Acquire);
            stop_flag.store(1, Ordering::Release);
            end_barrier.wait();

            ordered_out[orig_idx] = Some(TuningResult {
                lanes: cfg.lanes,
                dispatch: cfg.dispatch,
                total_hs: (measured as f64) / elapsed.max(0.001),
                slab_mode: slab_mode.clone(),
            });
        }

        for h in handles {
            let _ = h.join();
        }
        drop(slab);
    }

    Ok(ordered_out
        .into_iter()
        .map(|o| o.expect("all sweep configs populated"))
        .collect())
}

/// Resolves `(lanes, dispatch)` via the startup multi-thread auto-tuner when either is `Auto`.
pub fn resolve_tuning(
    threads: usize,
    arch: XelisArch,
    nt_stage1: bool,
    lanes_opt: AutoOr<usize>,
    dispatch_opt: AutoOr<XelisDispatch>,
) -> Result<(usize, XelisDispatch), String> {
    if let (AutoOr::Fixed(l), AutoOr::Fixed(d)) = (lanes_opt, dispatch_opt) {
        return Ok((l, d));
    }

    let lane_candidates: Vec<usize> = match lanes_opt {
        AutoOr::Auto => (1..=3).collect(),
        AutoOr::Fixed(l) => vec![l],
    };
    let disp_candidates: Vec<XelisDispatch> = match dispatch_opt {
        AutoOr::Auto => vec![XelisDispatch::Goto, XelisDispatch::Outlined],
        AutoOr::Fixed(d) => vec![d],
    };

    let mut configs = Vec::new();
    for &lanes in &lane_candidates {
        for &dispatch in &disp_candidates {
            configs.push(BenchConfig {
                lanes,
                dispatch,
                warmup: Duration::from_millis(400),
                measure: Duration::from_millis(1500),
            });
        }
    }

    println!(
        "[TUNE] Auto-tuning {} config(s) across {} thread(s) (arch={})...",
        configs.len(),
        threads,
        arch_display_name(arch)
    );

    let results = run_parallel_sweep(threads, arch, nt_stage1, &configs)?;
    let mut best = results[0].clone();
    for r in &results {
        println!(
            "[TUNE]   lanes={} dispatch={:<10} slab={} -> {:.2} H/s",
            r.lanes,
            r.dispatch.as_str(),
            r.slab_mode,
            r.total_hs
        );
        if r.total_hs > best.total_hs {
            best = r.clone();
        }
    }
    println!(
        "[TUNE] Selected: lanes={} dispatch={} slab={} ({:.2} H/s)",
        best.lanes,
        best.dispatch.as_str(),
        best.slab_mode,
        best.total_hs
    );

    Ok((best.lanes, best.dispatch))
}

/// Spawns `threads` CPU worker threads backed by ONE shared hugepage/aligned slab.
pub fn spawn_workers(
    threads: usize,
    arch: XelisArch,
    lanes: usize,
    dispatch: XelisDispatch,
    nt_stage1: bool,
    no_pin: bool,
    shared: Arc<SharedMinerState>,
    submit_tx: Sender<ShareSubmission>,
) -> Result<Vec<std::thread::JoinHandle<()>>, String> {
    let total_pads = threads
        .checked_mul(lanes)
        .ok_or_else(|| "total_pads overflow".to_string())?;
    let slab = Arc::new(ScratchpadSlab::alloc(total_pads)?);
    println!(
        "[INIT] Worker slab mode: {} (threads={}, lanes={}, total_pads={}, dispatch={}, arch={})",
        slab.mode(),
        threads,
        lanes,
        total_pads,
        dispatch.as_str(),
        arch_display_name(arch)
    );

    let ordered_cpus = if no_pin {
        println!("[CPU] Worker thread pinning disabled (--no-pin)");
        None
    } else {
        match discover_ordered_cpus() {
            Ok(cpus) if !cpus.is_empty() => Some(cpus),
            Ok(_) => {
                eprintln!("[CPU] Warning: empty allowed CPU list; continuing unpinned");
                None
            }
            Err(e) => {
                eprintln!("[CPU] Warning: CPU affinity discovery failed ({e}); continuing unpinned");
                None
            }
        }
    };

    let (pin_tx, pin_rx) = mpsc::channel::<(usize, Result<usize, String>)>();
    let mut handles = Vec::with_capacity(threads);
    let nt_flag: c_int = if nt_stage1 { 1 } else { 0 };

    for tid_idx in 0..threads {
        let tid = tid_idx + 1;
        let target_cpu = ordered_cpus
            .as_ref()
            .map(|cpus| cpus[tid_idx % cpus.len()]);
        let pin_report_tx = pin_tx.clone();
        let thread_pads = ScratchpadSlab::thread_pads(&slab, tid_idx * lanes, lanes)?;
        let s = Arc::clone(&shared);
        let tx = submit_tx.clone();
        let h = std::thread::Builder::new()
            .name(format!("worker-{tid}"))
            .spawn(move || {
                if let Some(cpu_id) = target_cpu {
                    let res = pin_current_thread(cpu_id).map(|()| cpu_id);
                    let _ = pin_report_tx.send((tid, res));
                }
                drop(pin_report_tx);

                let mut inputs = [[0u8; XELIS_V3_TEMPLATE_SIZE]; XELIS_V3_MAX_LANES];
                let mut hashes = [[0u8; XELIS_V3_HASH_SIZE]; XELIS_V3_MAX_LANES];
                let mut local_seq = 0u64;
                let mut current_job: Option<Arc<MiningJob>> = None;
                let mut nonce_counter = 1u64;
                let mut local_hashes = 0u64;

                while !s.abort.load(Ordering::Relaxed) {
                    let latest_seq = s.job_seq.load(Ordering::Acquire);
                    if latest_seq == 0 || !s.connected.load(Ordering::Acquire) {
                        if local_hashes > 0 {
                            s.total_hashes.fetch_add(local_hashes, Ordering::Relaxed);
                            local_hashes = 0;
                        }
                        std::thread::sleep(Duration::from_millis(50));
                        continue;
                    }

                    if latest_seq != local_seq {
                        let fetched = s
                            .current_job
                            .read()
                            .ok()
                            .and_then(|g| g.clone());
                        if let Some(job) = fetched {
                            for slot in &mut inputs[..lanes] {
                                slot.copy_from_slice(&job.template);
                            }
                            local_seq = job.seq;
                            current_job = Some(job);
                        } else {
                            std::thread::sleep(Duration::from_millis(20));
                            continue;
                        }
                    }

                    let Some(ref job) = current_job else {
                        continue;
                    };
                    if job.difficulty == 0 {
                        std::thread::sleep(Duration::from_millis(20));
                        continue;
                    }

                    let mut batch_nonces = [0u64; XELIS_V3_MAX_LANES];
                    for l in 0..lanes {
                        let n = encode_nonce(nonce_counter, tid);
                        nonce_counter = nonce_counter.wrapping_add(1);
                        batch_nonces[l] = n;
                        inputs[l][40..48].copy_from_slice(&n.to_le_bytes());
                    }

                    unsafe {
                        xelis_v3_hash_batch(
                            inputs.as_ptr() as *const u8,
                            thread_pads.as_ptr(),
                            hashes.as_mut_ptr() as *mut u8,
                            lanes as c_int,
                            arch,
                            dispatch,
                            nt_flag,
                        );
                    }

                    local_hashes += lanes as u64;
                    if local_hashes >= 256 {
                        s.total_hashes.fetch_add(local_hashes, Ordering::Relaxed);
                        local_hashes = 0;
                    }

                    for l in 0..lanes {
                        if hash_meets_target(&hashes[l], &job.target_le)
                            && s.job_seq.load(Ordering::Relaxed) == local_seq
                        {
                            println!(
                                "Thread {tid} found share! (job={} nonce={:016x})",
                                job.job_id, batch_nonces[l]
                            );
                            let _ = tx.send(ShareSubmission {
                                submit_user: job.submit_user.clone(),
                                job_id: job.job_id.clone(),
                                nonce: batch_nonces[l],
                            });
                        }
                    }
                }

                if local_hashes > 0 {
                    s.total_hashes.fetch_add(local_hashes, Ordering::Relaxed);
                }
            })
            .map_err(|e| format!("failed to spawn worker-{tid}: {e}"))?;
        handles.push(h);
    }
    drop(pin_tx);

    if ordered_cpus.is_some() {
        let mut pinned: Vec<Option<usize>> = vec![None; threads];
        for (tid, res) in pin_rx {
            match res {
                Ok(cpu_id) => {
                    if let Some(slot) = pinned.get_mut(tid.saturating_sub(1)) {
                        *slot = Some(cpu_id);
                    }
                }
                Err(e) => {
                    eprintln!("[CPU] Warning: failed to pin worker-{tid} ({e}); continuing unpinned");
                }
            }
        }
        let ok_cpus: Vec<usize> = pinned.into_iter().flatten().collect();
        if !ok_cpus.is_empty() {
            println!("[CPU] Pinned worker threads to physical-first CPUs: {ok_cpus:?}");
        }
    }

    Ok(handles)
}
