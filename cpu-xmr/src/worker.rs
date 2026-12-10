//! Multi-thread RandomX mining workers and `--bench-rx` offline throughput + stage profiler.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use crate::affinity::{discover_ordered_cpus, pin_current_thread};
use crate::msr::apply_randomx_msr;
use crate::randomx::{
    available_ram_mib, cpu_has_bmi2, cpu_has_vaes, ProcessMemStats, RxEngine, RxRuntimeOptions,
    RANDOMX_HASH_SIZE,
};
use crate::stratum::{MiningJob, ShareSubmission, SharedMinerState};
use crate::target::{
    encode_nonce32, format_nonce32_hex, hex_encode_lower, write_nonce_at_39,
};

/// Offline multi-thread RandomX benchmark (`--bench-rx [SECS]`).
pub fn run_bench_rx(
    threads: usize,
    init_threads: usize,
    opts: RxRuntimeOptions,
    no_pin: bool,
    use_msr: bool,
    run_profile: bool,
    secs: u64,
) -> Result<(), String> {
    let avail_before = available_ram_mib();
    println!(
        "=== xmr-miner-mango {} --bench-rx ===\n\
         Mode: {} | Threads: {} (init={}) | HugePages: {} | THP: {} | JIT: {} | AES: {} | BMI2: {} | VAES: {} | Duration: {}s | AvailRAM(before): {:?} MiB",
        crate::MINER_VERSION,
        opts.mode.as_str(),
        threads,
        init_threads,
        opts.use_hugepages,
        opts.use_thp,
        opts.use_jit,
        opts.use_hard_aes,
        cpu_has_bmi2(),
        cpu_has_vaes(),
        secs,
        avail_before
    );

    let ordered_cpus = if no_pin {
        None
    } else {
        discover_ordered_cpus().ok().filter(|v| !v.is_empty())
    };
    let bench_cpus: Vec<usize> = match ordered_cpus {
        Some(ref cpus) => (0..threads).map(|i| cpus[i % cpus.len()]).collect(),
        None => (0..threads).collect(),
    };
    if ordered_cpus.is_some() {
        println!("[CPU] Pinning benchmark threads physical-first: {bench_cpus:?}");
    }

    let _msr_guard = apply_randomx_msr(use_msr, &bench_cpus);

    let engine = RxEngine::new(opts, init_threads);
    let seed = [0x42u8; 32];
    let (_ep, summary, _arch, _) = engine.ensure_seed(&seed)?;
    let avail_after = available_ram_mib();
    println!("[INIT] Engine: {summary} | AvailRAM(after): {:?} MiB", avail_after);

    let start_barrier = Arc::new(Barrier::new(threads + 1));
    let end_barrier = Arc::new(Barrier::new(threads + 1));
    let stop_flag = Arc::new(AtomicUsize::new(0));
    let measuring_flag = Arc::new(AtomicUsize::new(0));
    let hash_counter = Arc::new(AtomicU64::new(0));
    let lp_vm_count = Arc::new(AtomicUsize::new(0));
    let (tier_tx, tier_rx) = mpsc::channel::<String>();

    let mut handles = Vec::with_capacity(threads);
    for tid_idx in 0..threads {
        let eng = Arc::clone(&engine);
        let cpu_target = ordered_cpus
            .as_ref()
            .map(|c| c[tid_idx % c.len()]);
        let sb = Arc::clone(&start_barrier);
        let eb = Arc::clone(&end_barrier);
        let stop = Arc::clone(&stop_flag);
        let measuring = Arc::clone(&measuring_flag);
        let counter = Arc::clone(&hash_counter);
        let lp_cnt = Arc::clone(&lp_vm_count);
        let t_tx = tier_tx.clone();

        let h = std::thread::Builder::new()
            .name(format!("rx-bench-{}", tid_idx + 1))
            .spawn(move || -> Result<(), String> {
                if let Some(cpu) = cpu_target {
                    let _ = pin_current_thread(cpu);
                }
                let mut vm = eng.create_vm()?;
                if vm.large_pages_vm {
                    lp_cnt.fetch_add(1, Ordering::Relaxed);
                }
                let _ = t_tx.send(vm.scratchpad_tier.clone());
                drop(t_tx);

                let mut blob = [0x5Au8; 76];
                let mut nonce_ctr = 1u32;
                let n0 = encode_nonce32(nonce_ctr, tid_idx, threads);
                nonce_ctr = nonce_ctr.wrapping_add(1);
                write_nonce_at_39(&mut blob, n0);

                sb.wait();
                vm.calculate_hash_first(&blob);
                let mut out = [0u8; RANDOMX_HASH_SIZE];
                let mut local = 0u64;

                while stop.load(Ordering::Relaxed) == 0 {
                    let next_n = encode_nonce32(nonce_ctr, tid_idx, threads);
                    nonce_ctr = nonce_ctr.wrapping_add(1);
                    write_nonce_at_39(&mut blob, next_n);
                    vm.calculate_hash_next(&blob, &mut out);

                    if measuring.load(Ordering::Relaxed) != 0 {
                        local += 1;
                        if local >= 16 {
                            counter.fetch_add(local, Ordering::Relaxed);
                            local = 0;
                        }
                    } else {
                        local = 0;
                    }
                }
                if local > 0 && measuring.load(Ordering::Relaxed) != 0 {
                    counter.fetch_add(local, Ordering::Relaxed);
                }
                eb.wait();
                Ok(())
            })
            .map_err(|e| format!("failed to spawn bench thread: {e}"))?;
        handles.push(h);
    }
    drop(tier_tx);

    start_barrier.wait();
    std::thread::sleep(Duration::from_secs(2));
    hash_counter.store(0, Ordering::Release);
    measuring_flag.store(1, Ordering::Release);
    let t0 = Instant::now();
    std::thread::sleep(Duration::from_secs(secs));
    measuring_flag.store(0, Ordering::Release);
    let elapsed = t0.elapsed().as_secs_f64();
    let mem_active = ProcessMemStats::sample();
    stop_flag.store(1, Ordering::Release);
    end_barrier.wait();

    for h in handles {
        h.join()
            .map_err(|_| "bench thread panicked".to_string())??;
    }

    let vm_tiers: Vec<String> = tier_rx.into_iter().collect();
    let sample_vm_tier = vm_tiers.first().map(|s| s.as_str()).unwrap_or("Unknown");
    let hashes = hash_counter.load(Ordering::Acquire);
    let total_hs = (hashes as f64) / elapsed.max(0.001);
    let per_thread = total_hs / (threads as f64);
    println!(
        "[RESULT] Hashes: {hashes} in {elapsed:.2}s | Total: {total_hs:.2} H/s | Per-Thread: {per_thread:.2} H/s | VM_HP: {}/{} (tier={}) | Mem: {}",
        lp_vm_count.load(Ordering::Relaxed),
        threads,
        sample_vm_tier,
        mem_active.format_compact()
    );

    if run_profile {
        if let Some(cpu0) = ordered_cpus.as_ref().and_then(|c| c.first().copied()) {
            let _ = pin_current_thread(cpu0);
        }
        let mut pvm = engine.create_vm()?;
        let _ = pvm.profile(20); // short JIT/cache warmup
        let stats = pvm.profile(200);
        let pct = |x: f64| if stats.total_us_per_hash > 0.0 { 100.0 * x / stats.total_us_per_hash } else { 0.0 };
        println!(
            "[PROFILE 1T x200] total={:.1} us/h ({:.2} H/s) | exec={:.1} us ({:.1}%) | jit={:.1} us ({:.1}%) | aes={:.1} us ({:.1}%) | blake2b={:.1} us ({:.1}%)",
            stats.total_us_per_hash,
            if stats.total_us_per_hash > 0.0 { 1_000_000.0 / stats.total_us_per_hash } else { 0.0 },
            stats.exec_us_per_hash,
            pct(stats.exec_us_per_hash),
            stats.compile_us_per_hash,
            pct(stats.compile_us_per_hash),
            stats.aes_us_per_hash,
            pct(stats.aes_us_per_hash),
            stats.blake2b_us_per_hash,
            pct(stats.blake2b_us_per_hash),
        );
    }

    Ok(())
}

/// Spawns `threads` RandomX CPU worker threads pinned physical-core-first.
pub fn spawn_workers(
    threads: usize,
    no_pin: bool,
    rx_engine: Arc<RxEngine>,
    shared: Arc<SharedMinerState>,
    submit_tx: Sender<ShareSubmission>,
) -> Result<(Vec<usize>, Vec<std::thread::JoinHandle<()>>), String> {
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
    let mut mapped_cpus = Vec::with_capacity(threads);

    for tid_idx in 0..threads {
        let tid = tid_idx + 1;
        let target_cpu = ordered_cpus
            .as_ref()
            .map(|cpus| cpus[tid_idx % cpus.len()]);
        if let Some(c) = target_cpu {
            mapped_cpus.push(c);
        }
        let pin_report_tx = pin_tx.clone();
        let eng = Arc::clone(&rx_engine);
        let s = Arc::clone(&shared);
        let tx = submit_tx.clone();

        let h = std::thread::Builder::new()
            .name(format!("rx-worker-{tid}"))
            .spawn(move || {
                if let Some(cpu_id) = target_cpu {
                    let res = pin_current_thread(cpu_id).map(|()| cpu_id);
                    let _ = pin_report_tx.send((tid, res));
                }
                drop(pin_report_tx);

                let mut vm_opt = None;
                let mut local_seq = 0u64;
                let mut current_job: Option<Arc<MiningJob>> = None;
                let mut work_blob: Vec<u8> = Vec::new();
                let mut nonce_counter = 1u32;
                let mut inflight_nonce = 0u32;
                let mut has_inflight = false;
                let mut hash_out = [0u8; RANDOMX_HASH_SIZE];
                let mut local_hashes = 0u64;

                while !s.abort.load(Ordering::Relaxed) {
                    if !s.connected.load(Ordering::Acquire)
                        || s.epoch_paused.load(Ordering::Acquire)
                        || s.job_seq.load(Ordering::Acquire) == 0
                    {
                        has_inflight = false;
                        if local_hashes > 0 {
                            s.total_hashes.fetch_add(local_hashes, Ordering::Relaxed);
                            local_hashes = 0;
                        }
                        std::thread::sleep(Duration::from_millis(25));
                        continue;
                    }

                    let latest_seq = s.job_seq.load(Ordering::Acquire);
                    if latest_seq != local_seq {
                        let fetched = s.current_job.read().ok().and_then(|g| g.clone());
                        let Some(job) = fetched else {
                            std::thread::sleep(Duration::from_millis(20));
                            continue;
                        };
                        if eng.current_epoch() != job.rx_epoch {
                            has_inflight = false;
                            std::thread::sleep(Duration::from_millis(20));
                            continue;
                        }
                        match vm_opt.as_mut() {
                            None => match eng.create_vm() {
                                Ok(vm) => {
                                    if tid == 1 {
                                        println!(
                                            "[RX] Worker-1 scratchpad tier: {} (hp={})",
                                            vm.scratchpad_tier, vm.large_pages_vm
                                        );
                                    }
                                    vm_opt = Some(vm);
                                }
                                Err(e) => {
                                    eprintln!("[RX] Worker {tid} VM create failed: {e}");
                                    std::thread::sleep(Duration::from_secs(1));
                                    continue;
                                }
                            },
                            Some(vm) => {
                                if let Err(e) = eng.rebind_vm(vm) {
                                    eprintln!("[RX] Worker {tid} VM rebind failed: {e}");
                                    std::thread::sleep(Duration::from_secs(1));
                                    continue;
                                }
                            }
                        }

                        work_blob.clear();
                        work_blob.extend_from_slice(&job.blob);
                        local_seq = job.seq;
                        current_job = Some(job);
                        has_inflight = false;
                    }

                    let (Some(ref job), Some(ref mut vm)) = (&current_job, &mut vm_opt) else {
                        continue;
                    };

                    if !has_inflight {
                        let n = encode_nonce32(nonce_counter, tid_idx, threads);
                        nonce_counter = nonce_counter.wrapping_add(1);
                        write_nonce_at_39(&mut work_blob, n);
                        vm.calculate_hash_first(&work_blob);
                        inflight_nonce = n;
                        has_inflight = true;
                        continue;
                    }

                    let next_nonce = encode_nonce32(nonce_counter, tid_idx, threads);
                    nonce_counter = nonce_counter.wrapping_add(1);
                    write_nonce_at_39(&mut work_blob, next_nonce);
                    vm.calculate_hash_next(&work_blob, &mut hash_out);
                    let completed_nonce = inflight_nonce;
                    inflight_nonce = next_nonce;

                    local_hashes += 1;
                    if local_hashes >= 32 {
                        s.total_hashes.fetch_add(local_hashes, Ordering::Relaxed);
                        local_hashes = 0;
                    }

                    if job.target.matches_hash(&hash_out)
                        && s.job_seq.load(Ordering::Relaxed) == local_seq
                        && !s.epoch_paused.load(Ordering::Relaxed)
                    {
                        println!(
                            "Thread {tid} found share! (job={} nonce={} hash=..{})",
                            job.job_id,
                            format_nonce32_hex(completed_nonce),
                            hex_encode_lower(&hash_out[24..32])
                        );
                        let _ = tx.send(ShareSubmission {
                            job_id: job.job_id.clone(),
                            nonce: completed_nonce,
                            result_hash: hash_out,
                        });
                    }
                }

                if local_hashes > 0 {
                    s.total_hashes.fetch_add(local_hashes, Ordering::Relaxed);
                }
            })
            .map_err(|e| format!("failed to spawn rx-worker-{tid}: {e}"))?;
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

    Ok((mapped_cpus, handles))
}
