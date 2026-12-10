//! Safe Rust wrapper around optimized `tevador/RandomX` (BSD-3-Clause) engine:
//! - Tiered allocator (`1GB-HugeTLB` -> `2MB-HugeTLB` -> `2MB-THP` -> `WinLargePage` -> `4KB`)
//! - Fast-Mode immediate `-256 MiB` cache release after parallel dataset initialization
//! - Independent per-VM Large Pages + runtime `VAES`/`AVX2`/`BMI2`/zero-stall `mxcsrTable` JIT
//! - Real process RSS / PeakRSS / AnonHugePages telemetry and stage profiler

use std::ffi::CStr;
use std::os::raw::{c_char, c_int, c_ulong, c_void};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Instant;

use crate::target::{hex_decode_into, hex_encode_lower};

pub const RANDOMX_HASH_SIZE: usize = 32;

pub const RANDOMX_FLAG_DEFAULT: c_int = 0;
pub const RANDOMX_FLAG_LARGE_PAGES: c_int = 1;
pub const RANDOMX_FLAG_HARD_AES: c_int = 2;
pub const RANDOMX_FLAG_FULL_MEM: c_int = 4;
pub const RANDOMX_FLAG_JIT: c_int = 8;
#[allow(dead_code)]
pub const RANDOMX_FLAG_SECURE: c_int = 16;
pub const RANDOMX_FLAG_ARGON2_SSSE3: c_int = 32;
pub const RANDOMX_FLAG_ARGON2_AVX2: c_int = 64;

/// Minimum available physical RAM (MiB) required for Auto mode to select Fast Mode
/// (~2080 MiB dataset + ~256 MiB transient init headroom + per-thread scratchpads).
pub const FAST_MODE_MIN_AVAIL_MIB: u64 = 2600;

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct RxProfileStats {
    pub aes_us_per_hash: f64,
    pub compile_us_per_hash: f64,
    pub exec_us_per_hash: f64,
    pub blake2b_us_per_hash: f64,
    pub total_us_per_hash: f64,
}

#[repr(C)]
struct randomx_cache {
    _private: [u8; 0],
}

#[repr(C)]
struct randomx_dataset {
    _private: [u8; 0],
}

#[repr(C)]
struct randomx_vm {
    _private: [u8; 0],
}

extern "C" {
    fn randomx_get_flags() -> c_int;
    fn randomx_alloc_cache(flags: c_int) -> *mut randomx_cache;
    fn randomx_init_cache(cache: *mut randomx_cache, key: *const c_void, key_size: usize);
    fn randomx_release_cache(cache: *mut randomx_cache);

    fn randomx_alloc_dataset(flags: c_int) -> *mut randomx_dataset;
    fn randomx_dataset_item_count() -> c_ulong;
    fn randomx_init_dataset(
        dataset: *mut randomx_dataset,
        cache: *mut randomx_cache,
        start_item: c_ulong,
        item_count: c_ulong,
    );
    fn randomx_release_dataset(dataset: *mut randomx_dataset);

    fn randomx_create_vm(
        flags: c_int,
        cache: *mut randomx_cache,
        dataset: *mut randomx_dataset,
    ) -> *mut randomx_vm;
    fn randomx_vm_set_cache(machine: *mut randomx_vm, cache: *mut randomx_cache);
    fn randomx_vm_set_dataset(machine: *mut randomx_vm, dataset: *mut randomx_dataset);
    fn randomx_destroy_vm(machine: *mut randomx_vm);

    fn randomx_calculate_hash(
        machine: *mut randomx_vm,
        input: *const c_void,
        input_size: usize,
        output: *mut c_void,
    );
    fn randomx_calculate_hash_first(
        machine: *mut randomx_vm,
        input: *const c_void,
        input_size: usize,
    );
    fn randomx_calculate_hash_next(
        machine: *mut randomx_vm,
        next_input: *const c_void,
        next_input_size: usize,
        output: *mut c_void,
    );
    fn randomx_calculate_hash_last(machine: *mut randomx_vm, output: *mut c_void);

    fn randomx_set_thp_enabled(enabled: c_int);
    fn randomx_get_dataset_tier(dataset: *const randomx_dataset) -> *const c_char;
    fn randomx_get_vm_scratchpad_tier(machine: *const randomx_vm) -> *const c_char;
    fn randomx_cpu_has_bmi2() -> c_int;
    fn randomx_cpu_has_vaes() -> c_int;
    fn randomx_profile_vm(machine: *mut randomx_vm, iters: c_int, out: *mut RxProfileStats);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxMode {
    Auto,
    Fast,
    Light,
}

impl RxMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "fast" | "full" => Ok(Self::Fast),
            "light" => Ok(Self::Light),
            other => Err(format!("invalid --rx-mode '{other}' (expected auto|fast|light)")),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Fast => "fast",
            Self::Light => "light",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RxRuntimeOptions {
    pub mode: RxMode,
    pub use_hugepages: bool,
    pub use_thp: bool,
    pub use_jit: bool,
    pub use_hard_aes: bool,
}

impl Default for RxRuntimeOptions {
    fn default() -> Self {
        Self {
            mode: RxMode::Auto,
            use_hugepages: true,
            use_thp: true,
            use_jit: true,
            use_hard_aes: true,
        }
    }
}

pub fn recommended_flags() -> c_int {
    unsafe { randomx_get_flags() }
}

pub fn cpu_has_bmi2() -> bool {
    unsafe { randomx_cpu_has_bmi2() != 0 }
}

pub fn cpu_has_vaes() -> bool {
    unsafe { randomx_cpu_has_vaes() != 0 }
}

pub fn cstr_label(ptr: *const c_char) -> String {
    if ptr.is_null() {
        "Unknown".to_string()
    } else {
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned()
    }
}

pub fn describe_flags(flags: c_int, dataset_tier: Option<&str>) -> String {
    let mut parts = Vec::new();
    parts.push(if (flags & RANDOMX_FLAG_FULL_MEM) != 0 {
        "fast"
    } else {
        "light"
    });
    if (flags & RANDOMX_FLAG_JIT) != 0 {
        parts.push("jit");
        if cpu_has_bmi2() {
            parts.push("bmi2");
        }
    } else {
        parts.push("interp");
    }
    if (flags & RANDOMX_FLAG_HARD_AES) != 0 {
        if cpu_has_vaes() {
            parts.push("vaes");
        } else {
            parts.push("aes-ni");
        }
    } else {
        parts.push("soft-aes");
    }
    if let Some(tier) = dataset_tier {
        if tier != "None" && !tier.is_empty() {
            parts.push(match tier {
                "1GB-HugeTLB" => "1gb-hp",
                "2MB-HugeTLB" => "2mb-hp",
                "2MB-THP" => "2mb-thp",
                "WinLargePage" => "win-lp",
                "4KB-VirtualAlloc" => "4k-va",
                "4KB-MMap" => "4k-mmap",
                _ => "mem",
            });
        }
    } else if (flags & RANDOMX_FLAG_LARGE_PAGES) != 0 {
        parts.push("hugepages");
    } else {
        parts.push("4k-pages");
    }
    if (flags & RANDOMX_FLAG_ARGON2_AVX2) != 0 {
        parts.push("argon2-avx2");
    } else if (flags & RANDOMX_FLAG_ARGON2_SSSE3) != 0 {
        parts.push("argon2-ssse3");
    }
    parts.join("+")
}

/// Real OS process memory snapshot (`RSS / PeakRSS / AnonHugePages / Swap`).
#[derive(Debug, Clone, Default)]
pub struct ProcessMemStats {
    pub rss_mib: Option<u64>,
    pub peak_rss_mib: Option<u64>,
    pub anon_hugepages_mib: Option<u64>,
    pub swap_mib: Option<u64>,
}

impl ProcessMemStats {
    pub fn sample() -> Self {
        platform_mem::sample_process_mem()
    }

    pub fn format_compact(&self) -> String {
        let fmt = |v: Option<u64>| v.map(|n| format!("{n}M")).unwrap_or_else(|| "?".to_string());
        format!(
            "rss={} peak={} anon_hp={} swap={}",
            fmt(self.rss_mib),
            fmt(self.peak_rss_mib),
            fmt(self.anon_hugepages_mib),
            fmt(self.swap_mib)
        )
    }
}

/// Probes available physical memory (MiB) without counting disk swap.
pub fn available_ram_mib() -> Option<u64> {
    platform_mem::available_ram_mib()
}

#[cfg(target_os = "linux")]
mod platform_mem {
    use super::ProcessMemStats;

    fn parse_kb_field(txt: &str, prefix: &str) -> Option<u64> {
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix(prefix) {
                return rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok());
            }
        }
        None
    }

    pub fn available_ram_mib() -> Option<u64> {
        let txt = std::fs::read_to_string("/proc/meminfo").ok()?;
        let mem_avail_kb = parse_kb_field(&txt, "MemAvailable:")?;
        let hp_free_pages = parse_kb_field(&txt, "HugePages_Free:").unwrap_or(0);
        let hp_size_kb = parse_kb_field(&txt, "Hugepagesize:").unwrap_or(0);
        Some((mem_avail_kb + hp_free_pages.saturating_mul(hp_size_kb)) / 1024)
    }

    pub fn sample_process_mem() -> ProcessMemStats {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let smaps = std::fs::read_to_string("/proc/self/smaps_rollup").unwrap_or_default();
        ProcessMemStats {
            rss_mib: parse_kb_field(&status, "VmRSS:").map(|k| k / 1024),
            peak_rss_mib: parse_kb_field(&status, "VmHWM:").map(|k| k / 1024),
            anon_hugepages_mib: parse_kb_field(&smaps, "AnonHugePages:").map(|k| k / 1024),
            swap_mib: parse_kb_field(&status, "VmSwap:").map(|k| k / 1024),
        }
    }
}

#[cfg(windows)]
mod platform_mem {
    use super::ProcessMemStats;
    use std::ffi::c_void;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct MemoryStatusEx {
        dwLength: u32,
        dwMemoryLoad: u32,
        ullTotalPhys: u64,
        ullAvailPhys: u64,
        ullTotalPageFile: u64,
        ullAvailPageFile: u64,
        ullTotalVirtual: u64,
        ullAvailVirtual: u64,
        ullAvailExtendedVirtual: u64,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    struct ProcessMemoryCounters {
        cb: u32,
        PageFaultCount: u32,
        PeakWorkingSetSize: usize,
        WorkingSetSize: usize,
        QuotaPeakPagedPoolUsage: usize,
        QuotaPagedPoolUsage: usize,
        QuotaPeakNonPagedPoolUsage: usize,
        QuotaNonPagedPoolUsage: usize,
        PagefileUsage: usize,
        PeakPagefileUsage: usize,
    }

    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
        fn GetCurrentProcess() -> *mut c_void;
        fn K32GetProcessMemoryInfo(
            process: *mut c_void,
            ppsmem_counters: *mut ProcessMemoryCounters,
            cb: u32,
        ) -> i32;
    }

    pub fn available_ram_mib() -> Option<u64> {
        let mut st = MemoryStatusEx {
            dwLength: std::mem::size_of::<MemoryStatusEx>() as u32,
            dwMemoryLoad: 0,
            ullTotalPhys: 0,
            ullAvailPhys: 0,
            ullTotalPageFile: 0,
            ullAvailPageFile: 0,
            ullTotalVirtual: 0,
            ullAvailVirtual: 0,
            ullAvailExtendedVirtual: 0,
        };
        let ok = unsafe { GlobalMemoryStatusEx(&mut st) };
        if ok != 0 {
            Some(st.ullAvailPhys / (1024 * 1024))
        } else {
            None
        }
    }

    pub fn sample_process_mem() -> ProcessMemStats {
        let mut pmc = ProcessMemoryCounters {
            cb: std::mem::size_of::<ProcessMemoryCounters>() as u32,
            PageFaultCount: 0,
            PeakWorkingSetSize: 0,
            WorkingSetSize: 0,
            QuotaPeakPagedPoolUsage: 0,
            QuotaPagedPoolUsage: 0,
            QuotaPeakNonPagedPoolUsage: 0,
            QuotaNonPagedPoolUsage: 0,
            PagefileUsage: 0,
            PeakPagefileUsage: 0,
        };
        let ok = unsafe {
            K32GetProcessMemoryInfo(
                GetCurrentProcess(),
                &mut pmc,
                std::mem::size_of::<ProcessMemoryCounters>() as u32,
            )
        };
        if ok == 0 {
            return ProcessMemStats::default();
        }
        let mib = 1024 * 1024;
        ProcessMemStats {
            rss_mib: Some((pmc.WorkingSetSize / mib) as u64),
            peak_rss_mib: Some((pmc.PeakWorkingSetSize / mib) as u64),
            anon_hugepages_mib: None,
            swap_mib: Some((pmc.PagefileUsage.saturating_sub(pmc.WorkingSetSize) / mib) as u64),
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform_mem {
    use super::ProcessMemStats;
    pub fn available_ram_mib() -> Option<u64> {
        None
    }
    pub fn sample_process_mem() -> ProcessMemStats {
        ProcessMemStats::default()
    }
}

fn resolve_fast_mode(requested: RxMode) -> (bool, Option<u64>) {
    let avail = available_ram_mib();
    let fast = match requested {
        RxMode::Fast => true,
        RxMode::Light => false,
        RxMode::Auto => avail.map(|m| m >= FAST_MODE_MIN_AVAIL_MIB).unwrap_or(false),
    };
    (fast, avail)
}

fn build_base_flags(opts: RxRuntimeOptions) -> c_int {
    let rec = recommended_flags();
    let mut f = rec;
    if !opts.use_jit {
        f &= !RANDOMX_FLAG_JIT;
    }
    if !opts.use_hard_aes {
        f &= !RANDOMX_FLAG_HARD_AES;
    }
    if opts.use_hugepages {
        f |= RANDOMX_FLAG_LARGE_PAGES;
    }
    f
}

struct RawCache {
    ptr: NonNull<randomx_cache>,
}

unsafe impl Send for RawCache {}
unsafe impl Sync for RawCache {}

impl Drop for RawCache {
    fn drop(&mut self) {
        unsafe { randomx_release_cache(self.ptr.as_ptr()) };
    }
}

struct RawDataset {
    ptr: NonNull<randomx_dataset>,
}

unsafe impl Send for RawDataset {}
unsafe impl Sync for RawDataset {}

impl Drop for RawDataset {
    fn drop(&mut self) {
        unsafe { randomx_release_dataset(self.ptr.as_ptr()) };
    }
}

fn alloc_cache_with_fallback(flags: c_int) -> Result<(RawCache, bool), String> {
    let want_hp = (flags & RANDOMX_FLAG_LARGE_PAGES) != 0;
    let mut ptr = unsafe { randomx_alloc_cache(flags) };
    let mut got_hp = want_hp;
    if ptr.is_null() && want_hp {
        got_hp = false;
        ptr = unsafe { randomx_alloc_cache(flags & !RANDOMX_FLAG_LARGE_PAGES) };
    }
    let nn = NonNull::new(ptr)
        .ok_or_else(|| "randomx_alloc_cache failed (out of memory)".to_string())?;
    Ok((RawCache { ptr: nn }, got_hp))
}

fn init_dataset_parallel(ds: &RawDataset, cache: &RawCache, init_threads: usize) {
    let total_items = unsafe { randomx_dataset_item_count() };
    let workers = init_threads.max(1).min(total_items as usize);
    let cache_ptr_raw = cache.ptr.as_ptr() as usize;
    let ds_ptr_raw = ds.ptr.as_ptr() as usize;

    std::thread::scope(|scope| {
        let items_per = (total_items as usize) / workers;
        let rem = (total_items as usize) % workers;
        let mut start = 0usize;
        for w in 0..workers {
            let count = items_per + usize::from(w < rem);
            if count == 0 {
                continue;
            }
            let st = start as c_ulong;
            let cnt = count as c_ulong;
            start += count;
            scope.spawn(move || unsafe {
                randomx_init_dataset(
                    ds_ptr_raw as *mut randomx_dataset,
                    cache_ptr_raw as *mut randomx_cache,
                    st,
                    cnt,
                );
            });
        }
    });
}

/// Immutable RandomX state bound to a specific `seed_hash` epoch.
pub struct RxEpochState {
    pub seed_hash: [u8; 32],
    pub vm_flags: c_int,
    pub fast_mode: bool,
    pub dataset_tier: String,
    pub init_ms: u64,
    cache: Option<RawCache>,
    dataset: Option<RawDataset>,
    cache_base_flags: c_int,
}

impl RxEpochState {
    fn alloc_and_init(
        seed_hash: &[u8; 32],
        opts: RxRuntimeOptions,
        init_threads: usize,
    ) -> Result<Self, String> {
        unsafe { randomx_set_thp_enabled(if opts.use_thp { 1 } else { 0 }) };
        let t0 = Instant::now();
        let (want_fast, avail_mib) = resolve_fast_mode(opts.mode);
        let base_flags = build_base_flags(opts);

        if opts.mode == RxMode::Auto && !want_fast {
            eprintln!(
                "[RX] Auto-selected LIGHT mode (avail_ram={:?} MiB < {} MiB threshold; prevents swap thrashing)",
                avail_mib, FAST_MODE_MIN_AVAIL_MIB
            );
        }

        // Fast-mode priority: allocate 2080 MiB dataset FIRST so it claims hugepages before any transient cache.
        let mut fast_mode = want_fast;
        let mut dataset_opt: Option<RawDataset> = None;
        let mut dataset_tier = "None".to_string();

        if fast_mode {
            let mut ds_ptr = if opts.use_hugepages {
                unsafe { randomx_alloc_dataset(RANDOMX_FLAG_LARGE_PAGES) }
            } else {
                std::ptr::null_mut()
            };
            if ds_ptr.is_null() {
                ds_ptr = unsafe { randomx_alloc_dataset(RANDOMX_FLAG_DEFAULT) };
            }
            if let Some(nn) = NonNull::new(ds_ptr) {
                dataset_tier = cstr_label(unsafe { randomx_get_dataset_tier(nn.as_ptr()) });
                dataset_opt = Some(RawDataset { ptr: nn });
            } else {
                eprintln!(
                    "[RX] Warning: 2080 MiB dataset allocation failed (avail_ram={:?} MiB); falling back to LIGHT mode",
                    avail_mib
                );
                fast_mode = false;
            }
        }

        // In Fast Mode, allocate a transient 256 MiB cache WITHOUT LARGE_PAGES, populate dataset across all init_threads,
        // and immediately release the cache (-256 MiB resident RAM + zero HugePages stolen).
        let cache_no_lp_flags = base_flags & !RANDOMX_FLAG_LARGE_PAGES;
        let persistent_cache = if let Some(ref ds) = dataset_opt {
            let (temp_cache, _) = alloc_cache_with_fallback(cache_no_lp_flags)?;
            unsafe {
                randomx_init_cache(
                    temp_cache.ptr.as_ptr(),
                    seed_hash.as_ptr() as *const c_void,
                    seed_hash.len(),
                );
            }
            init_dataset_parallel(ds, &temp_cache, init_threads);
            drop(temp_cache);
            None
        } else {
            let (cache, got_hp) = alloc_cache_with_fallback(base_flags)?;
            unsafe {
                randomx_init_cache(
                    cache.ptr.as_ptr(),
                    seed_hash.as_ptr() as *const c_void,
                    seed_hash.len(),
                );
            }
            dataset_tier = if got_hp {
                if cfg!(windows) {
                    "WinLargePage".to_string()
                } else {
                    "2MB-HugeTLB".to_string()
                }
            } else if opts.use_thp && cfg!(target_os = "linux") {
                "2MB-THP".to_string()
            } else {
                "4KB-Page".to_string()
            };
            Some(cache)
        };

        let mut vm_flags = base_flags & !RANDOMX_FLAG_ARGON2_SSSE3 & !RANDOMX_FLAG_ARGON2_AVX2;
        if fast_mode {
            vm_flags |= RANDOMX_FLAG_FULL_MEM;
        }
        // Always attempt LARGE_PAGES independently for per-thread 2 MiB L3 scratchpads when enabled;
        // create_vm() falls back per-VM if the host lacks 2 MiB hugepages for scratchpads.
        if opts.use_hugepages {
            vm_flags |= RANDOMX_FLAG_LARGE_PAGES;
        }

        let init_ms = t0.elapsed().as_millis() as u64;
        Ok(Self {
            seed_hash: *seed_hash,
            vm_flags,
            fast_mode,
            dataset_tier,
            init_ms,
            cache: persistent_cache,
            dataset: dataset_opt,
            cache_base_flags: cache_no_lp_flags,
        })
    }

    /// Re-initializes the existing dataset (or persistent Light cache) in-place on 2048-block `seed_hash` switch.
    fn reinit_in_place(&mut self, seed_hash: &[u8; 32], init_threads: usize) -> Result<(), String> {
        let t0 = Instant::now();
        if let Some(ref ds) = self.dataset {
            let (temp_cache, _) = alloc_cache_with_fallback(self.cache_base_flags)?;
            unsafe {
                randomx_init_cache(
                    temp_cache.ptr.as_ptr(),
                    seed_hash.as_ptr() as *const c_void,
                    seed_hash.len(),
                );
            }
            init_dataset_parallel(ds, &temp_cache, init_threads);
            drop(temp_cache);
        } else if let Some(ref cache) = self.cache {
            unsafe {
                randomx_init_cache(
                    cache.ptr.as_ptr(),
                    seed_hash.as_ptr() as *const c_void,
                    seed_hash.len(),
                );
            }
        }
        self.seed_hash = *seed_hash;
        self.init_ms = t0.elapsed().as_millis() as u64;
        Ok(())
    }

    pub fn cache_resident(&self) -> bool {
        self.cache.is_some()
    }

    pub fn summary(&self) -> String {
        let mem = ProcessMemStats::sample().format_compact();
        format!(
            "{} (tier={} cache_kept={} init={}ms avail_ram={}MiB | {})",
            describe_flags(self.vm_flags, Some(&self.dataset_tier)),
            self.dataset_tier,
            self.cache_resident(),
            self.init_ms,
            available_ram_mib()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "?".to_string()),
            mem
        )
    }

    pub fn arch_label(&self) -> String {
        format!("rx/0-{}", describe_flags(self.vm_flags, Some(&self.dataset_tier)))
    }
}

/// Thread-local RandomX VM instance.
pub struct RxVm {
    ptr: NonNull<randomx_vm>,
    pub bound_epoch: u64,
    pub fast_mode: bool,
    pub large_pages_vm: bool,
    pub scratchpad_tier: String,
}

impl RxVm {
    pub fn calculate_hash(&mut self, input: &[u8], out: &mut [u8; RANDOMX_HASH_SIZE]) {
        unsafe {
            randomx_calculate_hash(
                self.ptr.as_ptr(),
                input.as_ptr() as *const c_void,
                input.len(),
                out.as_mut_ptr() as *mut c_void,
            );
        }
    }

    #[inline(always)]
    pub fn calculate_hash_first(&mut self, input: &[u8]) {
        unsafe {
            randomx_calculate_hash_first(
                self.ptr.as_ptr(),
                input.as_ptr() as *const c_void,
                input.len(),
            );
        }
    }

    #[inline(always)]
    pub fn calculate_hash_next(&mut self, next_input: &[u8], prev_out: &mut [u8; RANDOMX_HASH_SIZE]) {
        unsafe {
            randomx_calculate_hash_next(
                self.ptr.as_ptr(),
                next_input.as_ptr() as *const c_void,
                next_input.len(),
                prev_out.as_mut_ptr() as *mut c_void,
            );
        }
    }

    #[inline(always)]
    pub fn calculate_hash_last(&mut self, out: &mut [u8; RANDOMX_HASH_SIZE]) {
        unsafe {
            randomx_calculate_hash_last(self.ptr.as_ptr(), out.as_mut_ptr() as *mut c_void);
        }
    }

    pub fn profile(&mut self, iters: usize) -> RxProfileStats {
        let mut st = RxProfileStats::default();
        unsafe {
            randomx_profile_vm(self.ptr.as_ptr(), iters.max(1) as c_int, &mut st);
        }
        st
    }
}

impl Drop for RxVm {
    fn drop(&mut self) {
        unsafe { randomx_destroy_vm(self.ptr.as_ptr()) };
    }
}

/// Shared coordinator for RandomX cache/dataset lifecycle across `seed_hash` epochs.
pub struct RxEngine {
    opts: RxRuntimeOptions,
    init_threads: usize,
    epoch: AtomicU64,
    state: RwLock<Option<RxEpochState>>,
}

impl RxEngine {
    pub fn new(opts: RxRuntimeOptions, init_threads: usize) -> Arc<Self> {
        Arc::new(Self {
            opts,
            init_threads: init_threads.max(1),
            epoch: AtomicU64::new(0),
            state: RwLock::new(None),
        })
    }

    pub fn current_epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    pub fn needs_reinit(&self, seed_hash: &[u8; 32]) -> bool {
        let Ok(guard) = self.state.read() else {
            return true;
        };
        match *guard {
            Some(ref st) => &st.seed_hash != seed_hash,
            None => true,
        }
    }

    #[cfg(test)]
    pub fn is_cache_resident(&self) -> Option<bool> {
        self.state
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|s| s.cache_resident()))
    }

    /// Ensures the engine is initialized for `seed_hash`. Re-initializes dataset/cache in-place on epoch switch.
    pub fn ensure_seed(&self, seed_hash: &[u8; 32]) -> Result<(u64, String, String, bool), String> {
        {
            let guard = self.state.read().map_err(|_| "RxEngine read lock poisoned")?;
            if let Some(ref st) = *guard {
                if &st.seed_hash == seed_hash {
                    return Ok((
                        self.epoch.load(Ordering::Acquire),
                        st.summary(),
                        st.arch_label(),
                        false,
                    ));
                }
            }
        }

        let mut guard = self.state.write().map_err(|_| "RxEngine write lock poisoned")?;
        if let Some(ref mut st) = *guard {
            if &st.seed_hash == seed_hash {
                return Ok((
                    self.epoch.load(Ordering::Acquire),
                    st.summary(),
                    st.arch_label(),
                    false,
                ));
            }
            st.reinit_in_place(seed_hash, self.init_threads)?;
            let new_epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
            let summary = st.summary();
            let arch_label = st.arch_label();
            return Ok((new_epoch, summary, arch_label, true));
        }

        let st = RxEpochState::alloc_and_init(seed_hash, self.opts, self.init_threads)?;
        let summary = st.summary();
        let arch_label = st.arch_label();
        *guard = Some(st);
        let new_epoch = self.epoch.fetch_add(1, Ordering::AcqRel) + 1;
        Ok((new_epoch, summary, arch_label, true))
    }

    /// Creates a new thread-local VM bound to the current epoch state.
    pub fn create_vm(&self) -> Result<RxVm, String> {
        let guard = self.state.read().map_err(|_| "RxEngine read lock poisoned")?;
        let st = guard
            .as_ref()
            .ok_or_else(|| "RxEngine not initialized yet".to_string())?;
        let epoch = self.epoch.load(Ordering::Acquire);

        let ds_ptr = st
            .dataset
            .as_ref()
            .map(|d| d.ptr.as_ptr())
            .unwrap_or(std::ptr::null_mut());
        let cache_ptr = if st.fast_mode {
            std::ptr::null_mut()
        } else {
            st.cache
                .as_ref()
                .map(|c| c.ptr.as_ptr())
                .unwrap_or(std::ptr::null_mut())
        };

        let mut flags = st.vm_flags;
        let mut lp_vm = (flags & RANDOMX_FLAG_LARGE_PAGES) != 0;
        let mut vm_ptr = unsafe { randomx_create_vm(flags, cache_ptr, ds_ptr) };
        if vm_ptr.is_null() && lp_vm {
            flags &= !RANDOMX_FLAG_LARGE_PAGES;
            lp_vm = false;
            vm_ptr = unsafe { randomx_create_vm(flags, cache_ptr, ds_ptr) };
        }
        let nn = NonNull::new(vm_ptr)
            .ok_or_else(|| format!("randomx_create_vm failed (flags={flags:#x})"))?;
        let scratchpad_tier = cstr_label(unsafe { randomx_get_vm_scratchpad_tier(nn.as_ptr()) });

        Ok(RxVm {
            ptr: nn,
            bound_epoch: epoch,
            fast_mode: st.fast_mode,
            large_pages_vm: lp_vm,
            scratchpad_tier,
        })
    }

    /// Re-binds an existing thread-local VM to the latest epoch cache/dataset after a seed change.
    pub fn rebind_vm(&self, vm: &mut RxVm) -> Result<(), String> {
        let guard = self.state.read().map_err(|_| "RxEngine read lock poisoned")?;
        let st = guard
            .as_ref()
            .ok_or_else(|| "RxEngine not initialized yet".to_string())?;
        let epoch = self.epoch.load(Ordering::Acquire);
        if vm.bound_epoch == epoch && vm.fast_mode == st.fast_mode {
            return Ok(());
        }
        if vm.fast_mode != st.fast_mode {
            drop(guard);
            *vm = self.create_vm()?;
            return Ok(());
        }
        unsafe {
            if st.fast_mode {
                if let Some(ref ds) = st.dataset {
                    randomx_vm_set_dataset(vm.ptr.as_ptr(), ds.ptr.as_ptr());
                }
            } else if let Some(ref cache) = st.cache {
                randomx_vm_set_cache(vm.ptr.as_ptr(), cache.ptr.as_ptr());
            }
        }
        vm.bound_epoch = epoch;
        Ok(())
    }
}

/// Verifies all 5 official `tevador/RandomX v1.2.3` consensus vectors + pipelined `first/next/last`.
pub fn run_selftest(opts: RxRuntimeOptions) -> Result<String, String> {
    let mut light_opts = opts;
    light_opts.mode = RxMode::Light;
    light_opts.use_hugepages = false;
    unsafe { randomx_set_thp_enabled(if opts.use_thp { 1 } else { 0 }) };

    let key0 = b"test key 000";
    let key1 = b"test key 001";

    let flags = build_base_flags(light_opts);
    let (cache_guard, _) = alloc_cache_with_fallback(flags)?;

    unsafe {
        randomx_init_cache(
            cache_guard.ptr.as_ptr(),
            key0.as_ptr() as *const c_void,
            key0.len(),
        );
    }

    let vm_flags = flags & !RANDOMX_FLAG_ARGON2_SSSE3 & !RANDOMX_FLAG_ARGON2_AVX2;
    let vm_ptr = unsafe {
        randomx_create_vm(vm_flags, cache_guard.ptr.as_ptr(), std::ptr::null_mut())
    };
    let vm_nn = NonNull::new(vm_ptr)
        .ok_or_else(|| "selftest randomx_create_vm failed".to_string())?;
    let mut vm = RxVm {
        ptr: vm_nn,
        bound_epoch: 1,
        fast_mode: false,
        large_pages_vm: false,
        scratchpad_tier: cstr_label(unsafe { randomx_get_vm_scratchpad_tier(vm_nn.as_ptr()) }),
    };

    let vec_k0: &[(&[u8], &str)] = &[
        (
            b"This is a test",
            "639183aae1bf4c9a35884cb46b09cad9175f04efd7684e7262a0ac1c2f0b4e3f",
        ),
        (
            b"Lorem ipsum dolor sit amet",
            "300a0adb47603dedb42228ccb2b211104f4da45af709cd7547cd049e9489c969",
        ),
        (
            b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua",
            "c36d4ed4191e617309867ed66a443be4075014e2b061bcdaf9ce7b721d2b77a8",
        ),
    ];

    let mut out = [0u8; 32];
    for (idx, (input, expected)) in vec_k0.iter().enumerate() {
        vm.calculate_hash(input, &mut out);
        let got = hex_encode_lower(&out);
        if &got != expected {
            return Err(format!(
                "vector k0[{idx}] mismatch: expected {expected}, got {got}"
            ));
        }
    }

    // Verify pipelined first/next/last against the exact same 3 vectors.
    let mut pipe0 = [0u8; 32];
    let mut pipe1 = [0u8; 32];
    let mut pipe2 = [0u8; 32];
    vm.calculate_hash_first(vec_k0[0].0);
    vm.calculate_hash_next(vec_k0[1].0, &mut pipe0);
    vm.calculate_hash_next(vec_k0[2].0, &mut pipe1);
    vm.calculate_hash_last(&mut pipe2);
    if hex_encode_lower(&pipe0) != vec_k0[0].1
        || hex_encode_lower(&pipe1) != vec_k0[1].1
        || hex_encode_lower(&pipe2) != vec_k0[2].1
    {
        return Err("pipelined first/next/last mismatch against single-shot hash".to_string());
    }

    // Key "test key 001"
    unsafe {
        randomx_init_cache(
            cache_guard.ptr.as_ptr(),
            key1.as_ptr() as *const c_void,
            key1.len(),
        );
        randomx_vm_set_cache(vm.ptr.as_ptr(), cache_guard.ptr.as_ptr());
    }

    let k1_str_expected = "e9ff4503201c0c2cca26d285c93ae883f9b1d30c9eb240b820756f2d5a7905fc";
    vm.calculate_hash(
        b"sed do eiusmod tempor incididunt ut labore et dolore magna aliqua",
        &mut out,
    );
    if hex_encode_lower(&out) != k1_str_expected {
        return Err(format!(
            "vector k1[0] mismatch: expected {k1_str_expected}, got {}",
            hex_encode_lower(&out)
        ));
    }

    let block_hex = "0b0b98bea7e805e0010a2126d287a2a0cc833d312cb786385a7c2f9de69d25537f584a9bc9977b00000000666fd8753bf61a8631f12984e3fd44f4014eca629276817b56f32e9b68bd82f416";
    let mut block_bytes = [0u8; 76];
    hex_decode_into(block_hex, &mut block_bytes)?;
    let block_expected = "c56414121acda1713c2f2a819d8ae38aed7c80c35c2a769298d34f03833cd5f1";
    vm.calculate_hash(&block_bytes, &mut out);
    if hex_encode_lower(&out) != block_expected {
        return Err(format!(
            "vector k1[block] mismatch: expected {block_expected}, got {}",
            hex_encode_lower(&out)
        ));
    }

    Ok(describe_flags(vm_flags, Some(&vm.scratchpad_tier)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_official_randomx_vectors_and_pipeline() {
        let desc = run_selftest(RxRuntimeOptions::default()).unwrap();
        assert!(desc.contains("light"));
    }

    #[test]
    fn randomized_32_input_parity_jit_vs_reference_interpreter() {
        // Exercises BMI2 mulx/rorx, zero-stall mxcsrTable, compact disp8/imm8/rel8,
        // 0-byte NOP, 2x unrolled SSE AES-NI, and 256-bit VAES+AVX2 against untouched interpreter.
        let key = b"mango-parity-seed-2026-key-00";
        let (cache_jit, _) = alloc_cache_with_fallback(recommended_flags()).unwrap();
        let (cache_ref, _) = alloc_cache_with_fallback(RANDOMX_FLAG_DEFAULT).unwrap();

        unsafe {
            randomx_init_cache(cache_jit.ptr.as_ptr(), key.as_ptr() as *const c_void, key.len());
            randomx_init_cache(cache_ref.ptr.as_ptr(), key.as_ptr() as *const c_void, key.len());
        }

        let vm_jit_flags = recommended_flags() & !RANDOMX_FLAG_ARGON2_SSSE3 & !RANDOMX_FLAG_ARGON2_AVX2;
        let vm_jit_ptr = unsafe {
            randomx_create_vm(vm_jit_flags, cache_jit.ptr.as_ptr(), std::ptr::null_mut())
        };
        let vm_ref_ptr = unsafe {
            randomx_create_vm(RANDOMX_FLAG_DEFAULT, cache_ref.ptr.as_ptr(), std::ptr::null_mut())
        };

        let mut vm_jit = RxVm {
            ptr: NonNull::new(vm_jit_ptr).unwrap(),
            bound_epoch: 1,
            fast_mode: false,
            large_pages_vm: false,
            scratchpad_tier: String::new(),
        };
        let mut vm_ref = RxVm {
            ptr: NonNull::new(vm_ref_ptr).unwrap(),
            bound_epoch: 1,
            fast_mode: false,
            large_pages_vm: false,
            scratchpad_tier: String::new(),
        };

        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut out_jit = [0u8; 32];
        let mut out_ref = [0u8; 32];
        for idx in 0..32u64 {
            let mut blob = [0u8; 76];
            for chunk in blob.chunks_mut(8) {
                state = state
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407 ^ idx);
                let bytes = state.to_le_bytes();
                chunk.copy_from_slice(&bytes[..chunk.len()]);
            }
            vm_jit.calculate_hash(&blob, &mut out_jit);
            vm_ref.calculate_hash(&blob, &mut out_ref);
            assert_eq!(
                out_jit, out_ref,
                "JIT/VAES parity mismatch at randomized input #{idx}"
            );
        }
    }

    #[test]
    fn fast_mode_drops_cache_and_matches_reference_across_epoch_reinit() {
        let Some(avail) = available_ram_mib() else {
            return;
        };
        if avail < 2800 {
            // Skip memory-heavy Fast Mode unit test when host RAM headroom < 2.8 GiB.
            return;
        }
        let init_t = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(2);
        let opts = RxRuntimeOptions {
            mode: RxMode::Fast,
            use_hugepages: false,
            ..Default::default()
        };
        let engine = RxEngine::new(opts, init_t);
        let seed1 = [0x11u8; 32];
        engine.ensure_seed(&seed1).unwrap();
        assert_eq!(engine.is_cache_resident(), Some(false));

        let mut vm_fast = engine.create_vm().unwrap();

        let (cache_ref, _) = alloc_cache_with_fallback(RANDOMX_FLAG_DEFAULT).unwrap();
        unsafe {
            randomx_init_cache(
                cache_ref.ptr.as_ptr(),
                seed1.as_ptr() as *const c_void,
                seed1.len(),
            );
        }
        let vm_ref_ptr = unsafe {
            randomx_create_vm(RANDOMX_FLAG_DEFAULT, cache_ref.ptr.as_ptr(), std::ptr::null_mut())
        };
        let mut vm_ref = RxVm {
            ptr: NonNull::new(vm_ref_ptr).unwrap(),
            bound_epoch: 1,
            fast_mode: false,
            large_pages_vm: false,
            scratchpad_tier: String::new(),
        };

        let input = b"epoch-reinit-fast-mode-parity-check";
        let mut h_fast = [0u8; 32];
        let mut h_ref = [0u8; 32];
        vm_fast.calculate_hash(input, &mut h_fast);
        vm_ref.calculate_hash(input, &mut h_ref);
        assert_eq!(h_fast, h_ref);

        let seed2 = [0x22u8; 32];
        engine.ensure_seed(&seed2).unwrap();
        assert_eq!(engine.is_cache_resident(), Some(false));
        engine.rebind_vm(&mut vm_fast).unwrap();
        unsafe {
            randomx_init_cache(
                cache_ref.ptr.as_ptr(),
                seed2.as_ptr() as *const c_void,
                seed2.len(),
            );
            randomx_vm_set_cache(vm_ref.ptr.as_ptr(), cache_ref.ptr.as_ptr());
        }
        vm_fast.calculate_hash(input, &mut h_fast);
        vm_ref.calculate_hash(input, &mut h_ref);
        assert_eq!(h_fast, h_ref);
    }
}
