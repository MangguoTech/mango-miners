//! Safe Rust wrapper around vendored `tevador/RandomX` (BSD-3-Clause) C/C++ x86-64 JIT engine.

use std::os::raw::{c_int, c_ulong, c_void};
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

/// Estimated minimum available physical RAM (MiB) required to safely allocate
/// RandomX Fast Mode (~2080 MiB dataset + 256 MiB cache + scratchpads + headroom)
/// without triggering swap thrashing.
pub const FAST_MODE_MIN_AVAIL_MIB: u64 = 2600;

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
    pub use_jit: bool,
    pub use_hard_aes: bool,
}

impl Default for RxRuntimeOptions {
    fn default() -> Self {
        Self {
            mode: RxMode::Auto,
            use_hugepages: true,
            use_jit: true,
            use_hard_aes: true,
        }
    }
}

pub fn recommended_flags() -> c_int {
    unsafe { randomx_get_flags() }
}

pub fn describe_flags(flags: c_int) -> String {
    let mut parts = Vec::new();
    parts.push(if (flags & RANDOMX_FLAG_FULL_MEM) != 0 {
        "fast"
    } else {
        "light"
    });
    if (flags & RANDOMX_FLAG_JIT) != 0 {
        parts.push("jit");
    } else {
        parts.push("interp");
    }
    if (flags & RANDOMX_FLAG_HARD_AES) != 0 {
        parts.push("aes-ni");
    } else {
        parts.push("soft-aes");
    }
    if (flags & RANDOMX_FLAG_LARGE_PAGES) != 0 {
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

/// Probes available physical memory (MiB) without counting disk swap.
pub fn available_ram_mib() -> Option<u64> {
    platform_mem::available_ram_mib()
}

#[cfg(target_os = "linux")]
mod platform_mem {
    pub fn available_ram_mib() -> Option<u64> {
        let txt = std::fs::read_to_string("/proc/meminfo").ok()?;
        let mut mem_avail_kb = None;
        let mut hp_free_pages = 0u64;
        let mut hp_size_kb = 0u64;
        for line in txt.lines() {
            if let Some(rest) = line.strip_prefix("MemAvailable:") {
                mem_avail_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok());
            } else if let Some(rest) = line.strip_prefix("HugePages_Free:") {
                hp_free_pages = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            } else if let Some(rest) = line.strip_prefix("Hugepagesize:") {
                hp_size_kb = rest
                    .split_whitespace()
                    .next()
                    .and_then(|v| v.parse::<u64>().ok())
                    .unwrap_or(0);
            }
        }
        mem_avail_kb.map(|kb| (kb + hp_free_pages.saturating_mul(hp_size_kb)) / 1024)
    }
}

#[cfg(windows)]
mod platform_mem {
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

    extern "system" {
        fn GlobalMemoryStatusEx(lp_buffer: *mut MemoryStatusEx) -> i32;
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
}

#[cfg(not(any(target_os = "linux", windows)))]
mod platform_mem {
    pub fn available_ram_mib() -> Option<u64> {
        None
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

/// Immutable RandomX state bound to a specific `seed_hash` epoch.
pub struct RxEpochState {
    pub seed_hash: [u8; 32],
    pub vm_flags: c_int,
    pub fast_mode: bool,
    pub large_pages_dataset: bool,
    pub init_ms: u64,
    cache: RawCache,
    dataset: Option<RawDataset>,
}

impl RxEpochState {
    fn alloc_and_init(
        seed_hash: &[u8; 32],
        opts: RxRuntimeOptions,
        init_threads: usize,
    ) -> Result<Self, String> {
        let t0 = Instant::now();
        let (want_fast, avail_mib) = resolve_fast_mode(opts.mode);
        let mut base_flags = build_base_flags(opts);

        if opts.mode == RxMode::Auto && !want_fast {
            eprintln!(
                "[RX] Auto-selected LIGHT mode (avail_ram={:?} MiB < {} MiB threshold; prevents swap thrashing)",
                avail_mib, FAST_MODE_MIN_AVAIL_MIB
            );
        }

        // Allocate Cache (256 MiB); fall back cleanly from HugePages if unavailable.
        let mut cache_ptr = unsafe { randomx_alloc_cache(base_flags) };
        let mut cache_hugepages = (base_flags & RANDOMX_FLAG_LARGE_PAGES) != 0;
        if cache_ptr.is_null() && cache_hugepages {
            base_flags &= !RANDOMX_FLAG_LARGE_PAGES;
            cache_hugepages = false;
            cache_ptr = unsafe { randomx_alloc_cache(base_flags) };
        }
        let cache = RawCache {
            ptr: NonNull::new(cache_ptr)
                .ok_or_else(|| "randomx_alloc_cache failed (out of memory)".to_string())?,
        };

        unsafe {
            randomx_init_cache(
                cache.ptr.as_ptr(),
                seed_hash.as_ptr() as *const c_void,
                seed_hash.len(),
            );
        }

        let mut fast_mode = want_fast;
        let mut dataset_opt: Option<RawDataset> = None;
        let mut dataset_hugepages = false;

        if fast_mode {
            let mut ds_ptr = if opts.use_hugepages {
                let p = unsafe { randomx_alloc_dataset(RANDOMX_FLAG_LARGE_PAGES) };
                if !p.is_null() {
                    dataset_hugepages = true;
                }
                p
            } else {
                std::ptr::null_mut()
            };

            if ds_ptr.is_null() {
                ds_ptr = unsafe { randomx_alloc_dataset(RANDOMX_FLAG_DEFAULT) };
                dataset_hugepages = false;
            }

            if let Some(nn) = NonNull::new(ds_ptr) {
                let ds = RawDataset { ptr: nn };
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
                dataset_opt = Some(ds);
            } else {
                eprintln!(
                    "[RX] Warning: 2080 MiB dataset allocation failed (avail_ram={:?} MiB); falling back to LIGHT mode",
                    avail_mib
                );
                fast_mode = false;
            }
        }

        let mut vm_flags = base_flags & !RANDOMX_FLAG_ARGON2_SSSE3 & !RANDOMX_FLAG_ARGON2_AVX2;
        if fast_mode {
            vm_flags |= RANDOMX_FLAG_FULL_MEM;
        }
        if opts.use_hugepages && (dataset_hugepages || cache_hugepages) {
            vm_flags |= RANDOMX_FLAG_LARGE_PAGES;
        }

        let init_ms = t0.elapsed().as_millis() as u64;
        Ok(Self {
            seed_hash: *seed_hash,
            vm_flags,
            fast_mode,
            large_pages_dataset: dataset_hugepages,
            init_ms,
            cache,
            dataset: dataset_opt,
        })
    }

    /// Re-initializes the existing dataset/cache in-place for a new `seed_hash` (avoids 2 GiB re-mmap spike).
    fn reinit_in_place(&mut self, seed_hash: &[u8; 32], init_threads: usize) {
        let t0 = Instant::now();
        unsafe {
            randomx_init_cache(
                self.cache.ptr.as_ptr(),
                seed_hash.as_ptr() as *const c_void,
                seed_hash.len(),
            );
        }
        if let Some(ref ds) = self.dataset {
            let total_items = unsafe { randomx_dataset_item_count() };
            let workers = init_threads.max(1).min(total_items as usize);
            let cache_ptr_raw = self.cache.ptr.as_ptr() as usize;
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
        self.seed_hash = *seed_hash;
        self.init_ms = t0.elapsed().as_millis() as u64;
    }

    pub fn summary(&self) -> String {
        format!(
            "{} (init={}ms avail_ram={}MiB ds_hp={})",
            describe_flags(self.vm_flags),
            self.init_ms,
            available_ram_mib()
                .map(|v| v.to_string())
                .unwrap_or_else(|| "?".to_string()),
            self.large_pages_dataset
        )
    }

    pub fn arch_label(&self) -> String {
        format!("rx/0-{}", describe_flags(self.vm_flags))
    }
}

/// Thread-local RandomX VM instance.
pub struct RxVm {
    ptr: NonNull<randomx_vm>,
    pub bound_epoch: u64,
    pub fast_mode: bool,
    pub large_pages_vm: bool,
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

    #[allow(dead_code)]
    #[inline(always)]
    pub fn calculate_hash_last(&mut self, out: &mut [u8; RANDOMX_HASH_SIZE]) {
        unsafe {
            randomx_calculate_hash_last(self.ptr.as_ptr(), out.as_mut_ptr() as *mut c_void);
        }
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
            st.reinit_in_place(seed_hash, self.init_threads);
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
        let cache_ptr = st.cache.ptr.as_ptr();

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

        Ok(RxVm {
            ptr: nn,
            bound_epoch: epoch,
            fast_mode: st.fast_mode,
            large_pages_vm: lp_vm,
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
            } else {
                randomx_vm_set_cache(vm.ptr.as_ptr(), st.cache.ptr.as_ptr());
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

    let engine = RxEngine::new(light_opts, 1);

    let key0 = b"test key 000";
    let key1 = b"test key 001";
    let mut seed0 = [0u8; 32];
    seed0[..key0.len()].copy_from_slice(key0);

    // Note: official tests pass exact 12-byte keys ("test key 000" / "test key 001").
    // Allocate a direct raw cache here so key length == 12 bytes matches tests.cpp verbatim.
    let flags = build_base_flags(light_opts);
    let cache_ptr = unsafe { randomx_alloc_cache(flags) };
    let cache_nn = NonNull::new(cache_ptr)
        .ok_or_else(|| "selftest randomx_alloc_cache failed".to_string())?;
    let _cache_guard = RawCache { ptr: cache_nn };

    unsafe { randomx_init_cache(cache_nn.as_ptr(), key0.as_ptr() as *const c_void, key0.len()) };

    let vm_flags = flags & !RANDOMX_FLAG_ARGON2_SSSE3 & !RANDOMX_FLAG_ARGON2_AVX2;
    let vm_ptr = unsafe { randomx_create_vm(vm_flags, cache_nn.as_ptr(), std::ptr::null_mut()) };
    let vm_nn = NonNull::new(vm_ptr)
        .ok_or_else(|| "selftest randomx_create_vm failed".to_string())?;
    let mut vm = RxVm {
        ptr: vm_nn,
        bound_epoch: 1,
        fast_mode: false,
        large_pages_vm: false,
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

    // Verify pipelined first/next/last against the exact same 3 vectors!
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
        randomx_init_cache(cache_nn.as_ptr(), key1.as_ptr() as *const c_void, key1.len());
        randomx_vm_set_cache(vm.ptr.as_ptr(), cache_nn.as_ptr());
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

    drop(engine);
    Ok(describe_flags(vm_flags))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selftest_official_randomx_vectors_and_pipeline() {
        let desc = run_selftest(RxRuntimeOptions::default()).unwrap();
        assert!(desc.contains("light"));
    }
}
