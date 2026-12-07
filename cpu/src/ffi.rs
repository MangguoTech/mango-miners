//! C FFI bindings to `kernel/xelis_v3_kernel.h`.

#![allow(dead_code, non_camel_case_types)]

use std::ffi::CStr;
use std::fmt;
use std::os::raw::{c_char, c_int};
use std::sync::Arc;

pub const XELIS_V3_TEMPLATE_SIZE: usize = 112;
pub const XELIS_V3_HASH_SIZE: usize = 32;
pub const XELIS_V3_MEMORY_U64: usize = 531 * 128;
pub const XELIS_V3_BUFFER_U64: usize = XELIS_V3_MEMORY_U64 / 2;
pub const XELIS_V3_MAX_LANES: usize = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XelisArch {
    Sse4 = 0,
    Avx2 = 1,
    Skx = 2,
    Icelake = 3,
    Zen4 = 4,
    Zen5 = 5,
}

impl XelisArch {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "sse4" => Ok(Self::Sse4),
            "avx2" => Ok(Self::Avx2),
            "skx" => Ok(Self::Skx),
            "icelake" => Ok(Self::Icelake),
            "zen4" => Ok(Self::Zen4),
            "zen5" => Ok(Self::Zen5),
            _ => Err(format!(
                "invalid --arch '{s}' (expected auto|sse4|avx2|skx|icelake|zen4|zen5)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Sse4 => "sse4",
            Self::Avx2 => "avx2",
            Self::Skx => "skx",
            Self::Icelake => "icelake",
            Self::Zen4 => "zen4",
            Self::Zen5 => "zen5",
        }
    }
}

impl fmt::Display for XelisArch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum XelisDispatch {
    Goto = 0,
    Branchless = 1,
    Outlined = 2,
}

impl XelisDispatch {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "goto" => Ok(Self::Goto),
            "branchless" => Ok(Self::Branchless),
            "outlined" => Ok(Self::Outlined),
            _ => Err(format!(
                "invalid --dispatch '{s}' (expected auto|goto|outlined|branchless)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Goto => "goto",
            Self::Branchless => "branchless",
            Self::Outlined => "outlined",
        }
    }
}

impl fmt::Display for XelisDispatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[repr(C)]
pub struct XelisSlab {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Debug, Clone, Copy, Default)]
pub struct XelisProfile {
    pub stage1_us_per_hash: f64,
    pub stage3_us_per_hash: f64,
    pub stage4_us_per_hash: f64,
    pub total_hs: f64,
}

extern "C" {
    pub fn xelis_slab_alloc(
        num_scratchpads: usize,
        mode_out: *mut c_char,
        mode_out_len: usize,
    ) -> *mut XelisSlab;
    pub fn xelis_slab_pad(slab: *mut XelisSlab, pad_index: usize) -> *mut u64;
    pub fn xelis_slab_free(slab: *mut XelisSlab);
    pub fn xelis_detect_arch() -> XelisArch;
    pub fn xelis_arch_name(arch: XelisArch) -> *const c_char;
    pub fn xelis_v3_hash_ref(input: *const u8, scratchpad: *mut u64, out_hash: *mut u8);
    pub fn xelis_v3_hash_batch(
        inputs: *const u8,
        pads: *const *mut u64,
        hashes: *mut u8,
        lanes: c_int,
        arch: XelisArch,
        dispatch: XelisDispatch,
        nt_stage1: c_int,
    );
    pub fn xelis_v3_profile_batch(
        pads: *const *mut u64,
        lanes: c_int,
        arch: XelisArch,
        dispatch: XelisDispatch,
        nt_stage1: c_int,
        iters: c_int,
        out: *mut XelisProfile,
    );
    pub fn xelis_v3_kernel_selftest(arch: XelisArch) -> c_int;
}

/// Owned hugepage/aligned scratchpad slab shared across workers via disjoint per-thread slices.
pub struct ScratchpadSlab {
    raw: *mut XelisSlab,
    num_pads: usize,
    mode: String,
}

// Disjoint pad slices (`start_idx..start_idx+lanes`) are handed to individual worker threads;
// `xelis_slab_pad` only computes an offset from the immutable base pointer.
unsafe impl Send for ScratchpadSlab {}
unsafe impl Sync for ScratchpadSlab {}

/// Disjoint per-thread view of `lanes` scratchpads backed by a shared [`ScratchpadSlab`].
pub struct ThreadPads {
    _slab: Arc<ScratchpadSlab>,
    ptrs: [*mut u64; XELIS_V3_MAX_LANES],
    len: usize,
}

unsafe impl Send for ThreadPads {}

impl ThreadPads {
    pub fn as_ptr(&self) -> *const *mut u64 {
        self.ptrs.as_ptr()
    }

    pub fn as_slice(&self) -> &[*mut u64] {
        &self.ptrs[..self.len]
    }
}

impl ScratchpadSlab {
    pub fn alloc(num_pads: usize) -> Result<Self, String> {
        if num_pads == 0 {
            return Err("num_pads must be >= 1".to_string());
        }
        let mut mode_buf = [0u8; 64];
        let raw = unsafe {
            xelis_slab_alloc(
                num_pads,
                mode_buf.as_mut_ptr() as *mut c_char,
                mode_buf.len(),
            )
        };
        if raw.is_null() {
            return Err(format!("xelis_slab_alloc({num_pads}) returned NULL"));
        }
        let nul = mode_buf.iter().position(|&b| b == 0).unwrap_or(mode_buf.len());
        let mode = String::from_utf8_lossy(&mode_buf[..nul]).trim().to_string();
        Ok(Self {
            raw,
            num_pads,
            mode: if mode.is_empty() {
                "unknown".to_string()
            } else {
                mode
            },
        })
    }

    pub fn mode(&self) -> &str {
        &self.mode
    }

    pub fn pad_ptr(&self, idx: usize) -> *mut u64 {
        assert!(
            idx < self.num_pads,
            "pad index {idx} out of bounds (num_pads={})",
            self.num_pads
        );
        unsafe { xelis_slab_pad(self.raw, idx) }
    }

    pub fn thread_pads(
        slab: &Arc<ScratchpadSlab>,
        start_idx: usize,
        lanes: usize,
    ) -> Result<ThreadPads, String> {
        if !(1..=XELIS_V3_MAX_LANES).contains(&lanes) {
            return Err(format!(
                "invalid lanes {lanes} (expected 1..={XELIS_V3_MAX_LANES})"
            ));
        }
        let end = start_idx
            .checked_add(lanes)
            .ok_or_else(|| "pad index overflow".to_string())?;
        if end > slab.num_pads {
            return Err(format!(
                "pad slice {start_idx}..{end} exceeds slab capacity {}",
                slab.num_pads
            ));
        }
        let mut ptrs = [std::ptr::null_mut(); XELIS_V3_MAX_LANES];
        for l in 0..lanes {
            ptrs[l] = slab.pad_ptr(start_idx + l);
        }
        Ok(ThreadPads {
            _slab: Arc::clone(slab),
            ptrs,
            len: lanes,
        })
    }

    pub fn pad_ptrs(&self) -> Vec<*mut u64> {
        (0..self.num_pads).map(|idx| self.pad_ptr(idx)).collect()
    }
}

impl Drop for ScratchpadSlab {
    fn drop(&mut self) {
        if !self.raw.is_null() {
            unsafe { xelis_slab_free(self.raw) };
            self.raw = std::ptr::null_mut();
        }
    }
}

pub fn detect_arch() -> XelisArch {
    unsafe { xelis_detect_arch() }
}

pub fn arch_display_name(arch: XelisArch) -> String {
    let ptr = unsafe { xelis_arch_name(arch) };
    if ptr.is_null() {
        return arch.as_str().to_string();
    }
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

pub fn kernel_selftest(arch: XelisArch) -> i32 {
    unsafe { xelis_v3_kernel_selftest(arch) }
}

pub fn profile_batch(
    pads: &[*mut u64],
    lanes: usize,
    arch: XelisArch,
    dispatch: XelisDispatch,
    nt_stage1: bool,
    iters: usize,
) -> XelisProfile {
    let mut out = XelisProfile::default();
    unsafe {
        xelis_v3_profile_batch(
            pads.as_ptr(),
            lanes as c_int,
            arch,
            dispatch,
            if nt_stage1 { 1 } else { 0 },
            iters as c_int,
            &mut out as *mut XelisProfile,
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_enum_discriminants_and_parsers_match_contract() {
        assert_eq!(XelisArch::Sse4 as i32, 0);
        assert_eq!(XelisArch::Avx2 as i32, 1);
        assert_eq!(XelisArch::Skx as i32, 2);
        assert_eq!(XelisArch::Icelake as i32, 3);
        assert_eq!(XelisArch::Zen4 as i32, 4);
        assert_eq!(XelisArch::Zen5 as i32, 5);
        assert_eq!(XelisArch::parse("zen4").unwrap(), XelisArch::Zen4);
        assert_eq!(XelisArch::parse("zen5").unwrap(), XelisArch::Zen5);

        assert_eq!(XelisDispatch::Goto as i32, 0);
        assert_eq!(XelisDispatch::Branchless as i32, 1);
        assert_eq!(XelisDispatch::Outlined as i32, 2);
        assert_eq!(XelisDispatch::parse("outlined").unwrap(), XelisDispatch::Outlined);
    }
}
