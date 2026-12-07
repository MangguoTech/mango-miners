use std::env;
use std::path::{Path, PathBuf};

fn find_arch_c_file(kernel_dir: &Path, key: &str) -> PathBuf {
    let preferred = [
        kernel_dir.join(format!("xelis_v3_{key}.c")),
        kernel_dir.join(format!("arch_{key}.c")),
        kernel_dir.join(format!("kernel_{key}.c")),
        kernel_dir.join(format!("{key}.c")),
    ];
    for p in &preferred {
        if p.is_file() {
            return p.clone();
        }
    }

    if let Ok(entries) = std::fs::read_dir(kernel_dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() {
                if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
                    let lower = name.to_ascii_lowercase();
                    if lower.ends_with(".c")
                        && lower.contains(key)
                        && !lower.contains("ref")
                        && !lower.contains("dispatch")
                        && !lower.contains("huge_slab")
                    {
                        return path;
                    }
                }
            }
        }
    }

    panic!(
        "Missing per-arch kernel C file for '{key}' under {}",
        kernel_dir.display()
    );
}

fn apply_common_flags(
    build: &mut cc::Build,
    kernel_dir: &Path,
    is_clang: bool,
    enable_clang_lto: bool,
    pgo_gen: bool,
    pgo_use: Option<&str>,
) {
    build
        .include(kernel_dir)
        .include(kernel_dir.join("blake3"))
        .opt_level(3)
        .flag("-std=gnu11")
        .warnings(true);

    if is_clang && enable_clang_lto {
        build.flag("-flto=thin");
    }

    if pgo_gen {
        if is_clang {
            build.flag("-fprofile-instr-generate");
        } else {
            build.flag("-fprofile-generate");
        }
    } else if let Some(profdata) = pgo_use {
        if is_clang {
            build.flag(format!("-fprofile-instr-use={profdata}"));
        } else {
            build.flag(format!("-fprofile-use={profdata}"));
        }
    }
}

fn flag_supported(probe: &cc::Build, flag: &str) -> bool {
    probe.is_flag_supported(flag).unwrap_or(false)
}

fn should_enable_clang_lto() -> bool {
    if env::var("XELIS_C_LTO").as_deref() == Ok("1") {
        return true;
    }
    if env::var("RUSTFLAGS")
        .unwrap_or_default()
        .contains("linker=clang")
    {
        return true;
    }
    for (k, v) in env::vars() {
        if k.starts_with("CARGO_TARGET_") && k.ends_with("_LINKER") && v.contains("clang") {
            return true;
        }
    }
    false
}

fn main() {
    println!("cargo:rerun-if-changed=kernel");
    println!("cargo:rerun-if-env-changed=XELIS_PGO_GEN");
    println!("cargo:rerun-if-env-changed=XELIS_PGO_USE");
    println!("cargo:rerun-if-env-changed=XELIS_C_LTO");
    println!("cargo:rerun-if-env-changed=CC");

    let target = env::var("TARGET").unwrap_or_default();
    let is_windows = target.contains("windows");
    let is_msvc = target.contains("msvc");

    let kernel_dir = PathBuf::from("kernel");
    let probe = cc::Build::new();
    let is_clang = probe.get_compiler().is_like_clang();
    let enable_clang_lto = should_enable_clang_lto();

    let pgo_gen = env::var("XELIS_PGO_GEN").as_deref() == Ok("1");
    let pgo_use_val = env::var("XELIS_PGO_USE").ok().filter(|s| !s.is_empty());

    if pgo_gen && is_clang && !is_windows {
        println!("cargo:rustc-link-arg=-Wl,-u,__llvm_profile_runtime");
    }

    // 1. Base runtime, reference kernel, dispatcher, and BLAKE3.
    let mut base = cc::Build::new();
    apply_common_flags(
        &mut base,
        &kernel_dir,
        is_clang,
        enable_clang_lto,
        pgo_gen,
        pgo_use_val.as_deref(),
    );

    let core_c_files = [
        kernel_dir.join("huge_slab.c"),
        kernel_dir.join("xelis_v3_ref.c"),
        kernel_dir.join("dispatch.c"),
        kernel_dir.join("blake3/blake3.c"),
        kernel_dir.join("blake3/blake3_dispatch.c"),
        kernel_dir.join("blake3/blake3_portable.c"),
    ];
    for f in &core_c_files {
        assert!(f.is_file(), "Missing kernel C source: {}", f.display());
        base.file(f);
    }

    let asm_suffix = if is_windows && !is_msvc {
        "windows_gnu.S"
    } else if !is_windows {
        "unix.S"
    } else {
        ""
    };

    if !asm_suffix.is_empty() {
        for isa in ["sse2", "sse41", "avx2", "avx512"] {
            let asm = kernel_dir.join(format!("blake3/blake3_{isa}_x86-64_{asm_suffix}"));
            assert!(asm.is_file(), "Missing BLAKE3 assembly: {}", asm.display());
            base.file(asm);
        }
    } else {
        base.define("BLAKE3_NO_SSE2", "1")
            .define("BLAKE3_NO_SSE41", "1")
            .define("BLAKE3_NO_AVX2", "1")
            .define("BLAKE3_NO_AVX512", "1");
    }

    base.compile("xelis_kernel_base");

    // 2. Five per-architecture kernel translation units with isolated ISA flags.
    let sse4_flags: Vec<&str> = if flag_supported(&probe, "-march=x86-64-v2") {
        vec!["-march=x86-64-v2", "-maes"]
    } else {
        vec!["-msse4.1", "-maes"]
    };

    let avx2_flags: Vec<&str> = if flag_supported(&probe, "-march=x86-64-v3") {
        vec!["-march=x86-64-v3", "-maes"]
    } else {
        vec!["-mavx2", "-mbmi2", "-mfma", "-maes"]
    };

    let skx_flags: Vec<&str> = if flag_supported(&probe, "-march=skylake-avx512") {
        vec!["-march=skylake-avx512"]
    } else {
        vec![
            "-mavx512f",
            "-mavx512dq",
            "-mavx512bw",
            "-mavx512vl",
            "-mavx512cd",
            "-mbmi2",
            "-maes",
        ]
    };

    let icelake_flags: Vec<&str> = if flag_supported(&probe, "-march=icelake-server") {
        vec!["-march=icelake-server"]
    } else {
        vec![
            "-mavx512f",
            "-mavx512dq",
            "-mavx512bw",
            "-mavx512vl",
            "-mavx512cd",
            "-mvaes",
            "-maes",
            "-mbmi2",
            "-msha",
        ]
    };

    let zen4_flags: Vec<&str> = if flag_supported(&probe, "-march=znver4") {
        vec!["-march=znver4"]
    } else {
        vec![
            "-mavx512f",
            "-mavx512dq",
            "-mavx512bw",
            "-mavx512vl",
            "-mvaes",
            "-maes",
            "-mbmi2",
            "-madx",
            "-msha",
        ]
    };

    let zen5_flags: Vec<&str> = if flag_supported(&probe, "-march=znver5") {
        vec!["-march=znver5"]
    } else {
        let mut f = vec![
            "-mavx512f",
            "-mavx512dq",
            "-mavx512bw",
            "-mavx512vl",
            "-mvaes",
            "-maes",
            "-mbmi2",
            "-madx",
            "-msha",
        ];
        if flag_supported(&probe, "-mtune=znver4") {
            f.push("-mtune=znver4");
        }
        f
    };

    let arch_specs = [
        ("sse4", sse4_flags),
        ("avx2", avx2_flags),
        ("skx", skx_flags),
        ("icelake", icelake_flags),
        ("zen4", zen4_flags),
        ("zen5", zen5_flags),
    ];

    for (key, flags) in arch_specs {
        let src = find_arch_c_file(&kernel_dir, key);
        let mut ab = cc::Build::new();
        apply_common_flags(
            &mut ab,
            &kernel_dir,
            is_clang,
            enable_clang_lto,
            pgo_gen,
            pgo_use_val.as_deref(),
        );
        for flag in flags {
            ab.flag(flag);
        }
        ab.file(src);
        ab.compile(&format!("xelis_kernel_{key}"));
    }
}
