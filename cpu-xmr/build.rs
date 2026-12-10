use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=third_party/randomx/src");
    println!("cargo:rerun-if-env-changed=CC");
    println!("cargo:rerun-if-env-changed=CXX");
    println!("cargo:rerun-if-env-changed=XMR_STATIC_CXX");

    let target = env::var("TARGET").unwrap_or_default();
    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env_abi = env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();

    let rx_src = PathBuf::from("third_party/randomx/src");
    assert!(
        rx_src.join("randomx.h").is_file(),
        "Missing RandomX sources under {}",
        rx_src.display()
    );

    let is_x86_64 = arch == "x86_64";
    let is_aarch64 = arch == "aarch64";
    let is_windows = os == "windows";
    let is_msvc = is_windows && env_abi == "msvc";
    let is_musl = os == "linux" && env_abi == "musl";

    // Compile order sets linker `-l` order left-to-right for GNU ld:
    //   1. randomx_cpp (depends on argon2_{ssse3,avx2} and randomx_c_base)
    //   2. randomx_argon2_{ssse3,avx2} (depends on randomx_c_base)
    //   3. randomx_c_base (leaf C + asm symbols)

    // 1. Core C++11 engine
    let mut cpp = cc::Build::new();
    cpp.cpp(true)
        .include(&rx_src)
        .opt_level(3)
        .warnings(false);

    if is_msvc {
        cpp.flag("/std:c++14").flag("/EHsc");
    } else {
        cpp.flag("-std=c++11")
            .flag("-funroll-loops")
            .flag("-fomit-frame-pointer");
    }

    if is_x86_64 && !is_msvc {
        // RandomX enables hardware AES-NI instructions when __AES__ is defined and checks CPUID at runtime.
        cpp.flag("-maes");
    }

    // Avoid linking dynamic libstdc++ when we explicitly emit static C++ stdlib link args below.
    if (is_windows && !is_msvc)
        || is_musl
        || env::var("XMR_STATIC_CXX").as_deref() == Ok("1")
    {
        cpp.cpp_link_stdlib(None);
    }

    let cpp_files = [
        "aes_hash.cpp",
        "allocator.cpp",
        "assembly_generator_x86.cpp",
        "blake2_generator.cpp",
        "bytecode_machine.cpp",
        "cpu.cpp",
        "dataset.cpp",
        "instruction.cpp",
        "instructions_portable.cpp",
        "jit_compiler_x86.cpp",
        "randomx.cpp",
        "soft_aes.cpp",
        "superscalar.cpp",
        "virtual_machine.cpp",
        "vm_compiled.cpp",
        "vm_compiled_light.cpp",
        "vm_interpreted.cpp",
        "vm_interpreted_light.cpp",
    ];
    for f in cpp_files {
        let p = rx_src.join(f);
        assert!(p.is_file(), "Missing RandomX C++ source: {}", p.display());
        cpp.file(p);
    }
    cpp.compile("randomx_cpp");

    // 2. ISA-isolated VAES (256-bit) & Argon2 kernels (SSSE3 & AVX2) on x86_64
    if is_x86_64 {
        let mut vaes = cc::Build::new();
        vaes.cpp(true)
            .include(&rx_src)
            .opt_level(3)
            .warnings(false)
            .file(rx_src.join("aes_hash_vaes.cpp"));
        if is_msvc {
            vaes.flag("/std:c++14").flag("/EHsc").flag("/arch:AVX2");
        } else {
            vaes.flag("-std=c++11")
                .flag("-mavx2")
                .flag("-mvaes")
                .flag("-funroll-loops")
                .flag("-fomit-frame-pointer");
        }
        if (is_windows && !is_msvc)
            || is_musl
            || env::var("XMR_STATIC_CXX").as_deref() == Ok("1")
        {
            vaes.cpp_link_stdlib(None);
        }
        vaes.compile("randomx_aes_vaes");

        let mut ssse3 = cc::Build::new();
        ssse3
            .include(&rx_src)
            .opt_level(3)
            .warnings(false)
            .file(rx_src.join("argon2_ssse3.c"));
        if !is_msvc {
            ssse3.flag("-mssse3");
        }
        ssse3.compile("randomx_argon2_ssse3");

        let mut avx2 = cc::Build::new();
        avx2.include(&rx_src)
            .opt_level(3)
            .warnings(false)
            .file(rx_src.join("argon2_avx2.c"));
        if is_msvc {
            avx2.flag("/arch:AVX2");
        } else {
            avx2.flag("-mavx2");
        }
        avx2.compile("randomx_argon2_avx2");
    }

    // 3. Base C sources + JIT static assembly stubs
    let mut c_base = cc::Build::new();
    c_base
        .include(&rx_src)
        .opt_level(3)
        .warnings(false);
    if !is_msvc {
        c_base.flag("-funroll-loops").flag("-fomit-frame-pointer");
    }

    let c_files = [
        "argon2_core.c",
        "argon2_ref.c",
        "blake2/blake2b.c",
        "reciprocal.c",
        "virtual_memory.c",
    ];
    for f in c_files {
        let p = rx_src.join(f);
        assert!(p.is_file(), "Missing RandomX C source: {}", p.display());
        c_base.file(p);
    }

    if is_x86_64 {
        if is_msvc {
            let p = rx_src.join("jit_compiler_x86_static.asm");
            assert!(p.is_file(), "Missing RandomX MASM source: {}", p.display());
            c_base.file(p);
        } else {
            let p = rx_src.join("jit_compiler_x86_static.S");
            assert!(p.is_file(), "Missing RandomX asm source: {}", p.display());
            c_base.file(p);
            if is_windows {
                c_base.define("__WIN32__", "1");
            }
        }
    } else if is_aarch64 {
        let p = rx_src.join("jit_compiler_a64_static.S");
        assert!(p.is_file(), "Missing RandomX a64 asm source: {}", p.display());
        c_base.file(p);
    }
    c_base.compile("randomx_c_base");

    // 4. Static C++ / runtime linkage
    if is_windows && !is_msvc {
        println!("cargo:rustc-link-arg=-static-libgcc");
        println!("cargo:rustc-link-arg=-static-libstdc++");
        println!("cargo:rustc-link-arg=-Wl,-Bstatic");
        println!("cargo:rustc-link-lib=static=stdc++");
        println!("cargo:rustc-link-lib=static=pthread");
        println!("cargo:rustc-link-arg=-Wl,-Bdynamic");
    } else if is_musl {
        // When built with zig c++ / clang++ against musl + libc++
        let cxx_env = env::var("CXX").unwrap_or_default();
        if cxx_env.contains("zig") || cxx_env.contains("clang") {
            println!("cargo:rustc-link-arg=-Wl,-Bstatic");
            println!("cargo:rustc-link-lib=c++");
            println!("cargo:rustc-link-lib=c++abi");
            println!("cargo:rustc-link-lib=unwind");
            println!("cargo:rustc-link-arg=-Wl,-Bdynamic");
        } else {
            println!("cargo:rustc-link-arg=-static-libgcc");
            println!("cargo:rustc-link-arg=-static-libstdc++");
            println!("cargo:rustc-link-lib=static=stdc++");
        }
    } else if env::var("XMR_STATIC_CXX").as_deref() == Ok("1") {
        let cxx_env = env::var("CXX").unwrap_or_default();
        if cxx_env.contains("zig") || cxx_env.contains("clang") {
            println!("cargo:rustc-link-lib=static=c++");
            println!("cargo:rustc-link-lib=static=c++abi");
        } else {
            println!("cargo:rustc-link-arg=-static-libgcc");
            println!("cargo:rustc-link-arg=-static-libstdc++");
            println!("cargo:rustc-link-lib=static=stdc++");
        }
    }

    println!("cargo:rustc-env=XMR_BUILD_TARGET={target}");
}
