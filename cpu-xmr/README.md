# xmr-miner-mango (`v0.2.0-mango`)

Zero-DevFee, fail-closed TLSv1.3 **Monero RandomX** (`rx/0`) CPU miner combining a pure-Rust control plane (`std` + `rustls 0.23`/`ring` + `serde_json`) with a deeply optimized BSD-3-Clause [`tevador/RandomX`](third_party/randomx/LICENSE) (`v1.2.3`) x86-64 JIT + AES-NI / 256-bit VAES engine.

## Key Features (`v0.2.0-mango`)

- **0.00% DevFee**: Zero built-in fee pools or background telemetry.
- **4-Tier HugePage & Auto THP Allocator (`1GB-HugeTLB` -> `2MB-HugeTLB` -> `2MB-THP` -> `4KB`)**:
  - Automatically backs Dataset (`2080 MiB`), Cache (`256 MiB`), and per-VM scratchpads (`2 MiB`) with `MADV_HUGEPAGE` Transparent Huge Pages (`2MB-THP`, disable with `--no-thp`) on Linux when explicit HugeTLB pages are not reserved, plus cached `SeLockMemoryPrivilege` probing on Windows.
  - Independent per-VM HugePage allocation so HugePage scratchpads work cleanly alongside any Dataset tier.
- **-256 MiB Fast Mode Footprint & Dataset-First Init**:
  - Allocates the 2080 MiB Dataset first (`mmap`/HugePages), builds the transient 256 MiB Cache using standard 4 KB pages (avoiding draining HugePages), initializes the Dataset in parallel across **all** logical cores (`--init-threads` override), and drops the 256 MiB Cache immediately after init (~2084 MiB steady RSS instead of ~2340 MiB, fitting Dataset + 8 VMs inside `vm.nr_hugepages=1080` instead of `1280`).
  - Re-initializes epochs in-place using a transient Cache on 2048-block RandomX seed changes.
- **x86-64 JIT, BMI2 & 256-bit VAES Optimizations**:
  - Zero-stall table-driven `h_CFROUND` (`mxcsrTable`), `BMI2` `mulx` / `rorx` encoding, compact `disp8`/`imm8`/`JZ rel8` emission, 0-byte `NOP`, fixed-size `instructionOffsets`, 2× unrolled AES-NI, and runtime `OSXSAVE`-gated **256-bit `VAES + AVX2`** kernels (`fillAes1Rx4_vaes`, `fillAes4Rx4_vaes`, `hashAes1Rx4_vaes`, `hashAndFillAes1Rx4_vaes`).
- **True Physical-Core-First Pinning & MSR Prefetcher Tuner**:
  - Uses `GetLogicalProcessorInformationEx(RelationProcessorCore)` on Windows and Linux sysfs topology to pin physical cores before SMT siblings (`--no-pin` opts out).
  - Optional Linux `/dev/cpu/*/msr` hardware prefetcher tuning (`--msr` / `--no-msr`) with automatic `Drop` restore and graceful skip inside VMs.
- **Fail-Closed Stratum TLS & Optional `:443` WSS Stealth Tunnel**:
  - Only accepts `stratum+ssl://` or `stratum+tls://`; disables wire SNI (`sni=""`) while strictly verifying certificate chain + SAN (`--tls-verify-host`).
  - Optional pure-Rust RFC6455 `--ws-tunnel wss://...` with `--ws-token-file`.
- **Stage Profiler & OS Memory Telemetry**:
  - `--profile` runs a 200-hash 1T micro-benchmark breaking down `exec` / `jit` / `aes` / `blake2b` µs/hash.
  - Logs real OS `VmRSS`, `PeakRSS`, `AnonHugePages`, Swap, and per-tier status (`--bench-rx` & runtime).

## Build & Verify

```bash
# Unit tests (19 tests: RandomX v1.2.3 vectors, 32-input JIT-vs-interpreter parity, cache-drop epoch reinit)
cargo test

# Native release build & consensus self-test
cargo build --release
./target/release/xmr-miner-mango --test-rx

# Offline throughput benchmark + 1T stage micro-profiler
./target/release/xmr-miner-mango --bench-rx 8 --threads 8 --rx-mode fast --profile
```

## Example Usage

```bash
# Direct TLSv1.3 over WireGuard/Mesh (auto RAM guard + auto 2MB-THP)
./xmr-miner-mango \
  --rx-0 \
  --daemon-address stratum+ssl://203.0.113.10 \
  --port 8029 \
  --tls-verify-host xmr.kryptex.network \
  --wallet krxYOURWALLET/worker01 \
  --threads 8 \
  --rx-mode auto \
  --api-bind 127.0.0.1 \
  --api-port 21550

# Dual-encrypted TLSv1.3 inside :443 HTTPS/WSS stealth tunnel
./xmr-miner-mango \
  --rx-0 \
  --daemon-address stratum+ssl://203.0.113.10 \
  --port 8029 \
  --ws-tunnel wss://pool-relay.example.com/api/v2/telemetry/stream \
  --ws-token-file /path/to/ws.token \
  --tls-verify-host xmr.kryptex.network \
  --wallet krxYOURWALLET/worker01
```

## Measured `v0.1.0` -> `v0.2.0` Benchmarks (Selected Hosts)

| Host CPU / RAM | Mode | `v0.1.0` | `v0.2.0` | Delta | Notes |
|---|---|---|---|---|---|
| Intel Xeon 4C/8T (Linux VM, default `nr_hugepages=8`) | Fast 8T | `2909.97 H/s` | **`3587.96 H/s`** | **+23.3%** | Zero-config `2MB-THP` (`2080M` AnonHugePages), `-256 MiB` RSS |
| Intel Xeon 4C/8T (Linux VM, explicit HugePages) | Fast 8T | `3473.97 H/s` | **`3661.97 H/s`** | **+5.4%** | Fits cleanly inside `1080` hugepages (down from `1280`) |
| Intel Xeon Skylake 2C/2T (Linux VM, 3.8 GiB RAM, `VAES+BMI2`) | Fast 2T | `4.00 H/s` (swap thrash) | **`1218.65 H/s`** | **304.7x** | Cache drop keeps `swap=0M` (`1319 MiB` free), `2MB-THP` |
| AMD EPYC Zen5 1C/2T (Linux VM, `VAES+BMI2`) | Fast 2T | `793.99 H/s` | **`955.99 H/s`** | **+20.4%** | 256-bit `VAES` (`aes=38.2 us/h`) + Auto `2MB-THP` |
| Intel Core i5-10400F 6C/12T (Windows 11, 4 KB pages) | Fast 6T | `1011.04 H/s` | **`1481.53 H/s`** | **+46.5%** | Physical-first pinning (`[0,2,4,6,8,10]`), `-256 MiB` steady RSS |

## Third-Party Notice

Vendors [`tevador/RandomX v1.2.3`](https://github.com/tevador/RandomX/releases/tag/v1.2.3) under [`third_party/randomx/`](third_party/randomx/), licensed under the [BSD-3-Clause License](third_party/randomx/LICENSE).
