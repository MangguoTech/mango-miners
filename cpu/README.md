# xelis-miner-mango (`v0.1.0-mango`)

Zero-DevFee, fail-closed TLSv1.3 **XelisHash v3** (`xel/v3`) CPU miner built with a dependency-minimal Rust control plane (`std` + `rustls 0.23`/`ring` + `serde_json`) and a multi-tier C23/SIMD hot kernel.

## Key Features

- **0.00% DevFee**: Zero built-in fee pools or background telemetry.
- **Fail-Closed Stratum TLS**: Only accepts `stratum+ssl://` or `stratum+tls://`; disables wire SNI (`sni=""`) while strictly verifying certificate chain + SAN (`--tls-verify-host` required when connecting to IP literals).
- **6 Runtime ISA Tiers**: Auto-detects via `CPUID` + `XGETBV` and dispatches isolated translation units (`sse4`, `avx2`, `skylake-avx512`, `icelake`, `zen4`, `zen5`).
- **Shared Hugepage Slabs**: Allocates one contiguous shared slab across worker threads (`1GB-HugeTLB` for `>= 4` pads -> `2MB-HugeTLB` with 3 pads/2 MiB -> `2MB-THP` -> `WinLargePage` -> `4KB-Aligned`).
- **Stage-3 Micro-Kernel Optimizations**: Lockstep multi-lane SIMD, Pass-0/Pass-1 specialization, contiguous single-base addressing, branchless `cmov` binary reduction for 128-bit division/modulo, outlined cold `divq` helpers (`--dispatch outlined`), and startup auto-tuning (`--lanes auto --dispatch auto`).
- **MangoHub Telemetry**: Lightweight native HTTP `/api/v2/status` & `/healthz` listener.

## Build & Verify

```bash
# Unit tests
cargo test

# Native release build & consensus self-test
cargo build --release
./target/release/xelis-miner-mango --test-xelis

# Offline throughput sweep + 1T stage breakdown
./target/release/xelis-miner-mango --bench-xelis 3 --threads 2
```

## Example Usage

```bash
./xelis-miner-mango \
  --xel-v3 \
  --daemon-address stratum+ssl://203.0.113.10 \
  --port 8019 \
  --tls-verify-host xel.kryptex.network \
  --wallet krxYOURWALLET/worker01 \
  --threads 2 \
  --lanes auto \
  --dispatch auto \
  --api-bind 127.0.0.1 \
  --api-port 21550
```
