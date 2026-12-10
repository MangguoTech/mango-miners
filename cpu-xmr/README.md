# xmr-miner-mango (`v0.1.0-mango`)

Zero-DevFee, fail-closed TLSv1.3 **Monero RandomX** (`rx/0`) CPU miner combining a pure-Rust control plane (`std` + `rustls 0.23`/`ring` + `serde_json`) with the vendored BSD-3-Clause [`tevador/RandomX`](third_party/randomx/LICENSE) (`v1.2.3`) x86-64 JIT + AES-NI engine.

## Key Features

- **0.00% DevFee**: Zero built-in fee pools or background telemetry.
- **Fail-Closed Stratum TLS**: Only accepts `stratum+ssl://` or `stratum+tls://`; disables wire SNI (`sni=""`) while strictly verifying certificate chain + SAN (`--tls-verify-host` required when connecting to IP literals).
- **Pure-Rust RFC6455 WSS Stealth Tunnel**: Optional `--ws-tunnel wss://...` with `--ws-token-file` wraps inner fail-closed `TLSv1.3` inside standard HTTPS WebSocket traffic (`ALPN http/1.1`, real SNI, 30s Ping/Pong keepalive).
- **Cgroup-Aware Physical-Core-First Pinning**: Automatically pins worker threads (`sched_setaffinity` on Linux / `SetThreadAffinityMask` on Windows) across physical cores before SMT siblings (`--no-pin` opts out).
- **Safe RAM-Aware Mode Selection (`--rx-mode auto|fast|light`)**:
  - `fast`: Allocates the full ~2080 MiB RandomX dataset + 256 MiB cache with 2 MiB HugePages/Large Pages support and automatic graceful fallback to 4 KB pages if hugepages are not provisioned.
  - `auto` (default): Automatically chooses `fast` only when available physical RAM is `>= 2600 MiB`; otherwise selects `light` (256 MiB) to avoid swap thrashing and OOM.
- **Race-Free Epoch Transitions**: Detects `seed_hash` changes cleanly across 2048-block RandomX epochs and re-initializes cache/dataset in-place before publishing new jobs.
- **MangoHub Telemetry**: Lightweight native HTTP `/api/v2/status` & `/healthz` listener reporting `"algorithm": "RandomX"`.

## Build & Verify

```bash
# Unit tests (includes official RandomX v1.2.3 vectors + pipelined first/next/last)
cargo test

# Native release build & consensus self-test
cargo build --release
./target/release/xmr-miner-mango --test-rx

# Offline throughput benchmark (Fast / Light / Auto)
./target/release/xmr-miner-mango --bench-rx 8 --threads 4 --rx-mode fast
```

## Example Usage

```bash
# Direct TLSv1.3 over WireGuard/Mesh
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

## Third-Party Notice

Vendors [`tevador/RandomX v1.2.3`](https://github.com/tevador/RandomX/releases/tag/v1.2.3) under [`third_party/randomx/`](third_party/randomx/), licensed under the [BSD-3-Clause License](third_party/randomx/LICENSE).
