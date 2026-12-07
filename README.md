# mango-miners

Dedicated monorepo for custom, **0% DevFee**, fail-closed **TLSv1.3** CPU & GPU miners compatible with MangoHub `/api/v2/status`.

## Repository Layout

| Directory | Project | Algorithm | Stack | Summary |
|---|---|---|---|---|
| [`cpu/`](cpu/) | `xelis-miner-mango` (`v0.1.0-mango`) | `XelisHashV3` (`xel/v3`) | Pure-Rust std control plane (`rustls 0.23` + `ring` + `webpki-roots`) + C23/SIMD multi-ISA kernel | Zero-DevFee Stratum-over-TLSv1.3 (`sni=""`, SAN verification), 6 ISA tiers (`sse4`, `avx2`, `skx`, `icelake`, `zen4`, `zen5`), shared hugepage slabs (`1GB-HugeTLB` / `2MB-HugeTLB` / `2MB-THP` / `WinLargePage`), pass-specialized Stage-3 & branchless binary division reduction |
| [`gpu/`](gpu/) | `tominer-mango` (`v1.1.2-mango`) | `pearlhash` (`PRL`) | Rust + offline CUDA / HIP `.prlkb` compute bundles | MIT-licensed derivative of [`tomprl/tominer`](https://github.com/tomprl/tominer) adding fail-closed TLS (`--tls-verify-host`, `--tls-no-sni`, rejecting insecure plaintext pools by default) and SRBMiner-compatible `/api/v2/status` JSON API |

## Quick Verification

### CPU (`cpu/`)

```bash
cd cpu
cargo test
cargo build --release
./target/release/xelis-miner-mango --test-xelis
./target/release/xelis-miner-mango --bench-xelis 2
```

### GPU (`gpu/`)

```bash
cd gpu
cargo test -p tominer-daemon --lib --test cli_tests
cargo test -p tominer-api --test api_tests
cargo test -p tominer-stratum --test net_doh_socks5
```

> Release cross-builds on Linux (`Debian clang 19` + 2-stage PGO for `x86_64-unknown-linux-musl` static-pie ELF and `x86_64-pc-windows-gnu` static PE32+) are built per subproject without embedding any proprietary credentials or pool endpoints.
