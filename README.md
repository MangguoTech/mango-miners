# mango-miners

Dedicated monorepo for custom, **0% DevFee**, fail-closed **TLSv1.3** CPU & GPU miners compatible with MangoHub `/api/v2/status`.

## Repository Layout

| Directory | Project | Algorithm | Stack | Summary |
|---|---|---|---|---|
| [`cpu/`](cpu/) | `xelis-miner-mango` (`v0.2.0-mango`) | `XelisHashV3` (`xel/v3`) | Pure-Rust std control plane (`rustls 0.23` + `ring` + `webpki-roots`) + C23/SIMD multi-ISA kernel | Zero-DevFee Stratum-over-TLSv1.3 (`sni=""`, SAN verification), optional pure-Rust RFC6455 `:443` `WSS` outer stealth tunnel (`--ws-tunnel`, `--ws-token-file`), cgroup-aware physical-core-first thread pinning, 6 ISA tiers (`sse4`, `avx2`, `skx`, `icelake`, `zen4`, `zen5`), and shared hugepage slabs (`1GB-HugeTLB` / `2MB-HugeTLB` / `2MB-THP` / `WinLargePage`) |
| [`cpu-xmr/`](cpu-xmr/) | `xmr-miner-mango` (`v0.2.0-mango`) | `RandomX` (`rx/0`) | Pure-Rust std control plane (`rustls 0.23` + `ring` + `webpki-roots`) + optimized BSD-3 `tevador/RandomX v1.2.3` JIT + VAES | Zero-DevFee CryptoNote Stratum-over-TLSv1.3 (`sni=""`, SAN verification), optional `:443` `WSS` stealth tunnel, physical-core-first pinning (`GetLogicalProcessorInformationEx`/sysfs), 4-tier hugepages (`1GB-HugeTLB` / `2MB-HugeTLB` / `2MB-THP` / `WinLargePage`), `-256 MiB` cache-drop Fast Mode, `BMI2` + 256-bit `VAES` kernels, MSR tuner, `--test-rx`, `--bench-rx`, and `--profile` |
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

### CPU XMR (`cpu-xmr/`)

```bash
cd cpu-xmr
cargo test
cargo build --release
./target/release/xmr-miner-mango --test-rx
./target/release/xmr-miner-mango --bench-rx 5 --rx-mode auto
```

### GPU (`gpu/`)

```bash
cd gpu
cargo test -p tominer-daemon --bin tominer --test cli_tests
cargo test -p tominer-api --test api_tests
cargo test -p tominer-stratum --test net_doh_socks5
```

> Release cross-builds on Linux (`Debian clang 19` + 2-stage PGO for `x86_64-unknown-linux-musl` static-pie ELF and `x86_64-pc-windows-gnu` static PE32+) are built per subproject without embedding any proprietary credentials or pool endpoints.

## Prebuilt Releases

Signed-off static builds and offline CUDA compute kernel bundles are published on the [Latest GitHub Release](https://github.com/MangguoTech/mango-miners/releases/latest):

- `xelis-miner-mango-linux-amd64` (`v0.2.0-mango`, static musl Linux ELF)
- `xelis-miner-mango-windows-amd64.exe` (`v0.2.0-mango`, static Windows PE32+)
- `xmr-miner-mango-linux-amd64` (`v0.2.0-mango`, portable glibc `>= 2.31` static-C++ Linux ELF)
- `xmr-miner-mango-windows-amd64.exe` (`v0.2.0-mango`, static Windows PE32+)
- `tominer-mango-windows-amd64.exe` (`v1.1.2-mango`, Windows x64 GPU miner)
- `tominer-cuda-sm86.prlkb` (Hybrid CUDA `12.3` native `sm_86` CUBIN + portable PTX kernel bundle — recommended for RTX 30xx Ampere GPUs)
- `tominer-cuda.prlkb` (Portable PTX CUDA kernel bundle for broader NVIDIA GPU support)
- `SHA256SUMS.txt` (verify integrity with `sha256sum -c SHA256SUMS.txt` or `Get-FileHash`)

## License

Licensed under the [MIT License](LICENSE). `cpu-xmr/third_party/randomx/` retains upstream BSD-3-Clause copyright from [`tevador/RandomX`](https://github.com/tevador/RandomX) in [`cpu-xmr/third_party/randomx/LICENSE`](cpu-xmr/third_party/randomx/LICENSE). `gpu/` derives from [`tomprl/tominer`](https://github.com/tomprl/tominer) and retains upstream MIT copyright in [`gpu/LICENSE`](gpu/LICENSE).
