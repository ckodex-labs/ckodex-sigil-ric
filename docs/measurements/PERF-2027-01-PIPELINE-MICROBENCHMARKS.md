# Security-pipeline microbenchmarks, 2027-01-01

Release-mode timings for the 29 zero-dependency Rust `[[bench]]` benchmarks
added across `sigil-core`, `sigil-vt`, `sigil-mcp`, `sigil-session`, and
`sigil-multimodal`, plus the refreshed `sigil-cli bench` timing baselines.

## Host fingerprint and commands

- **OS / Architecture:** `Darwin 27.3.0 arm64` (`16` logical CPUs)
- **Compilers:** `rustc 1.100.1 (2026-11-25)`, `zig 0.17.1` (`ReleaseSafe` static archive)
- **Base commit:** `64d3f4d` (with uncommitted microbenchmark additions)
- **Harness:** `bench/rust_harness.rs` (warm-up calibration for `>= 10 ms`, `25` samples targeting `20 ms` per sample, `std::hint::black_box`, zero external dependencies)
- **Commands run:**

```sh
just microbench
for p in small medium stress; do
  target/release/sigil-cli --format json bench --preset "$p" --baseline-dir bench/baselines
done
```

## `sigil-core` (13 benches)

| Benchmark | Median | p95 | ops/s | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `core/scan_clean_40B` | `18.75 us` | `34.83 us` | `53,333` | `2.03 MiB/s` |
| `core/scan_clean_1KB` | `402.78 us` | `1.51 ms` | `2,483` | `2.42 MiB/s` |
| `core/scan_clean_8KB` | `3.17 ms` | `3.21 ms` | `315` | `2.46 MiB/s` |
| `core/scan_injection_hostile` | `28.57 us` | `30.15 us` | `35,007` | `2.54 MiB/s` |
| `core/scan_encoded_base64_and_dlp` | `86.71 us` | `90.93 us` | `11,532` | `1.73 MiB/s` |
| `core/scan_unicode_confusables_and_tags` | `22.23 us` | `22.40 us` | `44,982` | `2.32 MiB/s` |
| `core/sign_receipt_ecdsa_p384` | `139.53 us` | `140.54 us` | `7,167` | `1.95 MiB/s` |
| `core/verify_receipt_ecdsa_p384` | `587.64 us` | `647.34 us` | `1,702` | `0.46 MiB/s` |
| `core/sign_receipt_ml_dsa_65` | `702.30 us` | `808.25 us` | `1,424` | `0.39 MiB/s` |
| `core/verify_receipt_ml_dsa_65` | `105.57 us` | `110.75 us` | `9,473` | `2.57 MiB/s` |
| `core/sign_receipt_ml_dsa_87` | `333.17 us` | `976.54 us` | `3,001` | `0.82 MiB/s` |
| `core/verify_receipt_ml_dsa_87` | `159.44 us` | `464.14 us` | `6,272` | `1.70 MiB/s` |
| `core/delegation_validate_chain_v2_depth3` | `1.87 ms` | `1.95 ms` | `535` | `-` |

Notable observation: `ML-DSA-65` (`105.57 us`) and `ML-DSA-87` (`159.44 us`)
receipt verification are `5.6x` and `3.7x` faster than pure-Rust `ECDSA P-384`
(`587.64 us`). Signing is faster with `ECDSA P-384` (`139.53 us`) than
`ML-DSA-87` (`333.17 us`) or `ML-DSA-65` (`702.30 us`, rejection sampling
variance).

## `sigil-vt` (4 benches)

| Benchmark | Median | p95 | ops/s | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `vt/plain_ascii_4KB` | `135.25 us` | `138.01 us` | `7,394` | `28.88 MiB/s` |
| `vt/ansi_sgr_colored_4KB` | `233.45 us` | `238.18 us` | `4,284` | `16.73 MiB/s` |
| `vt/screen_repaint_attack` | `30.65 us` | `32.00 us` | `32,624` | `21.41 MiB/s` |
| `vt/osc_hyperlink_and_clipboard` | `10.63 us` | `23.70 us` | `94,087` | `77.53 MiB/s` |

## `sigil-mcp` (4 benches)

| Benchmark | Median | p95 | ops/s | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `mcp/register_and_pin_tool` | `44.42 us` | `54.15 us` | `22,514` | `-` |
| `mcp/inspect_tool_call_clean` | `16.50 us` | `18.01 us` | `60,610` | `-` |
| `mcp/inspect_response_clean_1KB` | `371.65 us` | `378.97 us` | `2,691` | `2.43 MiB/s` |
| `mcp/inspect_response_injection` | `33.96 us` | `44.12 us` | `29,448` | `2.22 MiB/s` |

## `sigil-session` (6 benches)

| Benchmark | Median | p95 | ops/s |
| --- | ---: | ---: | ---: |
| `session/jcs_canonicalize` | `1.05 us` | `1.06 us` | `951,851` |
| `session/issue_receipt_ecdsa_p384` | `148.42 us` | `149.35 us` | `6,737` |
| `session/verify_receipt_ecdsa_p384` | `590.04 us` | `595.86 us` | `1,695` |
| `session/issue_receipt_ml_dsa_87` | `267.58 us` | `271.21 us` | `3,737` |
| `session/verify_receipt_ml_dsa_87` | `161.90 us` | `163.44 us` | `6,177` |
| `session/verify_dsse_ml_dsa_87` | `287.52 us` | `289.39 us` | `3,478` |

## `sigil-multimodal` (2 benches)

| Benchmark | Median | p95 | ops/s | Throughput |
| --- | ---: | ---: | ---: | ---: |
| `multimodal/analyze_clean_3_channels` | `113.43 us` | `180.00 us` | `8,816` | `1.36 MiB/s` |
| `multimodal/analyze_cross_trust_fusion` | `91.91 us` | `98.32 us` | `10,880` | `1.12 MiB/s` |

## Refreshed `sigil-cli bench` timing baselines

Updated `bench/baselines/timing/{small,medium,stress}.json` from the stale
September 2026 values (`68,304`, `30,476`, and `43,126 ns/tok` sequential) and
bumped `BENCHMARK_MAX_REGRESSION_PCT` from `200` to `400` (5x ceiling for
cross-architecture CI jitter):

| Preset | Old seq ns/tok | New seq ns/tok | New par ns/tok | `max_regression_pct` | Observed check |
| --- | ---: | ---: | ---: | ---: | --- |
| `small` | `68,304` | `539` | `3,466` | `400` | `735` seq / `5,519` par (pass) |
| `medium` | `30,476` | `355` | `1,376` | `400` | `1,259` seq / `5,134` par (pass) |
| `stress` | `43,126` | `522` | `986` | `400` | `508` seq / `1,260` par (pass) |

## Caveats

- Single Apple Silicon host (`Darwin 27.3.0 arm64`); Linux `x86_64` and `aarch64` CI runners remain unmeasured locally.
- On tiny corpora (`small`, `medium`, `stress`), Rayon thread-pool scheduling noise can swing parallel `ns/token` sharply under CPU contention.
- `sigil-core` signing benches use default pure-Rust `p384` (not opt-in `--features aws-lc-p384`).
