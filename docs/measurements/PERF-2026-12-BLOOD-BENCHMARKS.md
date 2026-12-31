# Blood (`0.0.27`) vs Zig (`0.17.1`) Benchmarks

Measured on Apple Silicon (`darwin arm64`, `2026-12-31`) via Python `ctypes` and `time.perf_counter_ns` medians. Zig compiled with `-O ReleaseSafe` (matching `crates/sigil-tokenizer/build.rs`); Blood `0.0.27` compiled with `--release` (pure `std`, zero `std.Unsafe`).

## Tiktoken (`zig/tiktoken` vs `blood/tiktoken`)

| Benchmark | Zig (`ReleaseSafe`) | Blood (`--release`) | Ratio (`Blood / Zig`) |
| --- | ---: | ---: | ---: |
| `staticlib` size | `11M` | `7.2M` | `0.65x` |
| `cdylib` size | `7.2M` | `7.0M` | `0.97x` |
| `open(cl100k_base)` | `12.72 ms` | `8.79 ms` | `0.69x` |
| `open(o200k_base)` | `25.34 ms` | `18.08 ms` | `0.71x` |
| `encode_ordinary` (`40 B`) | `1.75 us` (`21.8 MiB/s`) | `2.50 us` (`15.3 MiB/s`) | `1.43x` (`blood_only`: `1.92 us`) |
| `encode_ordinary` (`~1 KB`) | `17.17 us` (`56.3 MiB/s`) | `15.88 us` (`60.9 MiB/s`) | `0.92x` (`blood_only`: `15.00 us`) |
| `encode_ordinary` (`~9.6 KB`) | `174.85 us` (`52.4 MiB/s`) | `143.58 us` (`63.8 MiB/s`) | `0.82x` (`blood_only`: `123.17 us`) |
| `encode_piece` (`16 KB 'a'`) | `2,851.12 us` | `2,647.63 us` | `0.93x` |
| `decode_bytes` (`2,400` IDs / `~9.6 KB`) | `43.15 us` | `24.00 us` | `0.56x` |
| `special_token_id` | `500 ns` | `583 ns` | `1.17x` |

`blood_only` excludes the second FFI call (`blood_tiktoken_read_tokens`). Blood's safe `std.hot` opaque handle lease plus two-step copy accounts for the overhead on tiny inputs (`40 B` encode and single-key lookup), while medium/large encode, decode, and vocab load are faster than Zig `ReleaseSafe`.

### Single-call `*_into` fast path (`blood_tiktoken_*_into`)

Eliminates the `std.hot` result-buffer boxing and second FFI call (`crates/sigil-tokenizer/src/blood_backend.rs` uses `*_into` directly with adaptive resize on `ERR_BUF_TOO_SMALL = 6`):

| Operation | Zig (`ReleaseSafe`) | Blood `*_into` (`--release`) | Ratio (`Blood / Zig`) |
| --- | ---: | ---: | ---: |
| `encode_ordinary` (`40 B`) | `1.92 us` | `3.50 us` *(Python `ctypes` 6-arg struct array)* | `1.83x` |
| `encode_ordinary` (`~1 KB`) | `17.17 us` | `15.08 us` | `0.88x` |
| `encode_ordinary` (`~9.6 KB`) | `188.81 us` | `142.90 us` | `0.76x` |
| `decode_bytes` (`2,400` IDs / `~9.6 KB`) | `43.58 us` | `24.96 us` | `0.57x` |

## Blood workspace module microbenchmarks (`cdylib`)

| Module (`cdylib` size) | Operation | Median (`ns/op`) |
| --- | --- | ---: |
| `multimodal` (`116K`) | `audit_fusion(4 recs)` | `542` |
| `multimodal` (`116K`) | `authority_ceiling` | `334` |
| `vt` (`165K`) | `classify_osc(29 B)` | `667` |
| `vt` (`165K`) | `csi_command(16 B)` | `667` |
| `vt` (`165K`) | `sgr_conceals(13 B)` | `334` |
| `vt` (`165K`) | `find_terminator(262 B)` | `792` |
| `vlm` (`165K`) | `byte_to_unicode(0x20)` | `291` |
| `vlm` (`165K`) | `image_stream(644x644 -> 531 IDs)` | `1,084` |
| `vlm` (`165K`) | `ids_sha384(531 IDs / 2,124 B)` | `2,333` *(Python `hashlib.sha384`: `3,292`)* |
| `token_trajectory` (`165K`) | `analyze_trajectory(16 pts)` | `584` |
| `token_trajectory` (`165K`) | `compare_streams(512 IDs, diff@256)` | `959` |
| `token_trajectory` (`165K`) | `trajectory_sha384(16 pts)` | `1,000` |

## Caveats

- Sub-microsecond timings include Python `ctypes` call overhead (`~250-300 ns` floor visible on scalar calls).
- Zig was built with `ReleaseSafe` (not `ReleaseFast`).
- `hashlib.sha384` comparison includes Python wrapper overhead; Blood `std.crypto.sha384` is marked unaudited pre-alpha.
