# Release benchmark & `SmpAllocator` thread-scaling measurement, 2026-12-12

Empirical release-mode verification of SIGIL's batch tokenization path on branch
`feat/sigil-reassessment-swarm` after two Wave 4/6 changes:

1. Replacing Zig's `std.heap.page_allocator` syscall-per-span pattern in
   `zig/tiktoken/src/lib.zig` with `std.heap.smp_allocator` on native targets
   (`zig_tiktoken_encode_piece`).
2. Hoisting the tokenizer handle into `Vocab` via a `RwLock` cache
   (`crates/sigil-tokenizer/src/lib.rs`) and moving sequential parity checks
   outside the timed window in `crates/sigil-cli/src/cli/benchmark.rs`.

## Host fingerprint and commands

- **OS / Architecture:** `Darwin 27.3.0 arm64` (`os=macos`, `arch=aarch64`, `cpu_threads=16`)
- **Compilers:** `rustc 1.100.1 (2026-11-25)`, `zig 0.17.1` (`ReleaseSafe` Zig static archive linked into `--release` `sigil-cli`)
- **Revision:** `844dc0b` on `feat/sigil-reassessment-swarm`
- **Build & commands run:**

```sh
cargo build --release -p sigil-cli --offline
sigil-cli --format json bench --preset small --baseline-dir bench/baselines
sigil-cli --format json bench --preset medium --baseline-dir bench/baselines
sigil-cli --format json bench --preset stress --baseline-dir bench/baselines
RAYON_NUM_THREADS=1 sigil-cli --format json bench --preset throughput
RAYON_NUM_THREADS=2 sigil-cli --format json bench --preset throughput
RAYON_NUM_THREADS=4 sigil-cli --format json bench --preset throughput
RAYON_NUM_THREADS=8 sigil-cli --format json bench --preset throughput
sigil-cli --format json bench --preset throughput
```

## Baseline regression presets (`bench/baselines`)

All three committed baseline presets (`cl100k_base`, `expected_parity: true`)
passed baseline verification with `outputs_match: true`:

| Preset | Items | Rounds | Batch size | Total tokens | Seq total (ms) | Seq median (ms) | Seq p95 (ms) | Par total (ms) | Par median (ms) | Par p95 (ms) |
|---|---|---|---|---|---|---|---|---|---|---|
| `small` | 6 | 20 | 2 | 800 | 0.68 | 0.024 | 0.051 | 5.64 | 0.257 | 0.488 |
| `medium` | 8 | 10 | 4 | 1,840 | 1.16 | 0.095 | 0.271 | 3.73 | 0.346 | 0.615 |
| `stress` | 10 | 5 | 8 | 1,485 | 0.71 | 0.127 | 0.210 | 2.10 | 0.390 | 0.613 |

On small corpora (800–1,840 tokens), rayon thread-pool synchronization dominates
parallel elapsed time (`2.1–5.6 ms` total). That is why sustained throughput
scaling uses the `throughput` preset below.

## `throughput` thread-scaling sweep (`bench/corpora/throughput.json`)

Corpus `bench/corpora/throughput.json` is `1,090,452` bytes (`64` items,
`batch_size: 64`, `rounds: 3`, `special_token_mode: disallow`, `vocab: cl100k_base`),
producing **`810,036` tokens** per path (`1` untimed warm-up round + `3` timed
rounds, parity checked outside the timed window).

| `RAYON_NUM_THREADS` | Parity | Seq total (ms) | Seq median (ms) | Seq ns/tok | Par total (ms) | Par median (ms) | Par p95 (ms) | Par ns/tok | Par/Seq median speedup |
|---|---|---|---|---|---|---|---|---|---|
| `1` | `true` | 284.33 | 94.90 | 351 | 386.42 | 120.94 | 145.23 | 477 | `0.78x` |
| `2` | `true` | 287.88 | 96.63 | 355 | 221.86 | 72.28 | 78.68 | 273 | `1.34x` |
| `4` | `true` | 287.89 | 95.82 | 355 | 141.13 | 47.17 | 48.61 | 174 | `2.03x` |
| `8` | `true` | 281.40 | 94.00 | 347 | 81.26 | 25.87 | 30.04 | 100 | `3.63x` |
| `16` (default) | `true` | 295.71 | 95.27 | 365 | 116.28 | 39.07 | 39.57 | 143 | `2.44x` |

### Comparison to pre-fix baseline

Before replacing `page_allocator`, parallel batch encoding on the 512-text
corpus at default `16` threads took **9,655 ms** versus **4,226 ms** sequential
(`0.44x` — 2.28x slower than sequential due to page-fault/mmap kernel time).
With `smp_allocator`, hoisted `Vocab` handle, and warm-up/parity-separated
timing on `throughput` (`1.09 MB` corpus), parallel batch encoding achieves:

- **2.44x speedup** at default `16` threads (`39.07 ms` vs `95.27 ms` median)
- **3.63x peak speedup** at `8` threads (`25.87 ms` vs `94.00 ms` median; `100 ns/token`)

## Scope and unmeasured environments

- Measurements above come from one Apple Silicon `Darwin 27.3.0 arm64` host (`16` logical CPUs).
- Linux x86_64/aarch64 GitHub Actions / Dagger runner timings remain unmeasured locally.
