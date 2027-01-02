# Benchmarks

SIGIL ships two benchmark surfaces:

1. **Tokenizer throughput presets (`sigil-cli bench`)** comparing sequential
   `Vocab` encoding against Rayon parallel `TokenizerActor` batch encoding.
2. **Rust security-pipeline microbenchmarks (`just microbench`)** across
   `sigil-core`, `sigil-vt`, `sigil-mcp`, `sigil-session`, and
   `sigil-multimodal` using the shared zero-dependency harness in
   `bench/rust_harness.rs`.

## Layout

- `bench/rust_harness.rs` is the shared microbenchmark runner (25 samples after
  warm-up calibration, median/p95/ops/s/MiB/s, optional substring filter and
  `--json` output).
- `bench/corpora/` stores checked-in tokenizer input sets (`small`, `medium`,
  `stress`, `throughput`).
- `bench/manifests/` stores the preset definitions used by `sigil-cli bench`.
- `bench/baselines/correctness/` stores schema and parity baselines.
- `bench/baselines/timing/` stores ns/token baselines and `max_regression_pct`.

## Running security-pipeline microbenchmarks

```sh
just microbench
# or filter / emit JSON for one suite:
cargo bench -p sigil-core --bench pipeline_bench -- ml_dsa --json
```

Recorded measurements live in `docs/measurements/PERF-2027-01-PIPELINE-MICROBENCHMARKS.md`.

## Baseline refresh flow (`sigil-cli bench`)

Update baselines explicitly in release mode with:

```sh
cargo run --release -p sigil-cli -- bench --preset small --refresh-baselines
cargo run --release -p sigil-cli -- bench --preset medium --refresh-baselines
cargo run --release -p sigil-cli -- bench --preset stress --refresh-baselines
```

CI compares `small` and `medium` against the checked-in baselines (`max_regression_pct: 400`, a 5x ceiling to absorb cross-architecture runner jitter) and does not update them automatically.
