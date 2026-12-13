use crate::cli::benchmark_render::*;
use crate::cli::helpers::*;
use crate::cli::results::*;
use crate::cli::types::*;
use anyhow::{Context, Result, anyhow};
use sigil_core::vocab::SpecialTokenMode;
use sigil_core::{TokenizerActor, Vocab};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const BENCH_ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../bench");
pub const BENCHMARK_MAX_REGRESSION_PCT: u32 = 200;

#[derive(Clone, Debug)]
pub struct ResolvedBenchmark {
    pub name: String,
    pub preset: String,
    pub corpus: String,
    pub vocab: String,
    pub rounds: usize,
    pub batch_size: usize,
    pub special_token_mode: BenchmarkSpecialTokenMode,
    pub expected_parity: bool,
    pub texts: Vec<String>,
}

pub fn resolve_benchmark(default_vocab: &str, command: &BenchCommand) -> Result<ResolvedBenchmark> {
    if command.manifest.is_some() {
        return resolve_manifest_benchmark(command);
    }

    if !command.text.is_empty() || command.input.is_some() {
        return resolve_adhoc_benchmark(default_vocab, command);
    }

    let manifest_path = benchmark_manifest_path(command.preset);
    let manifest = load_benchmark_manifest(&manifest_path)?;
    let corpus = command
        .corpus
        .clone()
        .unwrap_or_else(|| manifest.corpus.clone());
    let texts = load_benchmark_corpus(&corpus)?;
    Ok(ResolvedBenchmark {
        name: manifest.name,
        preset: preset_name(command.preset).to_string(),
        corpus,
        vocab: manifest.vocab,
        rounds: manifest.rounds,
        batch_size: manifest.batch_size.max(1),
        special_token_mode: manifest.special_token_mode,
        expected_parity: manifest.expected_parity,
        texts,
    })
}

pub fn resolve_manifest_benchmark(command: &BenchCommand) -> Result<ResolvedBenchmark> {
    let manifest_path = command
        .manifest
        .as_ref()
        .ok_or_else(|| anyhow!("manifest path missing"))?;
    if command.input.is_some() || !command.text.is_empty() {
        return Err(anyhow!(
            "--manifest is mutually exclusive with --input or --text"
        ));
    }
    if command.corpus.is_some()
        || command.rounds.is_some()
        || command.batch_size.is_some()
        || command.special_token_mode.is_some()
    {
        return Err(anyhow!(
            "--manifest is authoritative; do not combine it with corpus or tuning overrides"
        ));
    }

    let manifest = load_benchmark_manifest(manifest_path)?;
    let texts = load_benchmark_corpus(&manifest.corpus)?;
    Ok(ResolvedBenchmark {
        name: manifest.name,
        preset: "manifest".to_string(),
        corpus: manifest.corpus,
        vocab: manifest.vocab,
        rounds: manifest.rounds,
        batch_size: manifest.batch_size.max(1),
        special_token_mode: manifest.special_token_mode,
        expected_parity: manifest.expected_parity,
        texts,
    })
}

pub fn resolve_adhoc_benchmark(
    default_vocab: &str,
    command: &BenchCommand,
) -> Result<ResolvedBenchmark> {
    if command.corpus.is_some() {
        return Err(anyhow!(
            "--corpus is only valid with preset or manifest benchmark runs"
        ));
    }

    let texts = match (&command.input, command.text.is_empty()) {
        (Some(path), true) => load_json_array(Some(path))?,
        (None, false) => command.text.clone(),
        (Some(_), false) => return Err(anyhow!("--input and --text are mutually exclusive")),
        (None, true) => {
            return Err(anyhow!(
                "provide either --input, one or more --text values, or a preset/manifest"
            ));
        }
    };

    let rounds = command.rounds.unwrap_or(1).max(1);
    let batch_size = command.batch_size.unwrap_or(1).max(1);
    let special_token_mode = command
        .special_token_mode
        .unwrap_or(BenchmarkSpecialTokenMode::Disallow);

    Ok(ResolvedBenchmark {
        name: "adhoc".to_string(),
        preset: "adhoc".to_string(),
        corpus: "adhoc".to_string(),
        vocab: default_vocab.to_string(),
        rounds,
        batch_size,
        special_token_mode,
        expected_parity: true,
        texts,
    })
}

pub fn load_benchmark_manifest(path: &PathBuf) -> Result<BenchmarkManifest> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Ok(serde_json::from_str(&text)?)
}

pub fn load_benchmark_corpus(name: &str) -> Result<Vec<String>> {
    let path = benchmark_corpus_path(name);
    load_json_array(Some(&path))
}

pub fn default_benchmark_baseline_dir() -> PathBuf {
    PathBuf::from(BENCH_ROOT).join("baselines")
}

pub fn benchmark_baseline_correctness_path(dir: &Path, preset: &str) -> PathBuf {
    dir.join("correctness").join(format!("{preset}.json"))
}

pub fn benchmark_baseline_timing_path(dir: &Path, preset: &str) -> PathBuf {
    dir.join("timing").join(format!("{preset}.json"))
}

pub fn benchmark_manifest_path(preset: BenchmarkPreset) -> PathBuf {
    PathBuf::from(BENCH_ROOT)
        .join("manifests")
        .join(format!("{}.json", preset_name(preset)))
}

pub fn benchmark_corpus_path(name: &str) -> PathBuf {
    PathBuf::from(BENCH_ROOT)
        .join("corpora")
        .join(format!("{name}.json"))
}

pub fn preset_name(preset: BenchmarkPreset) -> &'static str {
    match preset {
        BenchmarkPreset::Small => "small",
        BenchmarkPreset::Medium => "medium",
        BenchmarkPreset::Stress => "stress",
        BenchmarkPreset::Throughput => "throughput",
    }
}

pub fn run_benchmark(
    vocab: &Vocab,
    actor: &TokenizerActor,
    benchmark: ResolvedBenchmark,
) -> Result<BenchmarkResult> {
    if benchmark.texts.is_empty() {
        return Err(anyhow!("benchmark requires at least one input"));
    }

    let mode = benchmark.special_token_mode.as_runtime_mode();
    warmup_benchmark(vocab, actor, &benchmark, &mode)?;
    let (sequential_tokens, sequential_elapsed, sequential_rounds) =
        time_sequential(vocab, &benchmark, &mode)?;
    let (parallel_tokens, parallel_elapsed, parallel_rounds) = time_parallel(actor, &benchmark)?;
    let outputs_match = verify_parity(vocab, actor, &benchmark, &mode)?;

    let result = BenchmarkResult {
        name: benchmark.name,
        preset: benchmark.preset,
        corpus: benchmark.corpus,
        vocab: benchmark.vocab,
        rounds: benchmark.rounds,
        batch_size: benchmark.batch_size,
        special_token_mode: benchmark.special_token_mode,
        expected_parity: benchmark.expected_parity,
        items: benchmark.texts.len(),
        sequential: benchmark_timing(
            benchmark.rounds,
            benchmark.texts.len(),
            sequential_tokens,
            sequential_elapsed,
            &sequential_rounds,
        ),
        parallel: benchmark_timing(
            benchmark.rounds,
            benchmark.texts.len(),
            parallel_tokens,
            parallel_elapsed,
            &parallel_rounds,
        ),
        outputs_match,
        environment: Some(BenchmarkEnvironment::current()),
    };

    if result.outputs_match != result.expected_parity {
        return Err(anyhow!(
            "benchmark parity mismatch: expected {}, got {}",
            result.expected_parity,
            result.outputs_match
        ));
    }

    Ok(result)
}

fn benchmark_timing(
    rounds: usize,
    items: usize,
    tokens: usize,
    elapsed: Duration,
    round_durations_ns: &[u128],
) -> BenchmarkTiming {
    let (median_round_ns, p95_round_ns) = compute_round_percentiles(round_durations_ns);
    BenchmarkTiming {
        rounds,
        items,
        tokens,
        elapsed_ns: elapsed.as_nanos(),
        ns_per_token: ns_per_token(elapsed, tokens),
        median_round_ns,
        p95_round_ns,
    }
}

pub fn compute_round_percentiles(round_durations_ns: &[u128]) -> (Option<u128>, Option<u128>) {
    if round_durations_ns.is_empty() {
        return (None, None);
    }
    let mut sorted = round_durations_ns.to_vec();
    sorted.sort_unstable();
    let n = sorted.len();
    let median = if n.is_multiple_of(2) {
        let low = sorted[n / 2 - 1];
        let high = sorted[n / 2];
        low / 2 + high / 2 + (low % 2 + high % 2) / 2
    } else {
        sorted[n / 2]
    };
    let p95_idx = (n * 95).div_ceil(100).saturating_sub(1).min(n - 1);
    (Some(median), Some(sorted[p95_idx]))
}

/// Runs one untimed warm-up pass across both sequential and parallel paths.
fn warmup_benchmark(
    vocab: &Vocab,
    actor: &TokenizerActor,
    benchmark: &ResolvedBenchmark,
    mode: &SpecialTokenMode,
) -> Result<()> {
    for chunk in benchmark.texts.chunks(benchmark.batch_size) {
        let _ = encode_sequential(vocab, chunk, mode)?;
        let owned_chunk: Vec<String> = chunk.to_vec();
        let _ = encode_parallel_chunk(actor, &owned_chunk, benchmark.special_token_mode)?;
    }
    Ok(())
}

/// Encodes every chunk one text at a time; returns total tokens, wall time,
/// and per-round durations in nanoseconds.
fn time_sequential(
    vocab: &Vocab,
    benchmark: &ResolvedBenchmark,
    mode: &SpecialTokenMode,
) -> Result<(usize, Duration, Vec<u128>)> {
    let start = Instant::now();
    let mut tokens = 0usize;
    let mut round_ns = Vec::with_capacity(benchmark.rounds);
    for _ in 0..benchmark.rounds {
        let round_start = Instant::now();
        for chunk in benchmark.texts.chunks(benchmark.batch_size) {
            let expected = encode_sequential(vocab, chunk, mode)?;
            tokens += count_tokens(&expected);
        }
        round_ns.push(round_start.elapsed().as_nanos());
    }
    Ok((tokens, start.elapsed(), round_ns))
}

/// Encodes every chunk through the actor's batch path without sequential parity
/// verification inside the timed window.
fn time_parallel(
    actor: &TokenizerActor,
    benchmark: &ResolvedBenchmark,
) -> Result<(usize, Duration, Vec<u128>)> {
    let chunks: Vec<Vec<String>> = benchmark
        .texts
        .chunks(benchmark.batch_size)
        .map(<[String]>::to_vec)
        .collect();
    let start = Instant::now();
    let mut tokens = 0usize;
    let mut round_ns = Vec::with_capacity(benchmark.rounds);
    for _ in 0..benchmark.rounds {
        let round_start = Instant::now();
        for owned_chunk in &chunks {
            let actual = encode_parallel_chunk(actor, owned_chunk, benchmark.special_token_mode)?;
            tokens += count_tokens(&actual);
        }
        round_ns.push(round_start.elapsed().as_nanos());
    }
    Ok((tokens, start.elapsed(), round_ns))
}

/// Verifies sequential vs parallel token parity outside the benchmark timers.
fn verify_parity(
    vocab: &Vocab,
    actor: &TokenizerActor,
    benchmark: &ResolvedBenchmark,
    mode: &SpecialTokenMode,
) -> Result<bool> {
    for chunk in benchmark.texts.chunks(benchmark.batch_size) {
        let expected = encode_sequential(vocab, chunk, mode)?;
        let owned_chunk: Vec<String> = chunk.to_vec();
        let actual = encode_parallel_chunk(actor, &owned_chunk, benchmark.special_token_mode)?;
        if expected != actual {
            return Ok(false);
        }
    }
    Ok(true)
}

fn encode_parallel_chunk(
    actor: &TokenizerActor,
    owned_chunk: &[String],
    mode: BenchmarkSpecialTokenMode,
) -> Result<Vec<Vec<sigil_core::vocab::EncodedToken>>> {
    Ok(match mode {
        BenchmarkSpecialTokenMode::AllowAll => {
            actor.encode_batch_with_specials(owned_chunk, SpecialTokenMode::AllowAll)?
        }
        BenchmarkSpecialTokenMode::Disallow => actor.encode_batch(owned_chunk)?,
    })
}

pub fn write_benchmark_baselines(dir: &Path, result: &BenchmarkResult) -> Result<()> {
    let correctness_path = benchmark_baseline_correctness_path(dir, &result.preset);
    let timing_path = benchmark_baseline_timing_path(dir, &result.preset);
    fs::create_dir_all(
        correctness_path
            .parent()
            .ok_or_else(|| anyhow!("missing correctness baseline parent"))?,
    )?;
    fs::create_dir_all(
        timing_path
            .parent()
            .ok_or_else(|| anyhow!("missing timing baseline parent"))?,
    )?;

    let correctness = BenchmarkCorrectnessBaseline::from(result);
    let timing = BenchmarkTimingBaseline::from(result);
    fs::write(
        &correctness_path,
        serde_json::to_string_pretty(&correctness)?,
    )
    .with_context(|| format!("write {}", correctness_path.display()))?;
    fs::write(&timing_path, serde_json::to_string_pretty(&timing)?)
        .with_context(|| format!("write {}", timing_path.display()))?;
    Ok(())
}

pub fn compare_benchmark_baselines(
    baseline_dir: &Path,
    result: &BenchmarkResult,
) -> Result<BenchmarkComparisonReport> {
    let correctness_path = benchmark_baseline_correctness_path(baseline_dir, &result.preset);
    let timing_path = benchmark_baseline_timing_path(baseline_dir, &result.preset);
    let correctness: BenchmarkCorrectnessBaseline = load_json_file(&correctness_path)?;
    let timing: BenchmarkTimingBaseline = load_json_file(&timing_path)?;

    let current_correctness = BenchmarkCorrectnessBaseline::from(result);
    let current_timing = BenchmarkTimingBaseline::from(result);

    let sequential_regression_pct = regression_percent(
        timing.sequential_ns_per_token,
        current_timing.sequential_ns_per_token,
    );
    let parallel_regression_pct = regression_percent(
        timing.parallel_ns_per_token,
        current_timing.parallel_ns_per_token,
    );

    let report = BenchmarkComparisonReport {
        name: result.name.clone(),
        preset: result.preset.clone(),
        corpus: result.corpus.clone(),
        correctness_path,
        timing_path,
        expected_parity: correctness.expected_parity,
        observed_parity: current_correctness.outputs_match,
        sequential_baseline_ns_per_token: timing.sequential_ns_per_token,
        sequential_observed_ns_per_token: current_timing.sequential_ns_per_token,
        parallel_baseline_ns_per_token: timing.parallel_ns_per_token,
        parallel_observed_ns_per_token: current_timing.parallel_ns_per_token,
        max_regression_pct: timing.max_regression_pct,
        sequential_regression_pct,
        parallel_regression_pct,
    };

    if correctness != current_correctness {
        return Err(anyhow!(report.to_message()));
    }

    if !timing.metadata_matches(&current_timing)
        || sequential_regression_pct > timing.max_regression_pct as u128
        || parallel_regression_pct > timing.max_regression_pct as u128
    {
        return Err(anyhow!(report.to_message()));
    }

    Ok(report)
}

pub fn load_json_file<T: for<'de> serde::Deserialize<'de>>(path: &Path) -> Result<T> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    Ok(serde_json::from_str(&text)?)
}

pub fn regression_percent(baseline: u128, observed: u128) -> u128 {
    if observed <= baseline || baseline == 0 {
        0
    } else {
        ((observed - baseline) * 100) / baseline
    }
}
