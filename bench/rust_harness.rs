//! Zero-dependency microbenchmark harness for SIGIL Rust crates.

use std::hint::black_box;
use std::time::{Duration, Instant};

const SAMPLES: usize = 25;
const WARMUP_MIN_TIME: Duration = Duration::from_millis(10);
const TARGET_SAMPLE_TIME: Duration = Duration::from_millis(20);
const MAX_ITERS_PER_SAMPLE: u64 = 100_000;

#[derive(Clone, Debug)]
pub struct RunConfig {
    pub filter: Option<String>,
    pub json: bool,
}

#[derive(Clone, Debug)]
pub struct BenchReport {
    pub name: String,
    pub bytes: usize,
    pub samples: usize,
    pub iters_per_sample: u64,
    pub median_ns: f64,
    pub p95_ns: f64,
    pub min_ns: f64,
    pub max_ns: f64,
    pub ops_per_sec: f64,
    pub mib_per_sec: Option<f64>,
}

pub fn parse_args() -> RunConfig {
    let mut filter = None;
    let mut json = false;
    for arg in std::env::args().skip(1) {
        if arg == "--bench" {
            continue;
        } else if arg == "--json" {
            json = true;
        } else if filter.is_none() && !arg.starts_with('-') {
            filter = Some(arg);
        }
    }
    RunConfig { filter, json }
}

fn calibrate<T, F: FnMut() -> T>(f: &mut F) -> u64 {
    let start = Instant::now();
    let mut count = 0u64;
    while count < 3 || start.elapsed() < WARMUP_MIN_TIME {
        black_box(f());
        count += 1;
        if count >= MAX_ITERS_PER_SAMPLE {
            break;
        }
    }
    let elapsed_ns = start.elapsed().as_nanos().max(1) as f64;
    let per_iter_ns = elapsed_ns / count as f64;
    let target_ns = TARGET_SAMPLE_TIME.as_nanos() as f64;
    let est = (target_ns / per_iter_ns).round() as u64;
    est.clamp(1, MAX_ITERS_PER_SAMPLE)
}

fn summarize(name: &str, bytes: usize, iters_per_sample: u64, mut vals: Vec<f64>) -> BenchReport {
    vals.sort_by(f64::total_cmp);
    let n = vals.len();
    let median_ns = if n.is_multiple_of(2) {
        (vals[n / 2 - 1] + vals[n / 2]) * 0.5
    } else {
        vals[n / 2]
    };
    let p95_idx = (n * 95).div_ceil(100).saturating_sub(1).min(n - 1);
    let p95_ns = vals[p95_idx];
    let min_ns = vals[0];
    let max_ns = vals[n - 1];
    let ops_per_sec = if median_ns > 0.0 {
        1e9 / median_ns
    } else {
        0.0
    };
    let mib_per_sec = if bytes > 0 && median_ns > 0.0 {
        Some((bytes as f64 / (1024.0 * 1024.0)) / (median_ns * 1e-9))
    } else {
        None
    };
    BenchReport {
        name: name.to_string(),
        bytes,
        samples: n,
        iters_per_sample,
        median_ns,
        p95_ns,
        min_ns,
        max_ns,
        ops_per_sec,
        mib_per_sec,
    }
}

pub fn bench<T, F: FnMut() -> T>(
    cfg: &RunConfig,
    name: &str,
    bytes: usize,
    mut f: F,
) -> Option<BenchReport> {
    if let Some(ref filter) = cfg.filter
        && !name.contains(filter.as_str())
    {
        return None;
    }
    let iters = calibrate(&mut f);
    let mut samples = Vec::with_capacity(SAMPLES);
    for _ in 0..SAMPLES {
        let start = Instant::now();
        for _ in 0..iters {
            black_box(f());
        }
        let elapsed_ns = start.elapsed().as_nanos() as f64;
        samples.push(elapsed_ns / iters as f64);
    }
    Some(summarize(name, bytes, iters, samples))
}

fn fmt_time(ns: f64) -> String {
    if ns >= 1_000_000.0 {
        format!("{:.2} ms", ns / 1_000_000.0)
    } else if ns >= 1_000.0 {
        format!("{:.2} us", ns / 1_000.0)
    } else {
        format!("{:.1} ns", ns)
    }
}

fn print_table(suite: &str, reports: &[BenchReport]) {
    println!("=== {suite} ({} benches) ===", reports.len());
    println!(
        "{:<42} {:>10} {:>10} {:>12} {:>12}",
        "benchmark", "median", "p95", "ops/s", "throughput"
    );
    println!("{}", "-".repeat(90));
    for r in reports {
        let tp = r
            .mib_per_sec
            .map_or_else(|| "-".to_string(), |v| format!("{v:.2} MiB/s"));
        println!(
            "{:<42} {:>10} {:>10} {:>12.0} {:>12}",
            r.name,
            fmt_time(r.median_ns),
            fmt_time(r.p95_ns),
            r.ops_per_sec,
            tp
        );
    }
    println!();
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

fn print_json(suite: &str, reports: &[BenchReport]) {
    println!("[");
    for (idx, r) in reports.iter().enumerate() {
        let comma = if idx + 1 < reports.len() { "," } else { "" };
        let tp = r
            .mib_per_sec
            .map_or_else(|| "null".to_string(), |v| format!("{v:.4}"));
        println!(
            "  {{\"suite\":\"{}\",\"name\":\"{}\",\"bytes\":{},\"samples\":{},\"iters_per_sample\":{},\"median_ns\":{:.2},\"p95_ns\":{:.2},\"min_ns\":{:.2},\"max_ns\":{:.2},\"ops_per_sec\":{:.2},\"mib_per_sec\":{}}}{comma}",
            json_escape(suite),
            json_escape(&r.name),
            r.bytes,
            r.samples,
            r.iters_per_sample,
            r.median_ns,
            r.p95_ns,
            r.min_ns,
            r.max_ns,
            r.ops_per_sec,
            tp
        );
    }
    println!("]");
}

pub fn print_reports(suite: &str, cfg: &RunConfig, reports: &[BenchReport]) {
    if reports.is_empty() {
        return;
    }
    if cfg.json {
        print_json(suite, reports);
    } else {
        print_table(suite, reports);
    }
}
