//! Arguments and manifest types for benchmark and burn-in telemetry commands.

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use sigil_core::vocab::SpecialTokenMode;
use std::path::PathBuf;

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkPreset {
    Small,
    Medium,
    Stress,
    Throughput,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkOutputFormat {
    Human,
    Json,
    Csv,
    Jsonl,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkSpecialTokenMode {
    Disallow,
    AllowAll,
}

impl BenchmarkSpecialTokenMode {
    pub(crate) fn as_runtime_mode(self) -> SpecialTokenMode {
        match self {
            Self::Disallow => SpecialTokenMode::Disallow,
            Self::AllowAll => SpecialTokenMode::AllowAll,
        }
    }
}

#[derive(clap::Args, Debug)]
pub struct BenchCommand {
    /// JSON array file of inputs ("-" reads stdin).
    #[arg(long)]
    pub input: Option<PathBuf>,
    /// Literal texts to benchmark. Mutually exclusive with --input.
    #[arg(long)]
    pub text: Vec<String>,
    /// Benchmark manifest TOML (name, corpus, rounds, batch size).
    #[arg(long)]
    pub manifest: Option<PathBuf>,
    /// Corpus name recorded in the report.
    #[arg(long)]
    pub corpus: Option<String>,
    /// Named benchmark preset.
    #[arg(long, value_enum, default_value_t = BenchmarkPreset::Small)]
    pub preset: BenchmarkPreset,
    /// Benchmark report serialization (distinct from the global
    /// `--format` presentation mode; defaults to JSON when `--format json`
    /// is passed and human otherwise).
    #[arg(long = "report-format", value_enum)]
    pub report_format: Option<BenchmarkOutputFormat>,
    /// Write the rendered report to this file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,
    /// Baseline directory for regression comparison.
    #[arg(long)]
    pub baseline_dir: Option<PathBuf>,
    /// Overwrite the stored baselines with this run's numbers.
    #[arg(long)]
    pub refresh_baselines: bool,
    /// Override the manifest's repetition count.
    #[arg(long)]
    pub rounds: Option<usize>,
    /// Override the manifest's batch size.
    #[arg(long)]
    pub batch_size: Option<usize>,
    /// Override the manifest's special-token handling.
    #[arg(long)]
    pub special_token_mode: Option<BenchmarkSpecialTokenMode>,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BurnInDeploymentMode {
    Monitor,
    Shadow,
    Staged,
    Production,
}

impl BurnInDeploymentMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Monitor => "monitor",
            Self::Shadow => "shadow",
            Self::Staged => "staged",
            Self::Production => "production",
        }
    }
}

#[derive(clap::Args, Debug)]
pub struct BurnInTelemetryCommand {
    /// Benchmark report JSON files to summarise (repeatable).
    #[arg(long)]
    pub benchmark: Vec<PathBuf>,
    /// Deployment posture this telemetry run reports against.
    #[arg(long, value_enum, default_value_t = BurnInDeploymentMode::Monitor)]
    pub deployment_mode: BurnInDeploymentMode,
    /// Assert that monitor/shadow mode was enabled for the window.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub monitor_shadow_enabled: bool,
    /// Observed false-positive rate for the window.
    #[arg(long)]
    pub false_positive_rate: Option<f64>,
    /// Approved false-positive threshold the observation is checked against.
    #[arg(long)]
    pub false_positive_rate_threshold: Option<f64>,
    /// Count of unresolved high-severity findings at capture time.
    #[arg(long, default_value_t = 0)]
    pub unresolved_high_severity_findings: u32,
    /// Assert that rollback can be executed without data loss.
    #[arg(long, action = clap::ArgAction::SetTrue)]
    pub rollback_ready: bool,
    /// Free-text source tag for the telemetry record.
    #[arg(long)]
    pub source: Option<String>,
    /// Capture timestamp override (milliseconds since Unix epoch).
    #[arg(long)]
    pub captured_at_unix_ms: Option<u64>,
    /// Free-text note attached to the record.
    #[arg(long)]
    pub note: Option<String>,
    /// Evidence references attached to the record (repeatable).
    #[arg(long)]
    pub evidence_ref: Vec<String>,
    /// Write the telemetry JSON to this file instead of stdout.
    #[arg(long)]
    pub output: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize)]
pub struct BenchmarkManifest {
    pub name: String,
    pub corpus: String,
    pub vocab: String,
    pub rounds: usize,
    pub batch_size: usize,
    pub special_token_mode: BenchmarkSpecialTokenMode,
    pub expected_parity: bool,
}
