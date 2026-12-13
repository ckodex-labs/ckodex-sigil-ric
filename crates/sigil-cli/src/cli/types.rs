use clap::{Parser, Subcommand, ValueEnum};
use serde::{Deserialize, Serialize};
use sigil_core::vocab::SpecialTokenMode;
use std::path::PathBuf;

pub use super::args_delegation::*;
pub use super::args_perceive::*;
pub use super::args_vlm::*;
pub use super::doctor::DoctorCommand;
pub use super::trust::{TrustCommand, TrustSubcommand, VerifySessionReceiptCommand};

#[derive(Parser, Debug)]
#[command(
    name = "sigil",
    version,
    about = "SIGIL security-native tokenizer toolkit"
)]
pub struct Cli {
    /// Policy TOML file (allow-lists, detector toggles, thresholds).
    #[arg(long, global = true)]
    pub policy: Option<PathBuf>,
    /// Tokenizer vocab to run under.
    #[arg(long, default_value = "cl100k_base", global = true)]
    pub vocab: String,
    /// PKCS#8 PEM private key (unencrypted, or encrypted with
    /// `--signing-key-passphrase-file`). When present, every emitted
    /// receipt is signed with the corresponding ECDSA P-384 key.
    #[arg(long, global = true)]
    pub signing_key: Option<PathBuf>,
    /// Passphrase file for an encrypted PKCS#8 PEM `--signing-key` (never read from env).
    #[arg(long, global = true)]
    pub signing_key_passphrase_file: Option<PathBuf>,
    /// Sigstore keyless signing: exchange the ambient OIDC token
    /// (SIGSTORE_ID_TOKEN) at Fulcio for a short-lived certificate and sign
    /// every receipt with the ephemeral key. Mutually exclusive with
    /// --signing-key. Requires network access to the Fulcio endpoint.
    #[arg(long, conflicts_with = "signing_key", global = true)]
    pub sigstore_keyless: bool,
    /// Append-only JSONL evidence log. When present, every emitted
    /// `EvidenceBundle` (scan path) and `McpEvidenceRecord` (mcp command)
    /// is written to this file before results are returned.
    #[arg(long, global = true)]
    pub evidence_log: Option<PathBuf>,
    /// Output format: `auto` renders human output on a terminal and JSON
    /// when piped; `json`/`human` force the mode.
    #[arg(long, value_enum, default_value = "auto", global = true)]
    pub format: OutputFormat,
    /// Colored output: `auto` enables color on a terminal unless
    /// `NO_COLOR` is set; `always`/`never` force.
    #[arg(long, value_enum, default_value = "auto", global = true)]
    pub color: ColorMode,
    /// Maximum input size in bytes for bounded file and stdin reads
    /// (defaults to 64 MiB; hard ceiling 64 MiB).
    #[arg(long, global = true)]
    pub max_input_bytes: Option<u64>,
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Auto,
    Json,
    Human,
}

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ColorMode {
    Auto,
    Always,
    Never,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Tokenize text and emit tokens with taint + receipt.
    Tokenize(TextCommand),
    /// Tokenize a JSON array of texts in one run.
    TokenizeBatch(BatchTextCommand),
    /// Decode token IDs back to text.
    Decode(TokenIdsCommand),
    /// Decode a JSON array of token-ID lists in one run.
    DecodeBatch(TokenIdsBatchCommand),
    /// Run the throughput/latency benchmark harness.
    #[command(alias = "benchmark")]
    Bench(BenchCommand),
    /// Emit a burn-in telemetry record for deployment attestation.
    Telemetry(BurnInTelemetryCommand),
    /// Scan text through the full security pipeline and emit a verdict.
    Scan(TextCommand),
    /// Inspect an MCP tool call as a content-security gate.
    Mcp(McpCommand),
    /// Probe tokenizer health: samples, canaries, fingerprints, drift.
    Probe(ProbeCommand),
    /// Fuse channels across modalities into a composite verdict.
    Multimodal(MultimodalCommand),
    /// Run the Sentinel model companion score, optionally composed with
    /// the SIGIL verdict.
    Sentinel(SentinelCommand),
    /// Verify a signed evidence receipt against a public key.
    VerifyReceipt(VerifyReceiptCommand),
    /// Attest a run: sign a bundle of receipts into an attestation.
    Attest(AttestCommand),
    /// Adapt a binary artifact (image/audio/video/document/code) into
    /// scanned text channels.
    Perceive(PerceiveCommand),
    /// Emit the exact token-ID stream a vision-language model receives for
    /// a request, from its digest-pinned interpreter assets.
    VlmRequest(VlmRequestCommand),
    /// Verify an attestation bundle and its receipt chain.
    VerifyAttestation(VerifyAttestationCommand),
    /// Generate an ECDSA P-384 keypair for receipt signing.
    Keygen(KeygenCommand),
    /// Print a shell completion script to stdout.
    Completions(CompletionsCommand),
    /// Create a new root or delegated capability lease.
    LeaseCreate(LeaseCreateCommand),
    /// Verify a capability lease or full delegation chain.
    LeaseVerify(LeaseVerifyCommand),
    /// Create and sign an agent envelope binding a task receipt to a lease.
    EnvelopeCreate(EnvelopeCreateCommand),
    /// Verify an agent envelope and its bound representation receipt.
    EnvelopeVerify(EnvelopeVerifyCommand),
    /// Revoke a capability lease in a revocation registry and optionally advance epoch.
    LeaseRevoke(LeaseRevokeCommand),
    /// Manage trust snapshots and root-signed trust material.
    Trust(TrustCommand),
    /// Verify a v2 session receipt offline against an artifact and trust snapshot.
    VerifySessionReceipt(VerifySessionReceiptCommand),
    /// Run offline readiness checks on vocab, policy, signing key, and trust state.
    Doctor(DoctorCommand),
}

/// Verdict level at which the process exits non-zero. `deny` (default)
/// exits 2 on Deny; `flag` also exits 1 on Flag; `never` always exits 0
/// regardless of the verdict.
#[derive(clap::ValueEnum, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FailOn {
    Never,
    Flag,
    #[default]
    Deny,
}

#[derive(clap::Args, Debug)]
pub struct TextCommand {
    /// Input file to read ("-" reads stdin). When neither --input nor
    /// --text is given, piped stdin is read automatically.
    #[arg(long)]
    pub input: Option<PathBuf>,
    /// Literal text to process. Mutually exclusive with --input.
    #[arg(long)]
    pub text: Option<String>,
    /// Render the full intake→scan→merge→emit pipeline instead of just
    /// the result (human format only).
    #[arg(long)]
    pub explain: bool,
    /// Exit non-zero when the assessment verdict reaches this level.
    #[arg(long, value_enum, default_value = "deny")]
    pub fail_on: FailOn,
}

#[derive(clap::Args, Debug)]
pub struct CompletionsCommand {
    /// Shell to generate completions for.
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

#[derive(clap::Args, Debug)]
pub struct BatchTextCommand {
    /// JSON array file to read ("-" reads stdin).
    #[arg(long)]
    pub input: Option<PathBuf>,
    /// Literal texts to process. Mutually exclusive with --input.
    #[arg(long)]
    pub text: Vec<String>,
    /// Allow special tokens (e.g. `<|endoftext|>`) in the input.
    #[arg(long)]
    pub allow_specials: bool,
}

#[derive(clap::Args, Debug)]
pub struct TokenIdsCommand {
    /// Token IDs to decode (repeat the flag or pass several values).
    #[arg(long)]
    pub ids: Vec<u32>,
}

#[derive(clap::Args, Debug)]
pub struct TokenIdsBatchCommand {
    /// JSON array-of-arrays file to read ("-" reads stdin).
    #[arg(long)]
    pub input: Option<PathBuf>,
}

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

#[derive(clap::Args, Debug)]
pub struct McpCommand {
    /// Identifier of the MCP server whose response is being gated.
    #[arg(long)]
    pub server_id: String,
    /// Hash of the request the response claims to answer.
    #[arg(long)]
    pub request_hash: String,
    /// Response file to gate ("-" reads stdin; piped stdin is used when
    /// neither --input nor --text is given).
    #[arg(long)]
    pub input: Option<PathBuf>,
    /// Literal response text. Mutually exclusive with --input.
    #[arg(long)]
    pub text: Option<String>,
    /// JSON schema the response is expected to satisfy.
    #[arg(long)]
    pub schema: Option<PathBuf>,
    /// Exit non-zero when the gate verdict reaches this level.
    #[arg(long, value_enum, default_value = "deny")]
    pub fail_on: FailOn,
}

#[derive(clap::Args, Debug)]
pub struct ProbeCommand {
    /// JSON file of baseline samples to establish the comparison profile.
    #[arg(long)]
    pub baseline: Option<PathBuf>,
    /// JSON file of probe samples to classify.
    #[arg(long)]
    pub samples: Option<PathBuf>,
    /// JSON file of canary strings for known-answer checks.
    #[arg(long)]
    pub canaries: Option<PathBuf>,
    /// JSON file of expected fingerprints to compare against.
    #[arg(long)]
    pub fingerprints: Option<PathBuf>,
    /// JSON file of boundary cases for drift checks.
    #[arg(long)]
    pub boundaries: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
pub struct VerifyReceiptCommand {
    /// JSON file containing either a bare receipt object or a full
    /// SigilOutput (the `receipt` field is extracted automatically).
    #[arg(long)]
    pub receipt: PathBuf,
    /// Inline ECDSA P-384 verification key (194-hex SEC1 point or SPKI PEM).
    /// Never probes the filesystem.
    #[arg(
        long,
        conflicts_with = "key_file",
        required_unless_present = "key_file"
    )]
    pub key: Option<String>,
    /// Path to a file containing the hex or SPKI PEM verification key.
    #[arg(long, conflicts_with = "key", required_unless_present = "key")]
    pub key_file: Option<PathBuf>,
    /// Show per-check diagnostics, reason codes, and remediation guidance
    /// (human format).
    #[arg(long, default_value_t = false)]
    pub explain: bool,
}

#[derive(clap::Args, Debug)]
pub struct AttestCommand {
    /// JSON file containing a receipt (bare, SigilOutput, or CLI envelope).
    #[arg(long)]
    pub receipt: PathBuf,
    /// PKCS#8 PEM private key (unencrypted, or encrypted with global `--signing-key-passphrase-file`).
    #[arg(long)]
    pub signing_key: PathBuf,
    /// Inline hex-encoded SEC1 point or SPKI PEM public key that signed the
    /// receipt, when it differs from `--signing-key`. Never probes the filesystem.
    #[arg(long, conflicts_with = "receipt_key_file")]
    pub receipt_key: Option<String>,
    /// Path to a file containing the hex-encoded or PEM public key that signed
    /// the receipt, when it differs from `--signing-key`.
    #[arg(long, conflicts_with = "receipt_key")]
    pub receipt_key_file: Option<PathBuf>,
}

#[derive(clap::Args, Debug)]
pub struct VerifyAttestationCommand {
    /// JSON file containing the DSSE envelope.
    #[arg(long)]
    pub attestation: PathBuf,
    /// Inline ECDSA P-384 verification key (194-hex SEC1 point or SPKI PEM).
    /// Never probes the filesystem.
    #[arg(
        long,
        conflicts_with = "key_file",
        required_unless_present = "key_file"
    )]
    pub key: Option<String>,
    /// Path to a file containing the hex or SPKI PEM verification key.
    #[arg(long, conflicts_with = "key", required_unless_present = "key")]
    pub key_file: Option<PathBuf>,
    /// Show per-check diagnostics, reason codes, and remediation guidance
    /// (human format).
    #[arg(long, default_value_t = false)]
    pub explain: bool,
}

#[derive(clap::Args, Debug)]
pub struct KeygenCommand {
    /// Output path for the PKCS#8 PEM private key.
    #[arg(long)]
    pub out_private: PathBuf,
    /// Output path for the SPKI PEM public key.
    #[arg(long)]
    pub out_public: PathBuf,
    /// Encrypt `--out-private` as PBES2 PKCS#8 PEM using the passphrase from this file.
    #[arg(long)]
    pub encrypt_passphrase_file: Option<PathBuf>,
    /// Finish interrupted transaction or orphan-fence cleanup without rotating keys.
    #[arg(long, default_value_t = false)]
    pub recover_only: bool,
}

#[derive(clap::Args, Debug)]
pub struct MultimodalCommand {
    /// Authority-bearing system prompt included in the fusion audit.
    #[arg(long)]
    pub system: Option<String>,
    /// User-provided text channel.
    #[arg(long)]
    pub text: Option<String>,
    /// Text derived from a vision channel (untrusted provenance).
    #[arg(long)]
    pub vision: Option<String>,
    /// Text derived from an audio channel (untrusted provenance).
    #[arg(long)]
    pub audio: Option<String>,
    /// Text derived from a video channel (untrusted provenance).
    #[arg(long)]
    pub video: Option<String>,
    /// Source-code text channel.
    #[arg(long)]
    pub code: Option<String>,
    /// Text derived from a document channel (retrieval provenance).
    #[arg(long)]
    pub document: Option<String>,
    /// Exit non-zero when the fusion verdict reaches this level.
    #[arg(long, value_enum, default_value = "deny")]
    pub fail_on: FailOn,
}

#[derive(clap::Args, Debug)]
pub struct SentinelCommand {
    /// Input file to read ("-" reads stdin; piped stdin is used when
    /// neither --input nor --text is given).
    #[arg(long)]
    pub input: Option<PathBuf>,
    /// Literal text to classify. Mutually exclusive with --input.
    #[arg(long)]
    pub text: Option<String>,
    /// Emit the composite Sigil⊕Sentinel assessment instead of the
    /// sentinel score alone.
    #[arg(long)]
    pub compose: bool,
    /// Verdict level that exits non-zero: `deny` (default) exits 2 on
    /// Deny, `flag` also exits 1 on Flag, `never` always exits 0. Gates
    /// the composite's final verdict, so it requires --compose.
    #[arg(long, value_enum, default_value = "deny", requires = "compose")]
    pub fail_on: FailOn,
}
