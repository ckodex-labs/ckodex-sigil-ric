use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

pub use super::args_bench::*;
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

#[derive(clap::Args, Debug)]
pub struct McpCommand {
    /// Identifier of the MCP server being gated.
    #[arg(long)]
    pub server_id: String,
    /// Hash of the request the response claims to answer (auto-derived if omitted in `--tool-name` mode).
    #[arg(long, required_unless_present = "tool_name")]
    pub request_hash: Option<String>,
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
    /// Pre-invocation mode: tool name to inspect before execution (uses `--call-args` or `--arguments`).
    #[arg(long)]
    pub tool_name: Option<String>,
    /// Optional `ToolDefinition` JSON file to pin and validate against during `--tool-name` inspection.
    #[arg(long, requires = "tool_name")]
    pub tool_def: Option<PathBuf>,
    /// JSON arguments file for `--tool-name` pre-invocation inspection ("-" reads stdin).
    #[arg(long, requires = "tool_name", conflicts_with = "arguments")]
    pub call_args: Option<PathBuf>,
    /// Inline JSON arguments string for `--tool-name` pre-invocation inspection.
    #[arg(long, requires = "tool_name", conflicts_with = "call_args")]
    pub arguments: Option<String>,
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

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, clap::ValueEnum)]
pub enum KeyAlgorithmArg {
    #[default]
    #[value(name = "ecdsa-p384")]
    EcdsaP384,
    #[value(name = "ml-dsa-65")]
    MlDsa65,
    #[value(name = "ml-dsa-87")]
    MlDsa87,
}

impl KeyAlgorithmArg {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaP384 => "ecdsa-p384",
            Self::MlDsa65 => "ml-dsa-65",
            Self::MlDsa87 => "ml-dsa-87",
        }
    }
}

#[derive(clap::Args, Debug)]
pub struct KeygenCommand {
    /// Output path for the PKCS#8 PEM private key.
    #[arg(long)]
    pub out_private: PathBuf,
    /// Output path for the SPKI PEM public key.
    #[arg(long)]
    pub out_public: PathBuf,
    /// Signing key algorithm (`ecdsa-p384`, `ml-dsa-65`, or `ml-dsa-87`).
    #[arg(long, value_enum, default_value_t = KeyAlgorithmArg::EcdsaP384)]
    pub algorithm: KeyAlgorithmArg,
    /// Encrypt `--out-private` as PBES2 PKCS#8 PEM using the passphrase from this file.
    #[arg(long)]
    pub encrypt_passphrase_file: Option<PathBuf>,
    /// Use SIGIL's authenticated EtM (`SIGIL AUTHENTICATED PRIVATE KEY`) custody format instead of legacy PBES2.
    #[arg(long, default_value_t = false)]
    pub authenticated_encryption: bool,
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
