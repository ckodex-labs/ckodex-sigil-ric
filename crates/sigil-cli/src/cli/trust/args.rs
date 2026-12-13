use serde::Serialize;
use sigil_session::{RejectionDetail, RevocationStatus, TrustSnapshot};
use std::path::PathBuf;

#[derive(clap::Args, Debug)]
pub struct TrustCommand {
    #[command(subcommand)]
    pub action: TrustSubcommand,
}

#[derive(clap::Subcommand, Debug)]
pub enum TrustSubcommand {
    /// Initialize a new unsigned TrustSnapshot JSON file.
    Init(TrustInitCommand),
    /// Add a P-384 public key to an existing TrustSnapshot (auto-computing key_id and spki_key_id).
    AddKey(TrustAddKeyCommand),
    /// Mark a key as revoked in a TrustSnapshot and bump its version.
    Revoke(TrustRevokeCommand),
    /// Sign a TrustSnapshot into a DSSE SignedTrustSnapshot (supports repeated --signing-key).
    Sign(TrustSignCommand),
    /// Inspect an unsigned TrustSnapshot or DSSE SignedTrustSnapshot.
    Inspect(TrustInspectCommand),
    /// Verify a DSSE SignedTrustSnapshot against a TrustRootPolicy, freshness, and optional HWM.
    Verify(TrustVerifyCommand),
}

#[derive(clap::Args, Debug)]
pub struct TrustInitCommand {
    /// Snapshot identifier.
    #[arg(long)]
    pub id: String,
    /// Output TrustSnapshot JSON path.
    #[arg(long)]
    pub out: PathBuf,
    /// Initial monotonic snapshot version.
    #[arg(long, default_value_t = 1)]
    pub version: u64,
    /// Snapshot issue timestamp (Unix seconds, defaults to now).
    #[arg(long)]
    pub issued_at: Option<u64>,
    /// Maximum snapshot age in seconds before staleness.
    #[arg(long, default_value_t = 3600)]
    pub max_age: u64,
    /// Signed snapshot expiry timestamp (Unix seconds).
    #[arg(long)]
    pub expires: Option<u64>,
}

#[derive(clap::Args, Debug)]
pub struct TrustAddKeyCommand {
    /// Path to an existing TrustSnapshot JSON file (updated in place).
    #[arg(long)]
    pub snapshot: PathBuf,
    /// Path to a P-384 public key file (SPKI PEM or 194-hex SEC1 point).
    #[arg(long)]
    pub key_file: PathBuf,
    /// Inclusive validity start timestamp (Unix seconds, defaults to snapshot issued_at_unix).
    #[arg(long)]
    pub valid_from: Option<u64>,
    /// Optional inclusive validity end timestamp (Unix seconds).
    #[arg(long)]
    pub valid_until: Option<u64>,
}

#[derive(clap::Args, Debug)]
pub struct TrustRevokeCommand {
    /// Path to an existing TrustSnapshot JSON file (updated in place).
    #[arg(long)]
    pub snapshot: PathBuf,
    /// Key identifier (`key_id` or `spki_key_id`) to mark revoked.
    #[arg(long)]
    pub key_id: String,
    /// Revocation timestamp (Unix seconds, defaults to now).
    #[arg(long)]
    pub revoked_at: Option<u64>,
}

#[derive(clap::Args, Debug)]
pub struct TrustSignCommand {
    /// Path to an unsigned TrustSnapshot JSON file.
    #[arg(long)]
    pub snapshot: PathBuf,
    /// PKCS#8 PEM root signing key (repeatable for k-of-n signing).
    #[arg(long = "signing-key", required = true)]
    pub signing_key: Vec<PathBuf>,
    /// Output path for the SignedTrustSnapshot DSSE JSON envelope.
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(clap::Args, Debug)]
pub struct TrustInspectCommand {
    /// Path to an unsigned TrustSnapshot or SignedTrustSnapshot JSON file.
    #[arg(long)]
    pub file: PathBuf,
}

#[derive(clap::Args, Debug)]
pub struct TrustVerifyCommand {
    /// Path to a SignedTrustSnapshot DSSE JSON file.
    #[arg(long)]
    pub file: PathBuf,
    /// Path to a TrustRootPolicy JSON file.
    #[arg(long)]
    pub trust_root: PathBuf,
    /// Optional rollback high-water mark JSON file.
    #[arg(long)]
    pub hwm_file: Option<PathBuf>,
    /// Evaluation timestamp override (Unix seconds, defaults to now).
    #[arg(long)]
    pub now_unix: Option<u64>,
    /// Verify a DSSE in-toto envelope instead of a direct receipt (auto-detected if omitted).
    #[arg(long, default_value_t = false)]
    pub dsse: bool,
    /// Print per-check verification details and remediation hints in human output.
    #[arg(long, default_value_t = false)]
    pub explain: bool,
}

#[derive(clap::Args, Debug)]
pub struct VerifySessionReceiptCommand {
    /// Path to a SignedSessionReceipt JSON file.
    #[arg(long)]
    pub receipt: PathBuf,
    /// Path to the retained artifact bytes file.
    #[arg(long)]
    pub artifact: PathBuf,
    /// Path to a TrustSnapshot (or SignedTrustSnapshot when --trust-root is given).
    #[arg(long)]
    pub trust_snapshot: PathBuf,
    /// Path to a TrustRootPolicy JSON file for DSSE signature verification.
    #[arg(long)]
    pub trust_root: Option<PathBuf>,
    /// Optional rollback high-water mark JSON file.
    #[arg(long)]
    pub hwm_file: Option<PathBuf>,
    /// Expected tenant_id binding.
    #[arg(long)]
    pub tenant: Option<String>,
    /// Expected session_id binding.
    #[arg(long)]
    pub session: Option<String>,
    /// Expected turn_id binding.
    #[arg(long)]
    pub turn: Option<String>,
    /// Expected attempt_id binding.
    #[arg(long)]
    pub attempt: Option<String>,
    /// Evaluation timestamp override (Unix seconds, defaults to now).
    #[arg(long)]
    pub now_unix: Option<u64>,
    /// Verify a DSSE in-toto envelope instead of a direct receipt (auto-detected if omitted).
    #[arg(long, default_value_t = false)]
    pub dsse: bool,
    /// Print per-check verification details and remediation hints in human output.
    #[arg(long, default_value_t = false)]
    pub explain: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrustSnapshotOutcome {
    pub snapshot_id: String,
    pub version: u64,
    pub issued_at_unix: u64,
    pub expires_unix: u64,
    pub max_age_secs: u64,
    pub keys_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spki_key_id: Option<String>,
    pub path: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrustSignOutcome {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub snapshot_id: String,
    pub version: u64,
    pub signatures_count: usize,
    pub signer_key_ids: Vec<String>,
    pub out_path: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrustInspectOutcome {
    pub kind: &'static str,
    #[serde(rename = "payloadType", skip_serializing_if = "Option::is_none")]
    pub payload_type: Option<String>,
    pub signature_key_ids: Vec<String>,
    pub snapshot: TrustSnapshot,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrustVerifyOutcome {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    pub threshold: usize,
    pub signatures_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub freshness: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hwm_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionReceiptVerificationOutcome {
    pub valid: bool,
    pub disposition: &'static str,
    pub receipt_digest: Option<String>,
    pub key_id: String,
    pub spki_key_id: String,
    pub trust_snapshot_id: String,
    pub trust_snapshot_version: u64,
    pub signature_valid: bool,
    pub artifact_matches: bool,
    pub binding_mismatches: Vec<&'static str>,
    pub revocation: Option<RevocationStatus>,
    pub freshness: &'static str,
    pub reasons: Vec<RejectionDetail>,
}
