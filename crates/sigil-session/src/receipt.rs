//! Session receipt types (v2).
//!
//! The receipt body is what gets signed. Unknown fields are refused on input,
//! so a receipt file cannot carry content that the signature does not cover.

use serde::{Deserialize, Serialize};
use sigil_core::signing::ReceiptSignature;

/// Receipt format version carried in every body.
pub const SESSION_RECEIPT_VERSION: u32 = 2;
/// Signing domain. Distinct from the representation receipt domain
/// (`sigil-receipt-v2`), so signatures never cross between the two kinds.
pub const SESSION_SIGNING_DOMAIN: &str = "sigil-session-receipt-v2";
/// Digest algorithm for every digest in a version-2 body (RIC section 5).
pub const DIGEST_ALGORITHM: &str = "sha384";

/// How an attempt ended. `Interrupted` and `CompletionUnknown` keep partial
/// output visible instead of folding it into success or failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalStatus {
    Completed,
    Interrupted,
    CompletionUnknown,
    Failed,
    Cancelled,
}

/// Whether the artifact is the attempt's original output or a transformation
/// of another artifact. A derivative gets its own receipt linked to the
/// original.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactRole {
    Original,
    Derivative,
}

/// What a parent digest points at.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ParentKind {
    /// An earlier session receipt (for example, the interrupted attempt a
    /// replacement attempt descends from).
    Receipt,
    /// The original artifact a derivative was produced from.
    Artifact,
}

/// Lineage link by digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ParentRef {
    pub kind: ParentKind,
    /// SHA-384 hex.
    pub digest: String,
}

/// Kind of evidence backing an attempt claim. One kind never stands in for
/// another: a gateway observation never becomes a provider signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceKind {
    /// A provider signature over the output was verified.
    ProviderSignatureVerified,
    /// The gateway observed the bytes on the wire.
    GatewayObserved,
    /// The local runtime produced an attestation for the attempt.
    LocalRuntimeAttested,
    /// The only signal is a watermark (discovery evidence, not provenance).
    WatermarkSignalOnly,
}

impl EvidenceKind {
    /// Stable snake_case identifier for diagnostics and errors.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ProviderSignatureVerified => "provider_signature_verified",
            Self::GatewayObserved => "gateway_observed",
            Self::LocalRuntimeAttested => "local_runtime_attested",
            Self::WatermarkSignalOnly => "watermark_signal_only",
        }
    }
}

/// RATS AR4SI-aligned trustworthiness tier for an evidence claim.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustTier {
    Affirming,
    Warning,
    Contraindicated,
    None,
}

/// One typed evidence claim recorded in the receipt body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceClaim {
    pub kind: EvidenceKind,
    pub verifier_id: String,
    pub result_digest: Option<String>,
    pub tier: TrustTier,
}

/// What the session runtime reports about one attempt. Raw prompts and tool
/// data never appear here; the effective input is bound by digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttemptOutcome {
    pub tenant_id: String,
    pub session_id: String,
    pub turn_id: String,
    pub attempt_id: String,
    pub artifact_role: ArtifactRole,
    /// SHA-384 hex over the effective model input, after compaction and with
    /// tool results included.
    pub effective_input_digest: String,
    pub model_id: String,
    pub runtime_id: String,
    pub terminal_status: TerminalStatus,
    pub parent: Option<ParentRef>,
    /// Digest of the representation-admission receipt, when one exists.
    pub representation_receipt_digest: Option<String>,
    pub evidence_claims: Vec<EvidenceClaim>,
}

/// The signed content (v2). Binds algorithm, key ids, and optional caller
/// identity inside the signed JCS body.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SessionReceiptBody {
    pub receipt_version: u32,
    pub signing_domain: String,
    pub digest_algorithm: String,
    pub signature_algorithm: String,
    pub key_id: String,
    /// Lowercase hex SHA-256 over the SPKI DER bytes of the signing key.
    pub spki_key_id: String,
    pub caller_identity: Option<String>,
    /// SHA-384 hex over the retained artifact bytes.
    pub artifact_digest: String,
    pub issued_at_unix: u64,
    pub attempt: AttemptOutcome,
}

/// A body and the signature over its signing message.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedSessionReceipt {
    pub body: SessionReceiptBody,
    pub signature: ReceiptSignature,
}
