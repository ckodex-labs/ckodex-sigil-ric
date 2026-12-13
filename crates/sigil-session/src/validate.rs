//! Shared validation for session receipts. Issuers and verifiers both call
//! [`validate_outcome`]; transport adapters only map errors.

use crate::jcs::CanonicalError;
use crate::receipt::{
    ArtifactRole, AttemptOutcome, DIGEST_ALGORITHM, EvidenceClaim, EvidenceKind, ParentKind,
    SESSION_RECEIPT_VERSION, SESSION_SIGNING_DOMAIN, SessionReceiptBody,
};

/// Upper bound for tenant, session, turn and attempt identifiers.
pub const MAX_ID_LEN: usize = 128;
/// Upper bound for model, runtime, verifier, and caller identity strings.
pub const MAX_IDENTITY_LEN: usize = 256;
/// Upper bound for the number of evidence claims in one attempt outcome.
pub const MAX_EVIDENCE_CLAIMS: usize = 32;
/// Length of a lowercase SHA-384 hex digest.
const SHA384_HEX_LEN: usize = 96;
/// Length of a lowercase SHA-256 hex digest (used for `spki_key_id`).
const SHA256_HEX_LEN: usize = 64;

/// Why a receipt cannot be issued or does not hold together.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SessionReceiptError {
    #[error("{field}: {reason}")]
    InvalidField {
        field: &'static str,
        reason: &'static str,
    },
    #[error("{0} is claimed but this build has no verifier for it")]
    UnsupportedEvidenceBasis(&'static str),
    #[error("no evidence basis is claimed")]
    MissingEvidenceBasis,
    #[error("lineage: {0}")]
    Lineage(&'static str),
    #[error("canonical encoding: {0}")]
    Canonical(#[from] CanonicalError),
    #[error("receipt encoding failed")]
    Encoding,
}

type Result<T> = std::result::Result<T, SessionReceiptError>;

/// Check an attempt outcome before it is signed or after it is read back.
///
/// # Errors
/// Returns the first rule the outcome breaks.
pub fn validate_outcome(outcome: &AttemptOutcome) -> Result<()> {
    check_id("tenant_id", &outcome.tenant_id)?;
    check_id("session_id", &outcome.session_id)?;
    check_id("turn_id", &outcome.turn_id)?;
    check_id("attempt_id", &outcome.attempt_id)?;
    check_digest("effective_input_digest", &outcome.effective_input_digest)?;
    check_identity("model_id", &outcome.model_id)?;
    check_identity("runtime_id", &outcome.runtime_id)?;
    if let Some(parent) = &outcome.parent {
        check_digest("parent.digest", &parent.digest)?;
    }
    if let Some(digest) = &outcome.representation_receipt_digest {
        check_digest("representation_receipt_digest", digest)?;
    }
    check_lineage(outcome)?;
    check_evidence_claims(&outcome.evidence_claims)
}

/// Check the fixed header fields, key bindings, and the outcome of a body.
///
/// # Errors
/// Returns the first rule the body breaks.
pub fn validate_body(body: &SessionReceiptBody) -> Result<()> {
    if body.receipt_version != SESSION_RECEIPT_VERSION {
        return Err(invalid("receipt_version", "unsupported version"));
    }
    if body.signing_domain != SESSION_SIGNING_DOMAIN {
        return Err(invalid("signing_domain", "not the session receipt domain"));
    }
    if body.digest_algorithm != DIGEST_ALGORITHM {
        return Err(invalid("digest_algorithm", "must be sha384"));
    }
    check_identity("signature_algorithm", &body.signature_algorithm)?;
    check_id("key_id", &body.key_id)?;
    check_sha256_hex("spki_key_id", &body.spki_key_id)?;
    if let Some(caller) = &body.caller_identity {
        check_identity("caller_identity", caller)?;
    }
    check_digest("artifact_digest", &body.artifact_digest)?;
    validate_outcome(&body.attempt)
}

fn invalid(field: &'static str, reason: &'static str) -> SessionReceiptError {
    SessionReceiptError::InvalidField { field, reason }
}

fn check_id(field: &'static str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_ID_LEN {
        return Err(invalid(field, "length must be 1..=128 bytes"));
    }
    let allowed =
        |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':');
    if !value.bytes().all(allowed) {
        return Err(invalid(field, "allowed characters are A-Z a-z 0-9 - _ . :"));
    }
    Ok(())
}

fn check_identity(field: &'static str, value: &str) -> Result<()> {
    if value.is_empty() || value.len() > MAX_IDENTITY_LEN {
        return Err(invalid(field, "length must be 1..=256 bytes"));
    }
    if !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(invalid(field, "printable ASCII without spaces only"));
    }
    Ok(())
}

fn check_lower_hex(
    field: &'static str,
    value: &str,
    len: usize,
    reason: &'static str,
) -> Result<()> {
    let lower_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
    if value.len() != len || !value.bytes().all(lower_hex) {
        return Err(invalid(field, reason));
    }
    Ok(())
}

fn check_digest(field: &'static str, value: &str) -> Result<()> {
    check_lower_hex(
        field,
        value,
        SHA384_HEX_LEN,
        "must be 96 lowercase hex characters (SHA-384)",
    )
}

fn check_sha256_hex(field: &'static str, value: &str) -> Result<()> {
    check_lower_hex(
        field,
        value,
        SHA256_HEX_LEN,
        "must be 64 lowercase hex characters (SHA-256)",
    )
}

fn check_lineage(outcome: &AttemptOutcome) -> Result<()> {
    let parent_kind = outcome.parent.as_ref().map(|parent| parent.kind);
    match (outcome.artifact_role, parent_kind) {
        (ArtifactRole::Derivative, Some(ParentKind::Artifact)) => Ok(()),
        (ArtifactRole::Derivative, _) => Err(SessionReceiptError::Lineage(
            "a derivative must name its original artifact as parent",
        )),
        (ArtifactRole::Original, Some(ParentKind::Artifact)) => Err(SessionReceiptError::Lineage(
            "an original artifact cannot have a parent artifact",
        )),
        (ArtifactRole::Original, _) => Ok(()),
    }
}

/// This slice can only stand behind what the gateway observed. Provider
/// signatures, runtime attestation and watermark detection have no verifier
/// yet, so claiming them is refused rather than signed on trust.
fn check_evidence_claims(claims: &[EvidenceClaim]) -> Result<()> {
    if claims.is_empty() {
        return Err(SessionReceiptError::MissingEvidenceBasis);
    }
    if claims.len() > MAX_EVIDENCE_CLAIMS {
        return Err(invalid("evidence_claims", "at most 32 claims allowed"));
    }
    for claim in claims {
        if claim.kind != EvidenceKind::GatewayObserved {
            return Err(SessionReceiptError::UnsupportedEvidenceBasis(
                claim.kind.as_str(),
            ));
        }
        check_identity("evidence_claims.verifier_id", &claim.verifier_id)?;
        if let Some(digest) = &claim.result_digest {
            check_digest("evidence_claims.result_digest", digest)?;
        }
    }
    Ok(())
}
