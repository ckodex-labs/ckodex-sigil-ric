//! Offline verification of session receipts.
//!
//! Hard failures (bad body, algorithm/key-id mismatch, unknown key, bad
//! signature, changed bytes, wrong binding, revoked/invalid-window key,
//! expired trust) always reject. Trust-state and freshness rejections are
//! always reported in `reasons` without being suppressed by other failures.

use crate::receipt::{AttemptOutcome, SignedSessionReceipt};
use crate::sign::signing_message;
use crate::trust::{Freshness, KeyValidity, RevocationStatus, TrustSnapshot, TrustedKey};
use crate::validate::{SessionReceiptError, validate_body};
use sigil_core::signing::{
    ReceiptSignature, sha384_hex, verify_receipt_signature_inline_returning_key_id,
};

/// What the caller expects the receipt to be about. `None` skips a field.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ExpectedBinding {
    pub tenant_id: Option<String>,
    pub session_id: Option<String>,
    pub turn_id: Option<String>,
    pub attempt_id: Option<String>,
}

/// Overall outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    Accept,
    Reject,
}

/// Structured machine-readable rejection code + human detail.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct RejectionDetail {
    pub code: &'static str,
    pub detail: String,
}

/// One reason for rejection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidBody(SessionReceiptError),
    UnknownKey,
    SignatureInvalid,
    ArtifactMismatch,
    BindingMismatch(&'static str),
    KeyRevoked,
    KeyNotYetValid,
    KeyExpired,
    TrustExpired,
    /// Revocation status (`Unknown`) or snapshot freshness (`Stale` / `NotYetValid`).
    TrustNotCurrent,
    TrustRollback,
    AlgorithmMismatch,
    KeyIdMismatch,
}

impl Rejection {
    /// Stable machine-readable code.
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::InvalidBody(_) => "invalid_body",
            Self::UnknownKey => "unknown_key",
            Self::SignatureInvalid => "signature_invalid",
            Self::ArtifactMismatch => "artifact_mismatch",
            Self::BindingMismatch(_) => "binding_mismatch",
            Self::KeyRevoked => "key_revoked",
            Self::KeyNotYetValid => "key_not_yet_valid",
            Self::KeyExpired => "key_expired",
            Self::TrustExpired => "trust_expired",
            Self::TrustNotCurrent => "trust_not_current",
            Self::TrustRollback => "trust_rollback",
            Self::AlgorithmMismatch => "algorithm_mismatch",
            Self::KeyIdMismatch => "key_id_mismatch",
        }
    }

    /// Structured code and detail for diagnostics and transport mapping.
    #[must_use]
    pub fn to_detail(&self) -> RejectionDetail {
        let detail = match self {
            Self::InvalidBody(error) => error.to_string(),
            Self::UnknownKey => "signing key is not in the trust snapshot".to_string(),
            Self::SignatureInvalid => "receipt signature did not verify".to_string(),
            Self::ArtifactMismatch => "artifact digest does not match receipt".to_string(),
            Self::BindingMismatch(field) => (*field).to_string(),
            Self::KeyRevoked => "signing key is revoked in trust snapshot".to_string(),
            Self::KeyNotYetValid => "signing key is not yet valid at evaluation time".to_string(),
            Self::KeyExpired => "signing key is expired at evaluation time".to_string(),
            Self::TrustExpired => "trust snapshot has expired".to_string(),
            Self::TrustNotCurrent => {
                "trust snapshot or key revocation status is not current and good".to_string()
            }
            Self::TrustRollback => {
                "trust snapshot version is below the rollback high-water mark".to_string()
            }
            Self::AlgorithmMismatch => {
                "signature algorithm does not match receipt body or trusted key".to_string()
            }
            Self::KeyIdMismatch => {
                "key_id or spki_key_id does not match receipt signature or trusted key".to_string()
            }
        };
        RejectionDetail {
            code: self.code(),
            detail,
        }
    }
}

/// Everything the verifier found, with each dimension reported separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    pub receipt_digest: Option<String>,
    pub key_id: String,
    pub spki_key_id: String,
    pub trust_snapshot_id: String,
    pub trust_snapshot_version: u64,
    pub signature_valid: bool,
    pub artifact_matches: bool,
    pub binding_mismatches: Vec<&'static str>,
    /// `None` when the key is not in the snapshot.
    pub revocation: Option<RevocationStatus>,
    pub freshness: Freshness,
    pub disposition: Disposition,
    pub reasons: Vec<Rejection>,
}

/// Decide a receipt that passed every hard check, from the trust state alone.
///
/// Fail-closed: only a key known to be good in a current snapshot accepts.
#[must_use]
pub fn trust_disposition(revocation: RevocationStatus, freshness: Freshness) -> Disposition {
    match (revocation, freshness) {
        (RevocationStatus::Good, Freshness::Current) => Disposition::Accept,
        _ => Disposition::Reject,
    }
}

/// Verify `receipt` against the retained `artifact` bytes, the expected
/// binding and a separately provisioned `snapshot`, evaluated at `now_unix`.
#[must_use]
pub fn verify_session_receipt(
    receipt: &SignedSessionReceipt,
    artifact: &[u8],
    expected: &ExpectedBinding,
    snapshot: &TrustSnapshot,
    now_unix: u64,
) -> VerificationReport {
    let mut reasons = Vec::new();
    if let Err(error) = validate_body(&receipt.body) {
        reasons.push(Rejection::InvalidBody(error));
    }
    let message = signing_message(&receipt.body).ok();
    let key = snapshot.key(&receipt.signature.key_id);
    check_key_bindings(&mut reasons, receipt, key);
    let signature_valid = signature_holds(message.as_deref(), &receipt.signature, key);
    match key {
        None => reasons.push(Rejection::UnknownKey),
        Some(_) if !signature_valid => reasons.push(Rejection::SignatureInvalid),
        Some(_) => {}
    }
    let artifact_matches = sha384_hex(artifact) == receipt.body.artifact_digest;
    if !artifact_matches {
        reasons.push(Rejection::ArtifactMismatch);
    }
    let binding_mismatches = binding_mismatches(&receipt.body.attempt, expected);
    reasons.extend(
        binding_mismatches
            .iter()
            .map(|f| Rejection::BindingMismatch(f)),
    );
    let freshness = snapshot.freshness(now_unix);
    apply_trust_state(&mut reasons, key, freshness, now_unix);
    build_report(
        receipt,
        snapshot,
        message,
        signature_valid,
        artifact_matches,
        binding_mismatches,
        key.map(|k| k.revocation),
        freshness,
        reasons,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_report(
    receipt: &SignedSessionReceipt,
    snapshot: &TrustSnapshot,
    message: Option<Vec<u8>>,
    signature_valid: bool,
    artifact_matches: bool,
    binding_mismatches: Vec<&'static str>,
    revocation: Option<RevocationStatus>,
    freshness: Freshness,
    reasons: Vec<Rejection>,
) -> VerificationReport {
    build_report_parts(
        message.map(|bytes| sha384_hex(&bytes)),
        receipt.signature.key_id.clone(),
        receipt.body.spki_key_id.clone(),
        snapshot,
        signature_valid,
        artifact_matches,
        binding_mismatches,
        revocation,
        freshness,
        reasons,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_report_parts(
    receipt_digest: Option<String>,
    key_id: String,
    spki_key_id: String,
    snapshot: &TrustSnapshot,
    signature_valid: bool,
    artifact_matches: bool,
    binding_mismatches: Vec<&'static str>,
    revocation: Option<RevocationStatus>,
    freshness: Freshness,
    reasons: Vec<Rejection>,
) -> VerificationReport {
    let disposition = if reasons.is_empty() {
        Disposition::Accept
    } else {
        Disposition::Reject
    };
    VerificationReport {
        receipt_digest,
        key_id,
        spki_key_id,
        trust_snapshot_id: snapshot.snapshot_id.clone(),
        trust_snapshot_version: snapshot.version,
        signature_valid,
        artifact_matches,
        binding_mismatches,
        revocation,
        freshness,
        disposition,
        reasons,
    }
}

fn check_key_bindings(
    reasons: &mut Vec<Rejection>,
    receipt: &SignedSessionReceipt,
    key: Option<&TrustedKey>,
) {
    let alg_matches = receipt.body.signature_algorithm == receipt.signature.algorithm
        && key.is_none_or(|trusted| receipt.body.signature_algorithm == trusted.algorithm);
    if !alg_matches {
        reasons.push(Rejection::AlgorithmMismatch);
    }
    let key_id_matches = receipt.body.key_id == receipt.signature.key_id
        && key.is_none_or(|trusted| {
            receipt.body.key_id == trusted.key_id && receipt.body.spki_key_id == trusted.spki_key_id
        });
    if !key_id_matches {
        reasons.push(Rejection::KeyIdMismatch);
    }
}

fn signature_holds(
    message: Option<&[u8]>,
    signature: &ReceiptSignature,
    key: Option<&TrustedKey>,
) -> bool {
    let (Some(message), Some(key)) = (message, key) else {
        return false;
    };
    verify_receipt_signature_inline_returning_key_id(message, signature, &key.public_key)
        .is_ok_and(|verified_id| verified_id == key.key_id)
}

pub(crate) fn binding_mismatches(
    attempt: &AttemptOutcome,
    expected: &ExpectedBinding,
) -> Vec<&'static str> {
    let checks = [
        ("tenant_id", &expected.tenant_id, &attempt.tenant_id),
        ("session_id", &expected.session_id, &attempt.session_id),
        ("turn_id", &expected.turn_id, &attempt.turn_id),
        ("attempt_id", &expected.attempt_id, &attempt.attempt_id),
    ];
    checks
        .into_iter()
        .filter(|(_, want, have)| want.as_ref().is_some_and(|want| want != *have))
        .map(|(field, _, _)| field)
        .collect()
}

pub(crate) fn apply_trust_state(
    reasons: &mut Vec<Rejection>,
    key: Option<&TrustedKey>,
    freshness: Freshness,
    now_unix: u64,
) {
    match freshness {
        Freshness::Expired => reasons.push(Rejection::TrustExpired),
        Freshness::Stale | Freshness::NotYetValid => reasons.push(Rejection::TrustNotCurrent),
        Freshness::Current => {}
    }
    let Some(trusted) = key else {
        return;
    };
    match trusted.revocation {
        RevocationStatus::Revoked => reasons.push(Rejection::KeyRevoked),
        RevocationStatus::Unknown if !reasons.contains(&Rejection::TrustNotCurrent) => {
            reasons.push(Rejection::TrustNotCurrent);
        }
        RevocationStatus::Unknown | RevocationStatus::Good => {}
    }
    match trusted.validity_at(now_unix) {
        KeyValidity::NotYetValid => reasons.push(Rejection::KeyNotYetValid),
        KeyValidity::Expired => reasons.push(Rejection::KeyExpired),
        KeyValidity::Valid => {}
    }
}
