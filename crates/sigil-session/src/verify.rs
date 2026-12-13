//! Offline verification of session receipts.
//!
//! Hard failures (bad body, unknown key, bad signature, changed bytes, wrong
//! binding, revoked key) always reject. Only when none of them apply does the
//! trust state (revocation status and snapshot freshness) decide.

use crate::receipt::{AttemptOutcome, SignedSessionReceipt};
use crate::sign::signing_message;
use crate::trust::{Freshness, RevocationStatus, TrustSnapshot, TrustedKey};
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

/// One reason for rejection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidBody(SessionReceiptError),
    UnknownKey,
    SignatureInvalid,
    ArtifactMismatch,
    BindingMismatch(&'static str),
    KeyRevoked,
    /// Revocation status or snapshot freshness did not meet [`trust_disposition`].
    TrustNotCurrent,
}

impl Rejection {
    /// Stable machine-readable code.
    #[must_use]
    pub fn code(&self) -> String {
        match self {
            Self::InvalidBody(error) => format!("invalid_body: {error}"),
            Self::UnknownKey => "unknown_key".to_string(),
            Self::SignatureInvalid => "signature_invalid".to_string(),
            Self::ArtifactMismatch => "artifact_mismatch".to_string(),
            Self::BindingMismatch(field) => format!("binding_mismatch: {field}"),
            Self::KeyRevoked => "key_revoked".to_string(),
            Self::TrustNotCurrent => "trust_not_current".to_string(),
        }
    }
}

/// Everything the verifier found, with each dimension reported separately.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerificationReport {
    pub receipt_digest: Option<String>,
    pub key_id: String,
    pub trust_snapshot_id: String,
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
            .map(|field| Rejection::BindingMismatch(field)),
    );
    let revocation = key.map(|trusted| trusted.revocation);
    let freshness = snapshot.freshness(now_unix);
    apply_trust_state(&mut reasons, revocation, freshness);
    VerificationReport {
        receipt_digest: message.map(|bytes| sha384_hex(&bytes)),
        key_id: receipt.signature.key_id.clone(),
        trust_snapshot_id: snapshot.snapshot_id.clone(),
        signature_valid,
        artifact_matches,
        binding_mismatches,
        revocation,
        freshness,
        disposition: if reasons.is_empty() {
            Disposition::Accept
        } else {
            Disposition::Reject
        },
        reasons,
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

fn binding_mismatches(attempt: &AttemptOutcome, expected: &ExpectedBinding) -> Vec<&'static str> {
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

fn apply_trust_state(
    reasons: &mut Vec<Rejection>,
    revocation: Option<RevocationStatus>,
    freshness: Freshness,
) {
    let Some(revocation) = revocation else {
        return; // unknown key already rejected
    };
    if revocation == RevocationStatus::Revoked {
        reasons.push(Rejection::KeyRevoked);
    } else if reasons.is_empty() && trust_disposition(revocation, freshness) == Disposition::Reject
    {
        reasons.push(Rejection::TrustNotCurrent);
    }
}
