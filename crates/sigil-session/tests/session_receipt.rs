//! Session receipt issue and offline verification, end to end in-process.
//!
//! These tests pin the evidence contract the session gateway relies on: a
//! changed byte or a swapped receipt is rejected, signatures stay in their own
//! domain, unsupported evidence claims are refused at issue time, and trust
//! state is reported rather than assumed.

use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner, receipt_message, sha384_hex};
use sigil_session::{
    ArtifactRole, AttemptOutcome, Disposition, EvidenceBasis, ExpectedBinding, Freshness,
    ParentKind, ParentRef, Rejection, RevocationStatus, SESSION_SIGNING_DOMAIN,
    SessionReceiptError, SignedSessionReceipt, TerminalStatus, TrustError, TrustSnapshot,
    TrustedKey, issue_session_receipt, signing_message, verify_session_receipt,
};

const ISSUED_AT: u64 = 1_000;
const NOW: u64 = 1_500;
const MAX_AGE: u64 = 3_600;

fn signer(seed: u8) -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("valid scalar")
}

fn trusted(signer: &EcdsaP384Signer, revocation: RevocationStatus) -> TrustedKey {
    TrustedKey {
        key_id: signer.key_id(),
        public_key: signer.public_key_pem().expect("pem"),
        revocation,
    }
}

fn snapshot(keys: Vec<TrustedKey>) -> TrustSnapshot {
    TrustSnapshot {
        snapshot_id: "snap-1".into(),
        issued_at_unix: ISSUED_AT,
        max_age_secs: MAX_AGE,
        keys,
    }
}

fn outcome(attempt_id: &str) -> AttemptOutcome {
    AttemptOutcome {
        tenant_id: "tenant-a".into(),
        session_id: "session-1".into(),
        turn_id: "turn-1".into(),
        attempt_id: attempt_id.into(),
        artifact_role: ArtifactRole::Original,
        effective_input_digest: sha384_hex(b"effective input after compaction"),
        model_id: "stub-model@1".into(),
        runtime_id: "stub-runtime@1".into(),
        terminal_status: TerminalStatus::Completed,
        parent: None,
        representation_receipt_digest: None,
        evidence_basis: EvidenceBasis {
            gateway_observed: true,
            ..EvidenceBasis::default()
        },
    }
}

fn expect_attempt(attempt_id: &str) -> ExpectedBinding {
    ExpectedBinding {
        tenant_id: Some("tenant-a".into()),
        session_id: Some("session-1".into()),
        turn_id: Some("turn-1".into()),
        attempt_id: Some(attempt_id.into()),
    }
}

fn issue(outcome: AttemptOutcome, artifact: &[u8], key: &EcdsaP384Signer) -> SignedSessionReceipt {
    issue_session_receipt(outcome, artifact, ISSUED_AT, key).expect("issued")
}

#[test]
fn test_verify_issued_receipt_accepts_with_good_current_trust() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"model output", &key);
    let report = verify_session_receipt(
        &receipt,
        b"model output",
        &expect_attempt("attempt-1"),
        &snapshot(vec![trusted(&key, RevocationStatus::Good)]),
        NOW,
    );
    assert_eq!(
        report.disposition,
        Disposition::Accept,
        "{:?}",
        report.reasons
    );
    assert!(report.signature_valid && report.artifact_matches);
    assert_eq!(report.revocation, Some(RevocationStatus::Good));
    assert_eq!(report.freshness, Freshness::Current);
    assert_eq!(
        report.receipt_digest,
        Some(receipt.digest().expect("digest"))
    );
}

#[test]
fn test_verify_changed_artifact_byte_rejects() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"model output", &key);
    let report = verify_session_receipt(
        &receipt,
        b"model outpuT",
        &expect_attempt("attempt-1"),
        &snapshot(vec![trusted(&key, RevocationStatus::Good)]),
        NOW,
    );
    assert_eq!(report.disposition, Disposition::Reject);
    assert!(report.signature_valid, "the receipt itself is intact");
    assert_eq!(report.reasons, vec![Rejection::ArtifactMismatch]);
}

#[test]
fn test_verify_swapped_receipt_rejects() {
    let key = signer(7);
    let trust = snapshot(vec![trusted(&key, RevocationStatus::Good)]);
    let _first = issue(outcome("attempt-1"), b"first output", &key);
    let second = issue(outcome("attempt-2"), b"second output", &key);
    // The verifier holds attempt-1's bytes but was handed attempt-2's receipt.
    let report = verify_session_receipt(
        &second,
        b"first output",
        &expect_attempt("attempt-1"),
        &trust,
        NOW,
    );
    assert_eq!(report.disposition, Disposition::Reject);
    assert!(report.reasons.contains(&Rejection::ArtifactMismatch));
    assert_eq!(report.binding_mismatches, vec!["attempt_id"]);
}

#[test]
fn test_verify_body_edited_after_signing_rejects() {
    let key = signer(7);
    let mut receipt = issue(outcome("attempt-1"), b"partial", &key);
    receipt.body.attempt.terminal_status = TerminalStatus::Interrupted;
    let report = verify_session_receipt(
        &receipt,
        b"partial",
        &ExpectedBinding::default(),
        &snapshot(vec![trusted(&key, RevocationStatus::Good)]),
        NOW,
    );
    assert_eq!(report.reasons, vec![Rejection::SignatureInvalid]);
}

#[test]
fn test_verify_key_absent_from_snapshot_rejects_even_if_receipt_names_it() {
    let issuer = signer(7);
    let other = signer(9);
    let receipt = issue(outcome("attempt-1"), b"bytes", &issuer);
    let report = verify_session_receipt(
        &receipt,
        b"bytes",
        &ExpectedBinding::default(),
        &snapshot(vec![trusted(&other, RevocationStatus::Good)]),
        NOW,
    );
    assert_eq!(report.reasons, vec![Rejection::UnknownKey]);
    assert_eq!(report.revocation, None);
}

#[test]
fn test_verify_revoked_key_rejects() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"bytes", &key);
    let report = verify_session_receipt(
        &receipt,
        b"bytes",
        &ExpectedBinding::default(),
        &snapshot(vec![trusted(&key, RevocationStatus::Revoked)]),
        NOW,
    );
    assert_eq!(report.reasons, vec![Rejection::KeyRevoked]);
}

#[test]
fn test_verify_reports_stale_snapshot_and_unknown_revocation_explicitly() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"bytes", &key);
    let stale = verify_session_receipt(
        &receipt,
        b"bytes",
        &ExpectedBinding::default(),
        &snapshot(vec![trusted(&key, RevocationStatus::Good)]),
        ISSUED_AT + MAX_AGE + 1,
    );
    assert_eq!(stale.freshness, Freshness::Stale);
    assert_eq!(stale.reasons, vec![Rejection::TrustNotCurrent]);
    let unknown = verify_session_receipt(
        &receipt,
        b"bytes",
        &ExpectedBinding::default(),
        &snapshot(vec![trusted(&key, RevocationStatus::Unknown)]),
        NOW,
    );
    assert_eq!(unknown.revocation, Some(RevocationStatus::Unknown));
    assert_eq!(unknown.reasons, vec![Rejection::TrustNotCurrent]);
}

#[test]
fn test_representation_receipt_signature_never_verifies_as_session_receipt() {
    let key = signer(7);
    let mut receipt = issue(outcome("attempt-1"), b"bytes", &key);
    let digest = sha384_hex(b"bytes");
    let foreign = receipt_message(&digest, &digest, "sha384", "nfc", "cl100k_base", 3);
    receipt.signature.signature = sigil_core::signing::hex_digest(&key.sign(&foreign));
    let report = verify_session_receipt(
        &receipt,
        b"bytes",
        &ExpectedBinding::default(),
        &snapshot(vec![trusted(&key, RevocationStatus::Good)]),
        NOW,
    );
    assert_eq!(report.reasons, vec![Rejection::SignatureInvalid]);
    let message = signing_message(&receipt.body).expect("message");
    assert!(message.starts_with(format!("{SESSION_SIGNING_DOMAIN}\n").as_bytes()));
}

#[test]
fn test_issue_refuses_evidence_claims_without_a_verifier() {
    let key = signer(7);
    let mut claim = outcome("attempt-1");
    claim.evidence_basis.provider_signature_verified = true;
    assert_eq!(
        issue_session_receipt(claim, b"bytes", ISSUED_AT, &key),
        Err(SessionReceiptError::UnsupportedEvidenceBasis(
            "provider_signature_verified"
        ))
    );
    let mut silent = outcome("attempt-1");
    silent.evidence_basis.gateway_observed = false;
    assert_eq!(
        issue_session_receipt(silent, b"bytes", ISSUED_AT, &key),
        Err(SessionReceiptError::MissingEvidenceBasis)
    );
}

#[test]
fn test_derivative_links_to_original_artifact_and_needs_that_link() {
    let key = signer(7);
    let original = issue(outcome("attempt-1"), b"original", &key);
    let mut derived = outcome("attempt-1");
    derived.artifact_role = ArtifactRole::Derivative;
    assert!(matches!(
        issue_session_receipt(derived.clone(), b"thumbnail", ISSUED_AT, &key),
        Err(SessionReceiptError::Lineage(_))
    ));
    derived.parent = Some(ParentRef {
        kind: ParentKind::Artifact,
        digest: original.body.artifact_digest.clone(),
    });
    let receipt = issue(derived, b"thumbnail", &key);
    assert_ne!(receipt.body.artifact_digest, original.body.artifact_digest);
}

#[test]
fn test_replacement_attempt_keeps_session_and_links_interrupted_attempt() {
    let key = signer(7);
    let trust = snapshot(vec![trusted(&key, RevocationStatus::Good)]);
    let mut interrupted = outcome("attempt-1");
    interrupted.terminal_status = TerminalStatus::Interrupted;
    let partial = issue(interrupted, b"partial out", &key);
    let mut replacement = outcome("attempt-2");
    replacement.parent = Some(ParentRef {
        kind: ParentKind::Receipt,
        digest: partial.digest().expect("digest"),
    });
    let receipt = issue(replacement, b"full output", &key);
    let report = verify_session_receipt(
        &receipt,
        b"full output",
        &expect_attempt("attempt-2"),
        &trust,
        NOW,
    );
    assert_eq!(
        report.disposition,
        Disposition::Accept,
        "{:?}",
        report.reasons
    );
    assert_eq!(
        receipt.body.attempt.session_id,
        partial.body.attempt.session_id
    );
    assert_ne!(
        receipt.body.attempt.attempt_id,
        partial.body.attempt.attempt_id
    );
}

#[test]
fn test_receipt_json_round_trips_and_refuses_unknown_fields() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"bytes", &key);
    let json = receipt.to_json().expect("json");
    assert_eq!(SignedSessionReceipt::from_json(&json), Ok(receipt));
    let mut value: serde_json::Value = serde_json::from_slice(&json).expect("value");
    value["body"]["unsigned_note"] = serde_json::json!("not covered by the signature");
    let tampered = serde_json::to_vec(&value).expect("bytes");
    assert_eq!(
        SignedSessionReceipt::from_json(&tampered),
        Err(SessionReceiptError::Encoding)
    );
}

#[test]
fn test_trust_snapshot_refuses_key_id_that_does_not_match_key() {
    let good = signer(7);
    let other = signer(9);
    let mut entry = trusted(&good, RevocationStatus::Good);
    entry.key_id = other.key_id();
    let json = serde_json::to_vec(&snapshot(vec![entry])).expect("json");
    assert_eq!(
        TrustSnapshot::from_json(&json),
        Err(TrustError::KeyIdMismatch(other.key_id()))
    );
}
