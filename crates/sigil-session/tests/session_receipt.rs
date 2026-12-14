//! Session receipt v2 issue, signed trust snapshots, and offline verification.

use base64ct::{Base64, Encoding as _};
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner, receipt_message, sha384_hex};
use sigil_session::{
    ArtifactRole, AttemptOutcome, Disposition, DsseEnvelope, DsseSignature, EvidenceClaim,
    EvidenceKind, ExpectedBinding, FileHighWaterMarkStore, Freshness, HighWaterMarkStore,
    ParentKind, ParentRef, Rejection, RevocationStatus, RootTrustKey, SESSION_PREDICATE_TYPE_V2,
    SESSION_RECEIPT_VERSION, SESSION_SIGNING_DOMAIN, SessionReceiptError, SignedSessionReceipt,
    SignedTrustSnapshot, TerminalStatus, TrustError, TrustRootPolicy, TrustSnapshot, TrustTier,
    TrustedKey, append_dsse_signature, issue_session_receipt, project_session_receipt_to_dsse,
    signing_message, spki_key_id, spki_key_id_for_signer, verify_dsse_session_receipt,
    verify_session_receipt,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const ISSUED_AT: u64 = 1_000;
const NOW: u64 = 1_500;
const MAX_AGE: u64 = 3_600;
const EXPIRES_AT: u64 = 10_000;

struct TestDir(PathBuf);

impl TestDir {
    fn new() -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sigil-session-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create test dir");
        Self(dir)
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn signer(seed: u8) -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("valid scalar")
}

fn trusted(signer: &EcdsaP384Signer, revocation: RevocationStatus) -> TrustedKey {
    TrustedKey {
        key_id: signer.key_id(),
        spki_key_id: spki_key_id_for_signer(signer).expect("spki"),
        algorithm: signer.algorithm(),
        public_key: signer.public_key_pem().expect("pem"),
        revocation,
        valid_from_unix: 500,
        valid_until_unix: Some(10_000),
        revoked_at_unix: (revocation == RevocationStatus::Revoked).then_some(1_200),
    }
}

fn snapshot(keys: Vec<TrustedKey>) -> TrustSnapshot {
    TrustSnapshot {
        snapshot_id: "snap-1".into(),
        version: 1,
        issued_at_unix: ISSUED_AT,
        expires_unix: EXPIRES_AT,
        max_age_secs: MAX_AGE,
        keys,
    }
}

fn gateway_claim() -> EvidenceClaim {
    EvidenceClaim {
        kind: EvidenceKind::GatewayObserved,
        verifier_id: "gateway-node-1".into(),
        result_digest: None,
        tier: TrustTier::Affirming,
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
        evidence_claims: vec![gateway_claim()],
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
    let spki = spki_key_id_for_signer(key).expect("spki");
    issue_session_receipt(
        outcome,
        artifact,
        ISSUED_AT,
        key,
        &spki,
        Some("spiffe://sigil.local/gateway".into()),
    )
    .expect("issued")
}

#[test]
fn test_verify_issued_receipt_accepts_with_good_current_trust() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"model output", &key);
    assert_eq!(receipt.body.receipt_version, SESSION_RECEIPT_VERSION);
    assert_eq!(receipt.body.signing_domain, SESSION_SIGNING_DOMAIN);
    assert_eq!(
        receipt.body.caller_identity.as_deref(),
        Some("spiffe://sigil.local/gateway")
    );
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
    assert_eq!(
        report.spki_key_id,
        spki_key_id_for_signer(&key).expect("spki")
    );
    assert_eq!(report.trust_snapshot_version, 1);
    assert_eq!(report.freshness, Freshness::Current);
}

#[test]
fn test_spki_key_id_matches_across_pem_and_sec1_hex() {
    let key = signer(7);
    let from_pem = spki_key_id(&key.public_key_pem().expect("pem")).expect("pem spki");
    let from_hex = spki_key_id(&key.verification_key_hex()).expect("hex spki");
    assert_eq!(from_pem, from_hex);
    assert_eq!(from_pem.len(), 64);
    assert!(
        from_pem
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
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
    let second = issue(outcome("attempt-2"), b"second output", &key);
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
fn test_verify_does_not_suppress_trust_or_window_rejections_alongside_hard_failures() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"bytes", &key);
    let mut entry = trusted(&key, RevocationStatus::Good);
    entry.valid_until_unix = Some(1_200);
    let stale_and_expired_key = verify_session_receipt(
        &receipt,
        b"wrong-bytes",
        &ExpectedBinding::default(),
        &snapshot(vec![entry.clone()]),
        ISSUED_AT + MAX_AGE + 1,
    );
    assert!(
        stale_and_expired_key
            .reasons
            .contains(&Rejection::ArtifactMismatch)
    );
    assert!(
        stale_and_expired_key
            .reasons
            .contains(&Rejection::TrustNotCurrent)
    );
    assert!(
        stale_and_expired_key
            .reasons
            .contains(&Rejection::KeyExpired)
    );

    let expired_snap = verify_session_receipt(
        &receipt,
        b"wrong-bytes",
        &ExpectedBinding::default(),
        &snapshot(vec![entry]),
        EXPIRES_AT + 1,
    );
    assert!(expired_snap.reasons.contains(&Rejection::ArtifactMismatch));
    assert!(expired_snap.reasons.contains(&Rejection::TrustExpired));
}

#[test]
fn test_verify_rejects_algorithm_and_key_id_mismatches() {
    let key = signer(7);
    let other = signer(9);
    let trust = snapshot(vec![trusted(&key, RevocationStatus::Good)]);
    let mut alg_tamper = issue(outcome("attempt-1"), b"bytes", &key);
    alg_tamper.body.signature_algorithm = "ml-dsa-65".into();
    let r1 = verify_session_receipt(
        &alg_tamper,
        b"bytes",
        &ExpectedBinding::default(),
        &trust,
        NOW,
    );
    assert!(r1.reasons.contains(&Rejection::AlgorithmMismatch));

    let mut spki_tamper = issue(outcome("attempt-1"), b"bytes", &key);
    spki_tamper.body.spki_key_id = spki_key_id_for_signer(&other).expect("spki");
    let r2 = verify_session_receipt(
        &spki_tamper,
        b"bytes",
        &ExpectedBinding::default(),
        &trust,
        NOW,
    );
    assert!(r2.reasons.contains(&Rejection::KeyIdMismatch));

    let bad_spki = issue_session_receipt(
        outcome("attempt-1"),
        b"bytes",
        ISSUED_AT,
        &key,
        &spki_key_id_for_signer(&other).expect("spki"),
        None,
    )
    .expect("issued");
    let r3 = verify_session_receipt(
        &bad_spki,
        b"bytes",
        &ExpectedBinding::default(),
        &trust,
        NOW,
    );
    assert!(r3.signature_valid);
    assert!(r3.reasons.contains(&Rejection::KeyIdMismatch));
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
    let spki = spki_key_id_for_signer(&key).expect("spki");
    let mut claim = outcome("attempt-1");
    claim.evidence_claims = vec![EvidenceClaim {
        kind: EvidenceKind::ProviderSignatureVerified,
        verifier_id: "provider-1".into(),
        result_digest: None,
        tier: TrustTier::Affirming,
    }];
    assert_eq!(
        issue_session_receipt(claim, b"bytes", ISSUED_AT, &key, &spki, None),
        Err(SessionReceiptError::UnsupportedEvidenceBasis(
            "provider_signature_verified"
        ))
    );
    let mut empty = outcome("attempt-1");
    empty.evidence_claims.clear();
    assert_eq!(
        issue_session_receipt(empty, b"bytes", ISSUED_AT, &key, &spki, None),
        Err(SessionReceiptError::MissingEvidenceBasis)
    );
}

#[test]
fn test_derivative_links_to_original_artifact_and_needs_that_link() {
    let key = signer(7);
    let original = issue(outcome("attempt-1"), b"original", &key);
    let mut derived = outcome("attempt-1");
    derived.artifact_role = ArtifactRole::Derivative;
    let spki = spki_key_id_for_signer(&key).expect("spki");
    assert!(matches!(
        issue_session_receipt(derived.clone(), b"thumbnail", ISSUED_AT, &key, &spki, None),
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
fn test_trust_snapshot_checks_key_ids_and_preserves_serde_error_details() {
    let good = signer(7);
    let other = signer(9);
    let mut entry = trusted(&good, RevocationStatus::Good);
    entry.key_id = other.key_id();
    let json = serde_json::to_vec(&snapshot(vec![entry])).expect("json");
    assert_eq!(
        TrustSnapshot::from_json(&json),
        Err(TrustError::KeyIdMismatch(other.key_id()))
    );
    let err = TrustSnapshot::from_json(br#"{"snapshot_id": 42}"#).expect_err("malformed");
    assert!(matches!(err, TrustError::Malformed(ref msg) if !msg.is_empty()));
}

#[test]
fn test_snapshot_expiry_and_per_key_validity_windows() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"bytes", &key);
    let mut entry = trusted(&key, RevocationStatus::Good);
    entry.valid_from_unix = 1_100;
    entry.valid_until_unix = Some(1_600);
    let snap = snapshot(vec![entry]);

    let early = verify_session_receipt(
        &receipt,
        b"bytes",
        &ExpectedBinding::default(),
        &snap,
        1_099,
    );
    assert_eq!(early.reasons, vec![Rejection::KeyNotYetValid]);
    let start = verify_session_receipt(
        &receipt,
        b"bytes",
        &ExpectedBinding::default(),
        &snap,
        1_100,
    );
    assert_eq!(start.disposition, Disposition::Accept);
    let end = verify_session_receipt(
        &receipt,
        b"bytes",
        &ExpectedBinding::default(),
        &snap,
        1_600,
    );
    assert_eq!(end.disposition, Disposition::Accept);
    let late = verify_session_receipt(
        &receipt,
        b"bytes",
        &ExpectedBinding::default(),
        &snap,
        1_601,
    );
    assert_eq!(late.reasons, vec![Rejection::KeyExpired]);
}

#[test]
fn test_signed_trust_snapshot_k_of_n_deduplicates_key_ids() {
    let k = signer(7);
    let r1 = signer(10);
    let r2 = signer(11);
    let r3 = signer(12);
    let policy = TrustRootPolicy {
        threshold: 2,
        root_keys: [&r1, &r2, &r3]
            .into_iter()
            .map(|r| RootTrustKey {
                key_id: r.key_id(),
                algorithm: r.algorithm(),
                public_key: r.public_key_pem().expect("pem"),
            })
            .collect(),
    };
    let snap = snapshot(vec![trusted(&k, RevocationStatus::Good)]);
    let dup = SignedTrustSnapshot::sign(&snap, &[&r1, &r1]).expect("signed");
    assert_eq!(
        dup.verify(&policy),
        Err(TrustError::ThresholdNotMet {
            required: 2,
            verified: 1
        })
    );
    let valid = SignedTrustSnapshot::sign(&snap, &[&r1, &r3]).expect("signed");
    assert_eq!(valid.verify(&policy), Ok(snap));
}

#[test]
fn test_hwm_store_enforces_monotonic_version_and_prevents_unverified_poisoning() {
    let dir = TestDir::new();
    let hwm = FileHighWaterMarkStore::new(dir.0.join("hwm.json"));
    assert_eq!(hwm.current(), Ok(None));
    let k = signer(7);
    let r1 = signer(10);
    let rogue = signer(99);
    let policy = TrustRootPolicy {
        threshold: 1,
        root_keys: vec![RootTrustKey {
            key_id: r1.key_id(),
            algorithm: r1.algorithm(),
            public_key: r1.public_key_pem().expect("pem"),
        }],
    };
    let mut s2 = snapshot(vec![trusted(&k, RevocationStatus::Good)]);
    s2.version = 2;
    let signed_v2 = SignedTrustSnapshot::sign(&s2, &[&r1]).expect("sign v2");
    assert_eq!(signed_v2.verify_with_hwm(&policy, &hwm), Ok(s2.clone()));
    assert_eq!(signed_v2.verify_with_hwm(&policy, &hwm), Ok(s2));

    let mut s99 = snapshot(vec![trusted(&k, RevocationStatus::Good)]);
    s99.version = 99;
    let forged = SignedTrustSnapshot::sign(&s99, &[&rogue]).expect("sign rogue");
    assert!(matches!(
        forged.verify_with_hwm(&policy, &hwm),
        Err(TrustError::ThresholdNotMet { .. })
    ));
    assert_eq!(hwm.current(), Ok(Some(2)));

    let s1 = snapshot(vec![trusted(&k, RevocationStatus::Good)]);
    let signed_v1 = SignedTrustSnapshot::sign(&s1, &[&r1]).expect("sign v1");
    assert_eq!(
        signed_v1.verify_with_hwm(&policy, &hwm),
        Err(TrustError::RollbackDetected {
            current: 2,
            candidate: 1
        })
    );
}

#[test]
fn test_rejection_detail_exposes_all_structured_codes() {
    let cases = [
        (
            Rejection::InvalidBody(SessionReceiptError::Encoding),
            "invalid_body",
        ),
        (Rejection::UnknownKey, "unknown_key"),
        (Rejection::SignatureInvalid, "signature_invalid"),
        (Rejection::ArtifactMismatch, "artifact_mismatch"),
        (Rejection::BindingMismatch("attempt_id"), "binding_mismatch"),
        (Rejection::KeyRevoked, "key_revoked"),
        (Rejection::KeyNotYetValid, "key_not_yet_valid"),
        (Rejection::KeyExpired, "key_expired"),
        (Rejection::TrustExpired, "trust_expired"),
        (Rejection::TrustNotCurrent, "trust_not_current"),
        (Rejection::TrustRollback, "trust_rollback"),
        (Rejection::AlgorithmMismatch, "algorithm_mismatch"),
        (Rejection::KeyIdMismatch, "key_id_mismatch"),
    ];
    for (rejection, expected_code) in cases {
        let detail = rejection.to_detail();
        assert_eq!(detail.code, expected_code);
        assert!(!detail.detail.is_empty());
    }
}

#[test]
fn test_signed_snapshot_rejects_wrong_payload_type_tamper_and_bad_policy() {
    let k = signer(7);
    let r1 = signer(10);
    let policy = TrustRootPolicy {
        threshold: 1,
        root_keys: vec![RootTrustKey {
            key_id: r1.key_id(),
            algorithm: r1.algorithm(),
            public_key: r1.public_key_pem().expect("pem"),
        }],
    };
    let snap = snapshot(vec![trusted(&k, RevocationStatus::Good)]);
    let mut signed = SignedTrustSnapshot::sign(&snap, &[&r1]).expect("signed");
    signed.payload_type = "application/json".into();
    assert!(matches!(
        signed.verify(&policy),
        Err(TrustError::InvalidPayloadType(_))
    ));

    let zero_threshold = TrustRootPolicy {
        threshold: 0,
        root_keys: policy.root_keys.clone(),
    };
    assert!(matches!(
        zero_threshold.check(),
        Err(TrustError::InvalidPolicy(_))
    ));

    let spki = spki_key_id_for_signer(&k).expect("spki");
    assert!(matches!(
        issue_session_receipt(
            outcome("attempt-1"),
            b"bytes",
            ISSUED_AT,
            &k,
            &spki,
            Some("bad caller with space".into()),
        ),
        Err(SessionReceiptError::InvalidField {
            field: "caller_identity",
            ..
        })
    ));
}

#[test]
fn test_dsse_projection_roundtrip_and_multisig_append() {
    let key = signer(7);
    let cosigner = signer(9);
    let receipt = issue(outcome("attempt-1"), b"dsse payload", &key);
    let mut envelope = project_session_receipt_to_dsse(&receipt, &key).expect("dsse");
    assert_eq!(envelope.payload_type, "application/vnd.in-toto+json");
    assert_eq!(envelope.signatures.len(), 1);
    append_dsse_signature(&mut envelope, &cosigner).expect("append cosigner");
    assert_eq!(envelope.signatures.len(), 2);

    let trust = snapshot(vec![
        trusted(&key, RevocationStatus::Good),
        trusted(&cosigner, RevocationStatus::Good),
    ]);
    let report = verify_dsse_session_receipt(
        &envelope,
        b"dsse payload",
        &expect_attempt("attempt-1"),
        &trust,
        NOW,
    );
    assert_eq!(
        report.disposition,
        Disposition::Accept,
        "{:?}",
        report.reasons
    );
    assert!(report.signature_valid && report.artifact_matches);
    assert_eq!(report.receipt_digest, receipt.digest().ok());
}

#[test]
fn test_dsse_verify_rejects_tamper_and_revoked_key() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"dsse payload", &key);
    let envelope = project_session_receipt_to_dsse(&receipt, &key).expect("dsse");
    let good = snapshot(vec![trusted(&key, RevocationStatus::Good)]);

    let tampered_art = verify_dsse_session_receipt(
        &envelope,
        b"tampered",
        &expect_attempt("attempt-1"),
        &good,
        NOW,
    );
    assert_eq!(tampered_art.reasons, vec![Rejection::ArtifactMismatch]);

    let mut bad_sig = envelope.clone();
    bad_sig.signatures[0].sig = "AAAA".into();
    let bad_sig_report = verify_dsse_session_receipt(
        &bad_sig,
        b"dsse payload",
        &expect_attempt("attempt-1"),
        &good,
        NOW,
    );
    assert_eq!(bad_sig_report.reasons, vec![Rejection::SignatureInvalid]);

    let revoked = snapshot(vec![trusted(&key, RevocationStatus::Revoked)]);
    let revoked_report = verify_dsse_session_receipt(
        &envelope,
        b"dsse payload",
        &expect_attempt("attempt-1"),
        &revoked,
        NOW,
    );
    assert_eq!(revoked_report.reasons, vec![Rejection::KeyRevoked]);
}

#[test]
fn test_dsse_verify_rejects_bad_payload_type_and_encoding() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"dsse payload", &key);
    let envelope = project_session_receipt_to_dsse(&receipt, &key).expect("dsse");
    let good = snapshot(vec![trusted(&key, RevocationStatus::Good)]);
    let mut bad_type = DsseEnvelope {
        payload_type: "application/json".into(),
        ..envelope
    };
    let bad_type_report = verify_dsse_session_receipt(
        &bad_type,
        b"dsse payload",
        &expect_attempt("attempt-1"),
        &good,
        NOW,
    );
    assert_eq!(bad_type_report.disposition, Disposition::Reject);
    bad_type.payload = "not-base64!!!".into();
    assert_eq!(
        verify_dsse_session_receipt(
            &bad_type,
            b"dsse payload",
            &ExpectedBinding::default(),
            &good,
            NOW,
        )
        .disposition,
        Disposition::Reject
    );
    assert_eq!(
        SESSION_PREDICATE_TYPE_V2,
        "https://sigil.dev/session/receipt/v2"
    );
}

#[derive(serde::Deserialize)]
struct GoldenVectorSuite {
    schema_version: u32,
    signing_domain: String,
    predicate_type: String,
    signing_key_seed_byte: u8,
    issued_at_unix: u64,
    vectors: Vec<GoldenVector>,
}

#[derive(serde::Deserialize)]
struct GoldenVector {
    name: String,
    artifact_utf8: String,
    expected_binding: GoldenBinding,
    now_unix: u64,
    receipt: SignedSessionReceipt,
    dsse_envelope: DsseEnvelope,
    trust_snapshot: TrustSnapshot,
    expected_disposition: String,
    expected_reasons: Vec<String>,
}

#[derive(serde::Deserialize)]
struct GoldenBinding {
    tenant_id: Option<String>,
    session_id: Option<String>,
    turn_id: Option<String>,
    attempt_id: Option<String>,
}

#[test]
fn test_golden_v2_vectors_verify_and_match_deterministic_bytes() {
    let raw = include_str!("../../../tests/fixtures/session/v2_vectors.json");
    let suite: GoldenVectorSuite = serde_json::from_str(raw).expect("valid golden vector json");
    assert_eq!(suite.schema_version, 2);
    assert_eq!(suite.signing_domain, SESSION_SIGNING_DOMAIN);
    assert_eq!(suite.predicate_type, SESSION_PREDICATE_TYPE_V2);
    assert_eq!(suite.vectors.len(), 4);

    let key = signer(suite.signing_key_seed_byte);
    let spki = spki_key_id_for_signer(&key).expect("spki");
    for vec in &suite.vectors {
        verify_golden_vector(vec, &key, &spki, suite.issued_at_unix);
    }
}

fn verify_golden_vector(
    vec: &GoldenVector,
    key: &EcdsaP384Signer,
    spki: &str,
    issued_at_unix: u64,
) {
    let binding = ExpectedBinding {
        tenant_id: vec.expected_binding.tenant_id.clone(),
        session_id: vec.expected_binding.session_id.clone(),
        turn_id: vec.expected_binding.turn_id.clone(),
        attempt_id: vec.expected_binding.attempt_id.clone(),
    };
    let expected_disp = if vec.expected_disposition == "accept" {
        Disposition::Accept
    } else {
        Disposition::Reject
    };
    let direct = verify_session_receipt(
        &vec.receipt,
        vec.artifact_utf8.as_bytes(),
        &binding,
        &vec.trust_snapshot,
        vec.now_unix,
    );
    let dsse = verify_dsse_session_receipt(
        &vec.dsse_envelope,
        vec.artifact_utf8.as_bytes(),
        &binding,
        &vec.trust_snapshot,
        vec.now_unix,
    );
    for (kind, report) in [("direct", direct), ("dsse", dsse)] {
        let codes: Vec<&str> = report.reasons.iter().map(Rejection::code).collect();
        assert_eq!(report.disposition, expected_disp, "{} ({kind})", vec.name);
        assert_eq!(codes, vec.expected_reasons, "{} ({kind})", vec.name);
    }
    if vec.name == "accept" {
        let reissued = issue_session_receipt(
            vec.receipt.body.attempt.clone(),
            vec.artifact_utf8.as_bytes(),
            issued_at_unix,
            key,
            spki,
            vec.receipt.body.caller_identity.clone(),
        )
        .expect("reissue");
        assert_eq!(reissued, vec.receipt);
        let reddsse = project_session_receipt_to_dsse(&reissued, key).expect("reproject");
        assert_eq!(reddsse, vec.dsse_envelope);
    }
}

#[test]
fn test_dsse_multisig_finds_matching_signature_after_unknown_or_wrong_keyid() {
    let key = signer(7);
    let cosigner = signer(9);
    let receipt = issue(outcome("attempt-1"), b"dsse payload", &key);
    let base = project_session_receipt_to_dsse(&receipt, &key).expect("dsse");
    let matching = base.signatures[0].clone();

    let mut cosigner_env = DsseEnvelope {
        signatures: Vec::new(),
        ..base.clone()
    };
    append_dsse_signature(&mut cosigner_env, &cosigner).expect("append cosigner");
    let cosigner_sig = cosigner_env.signatures[0].clone();
    let trust = snapshot(vec![
        trusted(&key, RevocationStatus::Good),
        trusted(&cosigner, RevocationStatus::Good),
    ]);

    for first in [
        DsseSignature {
            keyid: "unknown-key-id".into(),
            sig: "AAAA".into(),
        },
        cosigner_sig,
    ] {
        let env = DsseEnvelope {
            signatures: vec![first, matching.clone()],
            ..base.clone()
        };
        let report = verify_dsse_session_receipt(
            &env,
            b"dsse payload",
            &expect_attempt("attempt-1"),
            &trust,
            NOW,
        );
        assert_eq!(
            report.disposition,
            Disposition::Accept,
            "{:?}",
            report.reasons
        );
        assert!(report.signature_valid);
    }
}

#[test]
fn test_dsse_rejects_missing_or_only_wrong_keyid_signatures() {
    let key = signer(7);
    let cosigner = signer(9);
    let receipt = issue(outcome("attempt-1"), b"dsse payload", &key);
    let base = project_session_receipt_to_dsse(&receipt, &key).expect("dsse");
    let mut cosigner_env = DsseEnvelope {
        signatures: Vec::new(),
        ..base.clone()
    };
    append_dsse_signature(&mut cosigner_env, &cosigner).expect("append cosigner");
    let trust = snapshot(vec![
        trusted(&key, RevocationStatus::Good),
        trusted(&cosigner, RevocationStatus::Good),
    ]);

    let only_wrong = verify_dsse_session_receipt(
        &cosigner_env,
        b"dsse payload",
        &expect_attempt("attempt-1"),
        &trust,
        NOW,
    );
    assert_eq!(only_wrong.reasons, vec![Rejection::KeyIdMismatch]);

    let empty_sigs = DsseEnvelope {
        signatures: Vec::new(),
        ..base
    };
    let empty_report = verify_dsse_session_receipt(
        &empty_sigs,
        b"dsse payload",
        &expect_attempt("attempt-1"),
        &trust,
        NOW,
    );
    assert_eq!(empty_report.reasons, vec![Rejection::SignatureInvalid]);
}

#[test]
fn test_dsse_rejects_unknown_fields_in_in_toto_statement() {
    let key = signer(7);
    let receipt = issue(outcome("attempt-1"), b"dsse payload", &key);
    let base = project_session_receipt_to_dsse(&receipt, &key).expect("dsse");
    let decoded = Base64::decode_vec(&base.payload).expect("base64");
    let template: serde_json::Value = serde_json::from_slice(&decoded).expect("json");
    let trust = snapshot(vec![trusted(&key, RevocationStatus::Good)]);

    let mutations: [fn(&mut serde_json::Value); 4] = [
        |v| v["extra_top"] = serde_json::json!("bad"),
        |v| v["subject"][0]["extra_subject"] = serde_json::json!("bad"),
        |v| v["subject"][0]["digest"]["sha256"] = serde_json::json!("00"),
        |v| v["predicate"]["unsigned_extra"] = serde_json::json!(1),
    ];

    for mutate in mutations {
        let mut mutated = template.clone();
        mutate(&mut mutated);
        let payload_bytes = serde_json::to_vec(&mutated).expect("encode");
        let pae = format!(
            "DSSEv1 {} {} {} ",
            base.payload_type.len(),
            base.payload_type,
            payload_bytes.len()
        );
        let mut pae_bytes = pae.into_bytes();
        pae_bytes.extend_from_slice(&payload_bytes);
        let env = DsseEnvelope {
            payload_type: base.payload_type.clone(),
            payload: Base64::encode_string(&payload_bytes),
            signatures: vec![DsseSignature {
                keyid: key.key_id(),
                sig: Base64::encode_string(&key.sign(&pae_bytes)),
            }],
        };
        let report = verify_dsse_session_receipt(
            &env,
            b"dsse payload",
            &expect_attempt("attempt-1"),
            &trust,
            NOW,
        );
        assert_eq!(
            report.reasons,
            vec![Rejection::InvalidBody(SessionReceiptError::Encoding)]
        );
    }
}

#[test]
fn test_direct_receipt_looks_up_body_key_id_and_project_dsse_checks_signer() {
    let key = signer(7);
    let other = signer(9);
    let trust = snapshot(vec![trusted(&key, RevocationStatus::Good)]);
    let mut receipt = issue(outcome("attempt-1"), b"bytes", &key);
    receipt.signature.key_id = other.key_id();

    let report =
        verify_session_receipt(&receipt, b"bytes", &ExpectedBinding::default(), &trust, NOW);
    assert_eq!(report.key_id, key.key_id());
    assert_eq!(report.revocation, Some(RevocationStatus::Good));
    assert_eq!(report.reasons, vec![Rejection::KeyIdMismatch]);

    assert_eq!(
        project_session_receipt_to_dsse(&issue(outcome("attempt-1"), b"bytes", &key), &other),
        Err(SessionReceiptError::InvalidField {
            field: "key_id",
            reason: "signer key_id does not match receipt body",
        })
    );
}
