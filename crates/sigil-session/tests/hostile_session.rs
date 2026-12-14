use serde_json::{Value, json};
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner, sha384_hex};
use sigil_session::{
    ArtifactRole, AttemptOutcome, CanonicalError, Disposition, EvidenceClaim, EvidenceKind,
    ExpectedBinding, FileHighWaterMarkStore, HighWaterMarkStore, MAX_EVIDENCE_CLAIMS, MAX_ID_LEN,
    MAX_IDENTITY_LEN, ParentKind, ParentRef, Rejection, RevocationStatus, RootTrustKey,
    SESSION_SIGNING_DOMAIN, SessionReceiptError, SignedSessionReceipt, SignedTrustSnapshot,
    TerminalStatus, TrustError, TrustRootPolicy, TrustSnapshot, TrustTier, TrustedKey,
    canonicalize, issue_session_receipt, project_session_receipt_to_dsse, spki_key_id_for_signer,
    validate_outcome, verify_dsse_session_receipt, verify_session_receipt,
};
use std::panic::AssertUnwindSafe;

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % bound as u64) as usize
    }

    fn mutate_json_bytes(&mut self, seed: &[u8]) -> Vec<u8> {
        let mut out = seed.to_vec();
        let ops = 1 + self.next_usize(6);
        for _ in 0..ops {
            match self.next_usize(4) {
                0 if !out.is_empty() => {
                    let i = self.next_usize(out.len());
                    out[i] ^= (self.next_u64() as u8).max(1);
                }
                1 if out.len() > 4 => {
                    let i = self.next_usize(out.len());
                    out[i] =
                        [b'{', b'}', b'[', b']', b'"', b':', b',', 0x00, 0xFF][self.next_usize(9)];
                }
                2 if out.len() > 8 => {
                    let cut = 1 + self.next_usize(out.len() - 1);
                    out.truncate(cut);
                }
                3 if !out.is_empty() => {
                    let i = self.next_usize(out.len());
                    out.insert(i, (self.next_u64() as u8) | 0x20);
                }
                _ => {}
            }
        }
        if out == seed && !out.is_empty() {
            out[0] ^= 0x01;
        }
        out
    }
}

fn test_signer(seed: u8) -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("valid scalar")
}

fn gateway_claim() -> EvidenceClaim {
    EvidenceClaim {
        kind: EvidenceKind::GatewayObserved,
        verifier_id: "gw-1".to_string(),
        result_digest: None,
        tier: TrustTier::Affirming,
    }
}

fn base_outcome() -> AttemptOutcome {
    AttemptOutcome {
        tenant_id: "tenant-1".to_string(),
        session_id: "session-1".to_string(),
        turn_id: "turn-1".to_string(),
        attempt_id: "attempt-1".to_string(),
        artifact_role: ArtifactRole::Original,
        effective_input_digest: sha384_hex(b"input"),
        model_id: "model@1".to_string(),
        runtime_id: "runtime@1".to_string(),
        terminal_status: TerminalStatus::Completed,
        parent: None,
        representation_receipt_digest: None,
        evidence_claims: vec![gateway_claim()],
    }
}

fn good_snapshot(signer: &EcdsaP384Signer) -> TrustSnapshot {
    TrustSnapshot {
        snapshot_id: "snap-1".to_string(),
        version: 1,
        issued_at_unix: 1_000,
        expires_unix: 10_000,
        max_age_secs: 3_600,
        keys: vec![TrustedKey {
            key_id: signer.key_id(),
            spki_key_id: spki_key_id_for_signer(signer).expect("spki"),
            algorithm: signer.algorithm(),
            public_key: signer.public_key_pem().expect("pem"),
            revocation: RevocationStatus::Good,
            valid_from_unix: 500,
            valid_until_unix: Some(10_000),
            revoked_at_unix: None,
        }],
    }
}

fn valid_receipt(signer: &EcdsaP384Signer) -> SignedSessionReceipt {
    let spki = spki_key_id_for_signer(signer).expect("spki");
    issue_session_receipt(base_outcome(), b"artifact", 1_000, signer, &spki, None)
        .expect("issue receipt")
}

fn default_binding() -> ExpectedBinding {
    ExpectedBinding {
        tenant_id: Some("tenant-1".to_string()),
        session_id: Some("session-1".to_string()),
        turn_id: Some("turn-1".to_string()),
        attempt_id: Some("attempt-1".to_string()),
    }
}

#[test]
fn deeply_nested_and_extreme_number_json_fails_closed() {
    let deep_arr = format!("{}{}", "[".repeat(256), "]".repeat(256));
    let deep_obj = format!(
        "{}{}",
        "{\"a\":".repeat(256),
        "1".to_string() + &"}".repeat(256)
    );

    for payload in [
        deep_arr.as_bytes(),
        deep_obj.as_bytes(),
        b"NaN",
        b"Infinity",
        b"1e500",
    ] {
        assert!(SignedSessionReceipt::from_json(payload).is_err());
        assert!(SignedTrustSnapshot::from_json(payload).is_err());
        assert!(TrustRootPolicy::from_json(payload).is_err());
    }

    assert_eq!(canonicalize(&json!(1.25)), Err(CanonicalError::NonInteger));
    assert_eq!(
        canonicalize(&json!((1u64 << 53))),
        Err(CanonicalError::UnsafeInteger)
    );
    assert_eq!(
        canonicalize(&json!(u64::MAX)),
        Err(CanonicalError::UnsafeInteger)
    );
    assert_eq!(
        canonicalize(&json!(i64::MIN)),
        Err(CanonicalError::UnsafeInteger)
    );
    let mut val = Value::from(1);
    for _ in 0..64 {
        val = Value::Array(vec![val]);
    }
    assert!(canonicalize(&val).is_ok());
}

fn assert_invalid_body(receipt: &SignedSessionReceipt, snap: &TrustSnapshot) {
    let report = verify_session_receipt(receipt, b"artifact", &default_binding(), snap, 1_500);
    assert_eq!(report.disposition, Disposition::Reject);
    assert!(
        report
            .reasons
            .iter()
            .any(|x| matches!(x, Rejection::InvalidBody(_)))
    );
}

#[test]
fn nul_control_bytes_and_oversized_ids_and_claims_are_rejected() {
    let signer = test_signer(9);
    let snap = good_snapshot(&signer);
    let base = valid_receipt(&signer);

    for bad in [
        "id\0nul",
        "id\nline",
        "id\x1besc",
        "id space",
        "",
        &"a".repeat(MAX_ID_LEN + 1),
    ] {
        let mut r = base.clone();
        r.body.attempt.session_id = bad.to_string();
        assert_invalid_body(&r, &snap);
    }

    for bad_ident in [
        "model\0x",
        "model name",
        "",
        &"m".repeat(MAX_IDENTITY_LEN + 1),
    ] {
        let mut r = base.clone();
        r.body.attempt.model_id = bad_ident.to_string();
        assert_invalid_body(&r, &snap);
    }

    let mut too_many = base.clone();
    too_many.body.attempt.evidence_claims = vec![gateway_claim(); MAX_EVIDENCE_CLAIMS + 1];
    let report = verify_session_receipt(&too_many, b"artifact", &default_binding(), &snap, 1_500);
    assert_eq!(report.disposition, Disposition::Reject);
    assert!(report.reasons.iter().any(|x| matches!(
        x,
        Rejection::InvalidBody(SessionReceiptError::InvalidField {
            field: "evidence_claims",
            ..
        })
    )));
}

#[test]
fn malformed_signatures_and_domain_confusion_always_reject() {
    let signer = test_signer(11);
    let snap = good_snapshot(&signer);
    let base = valid_receipt(&signer);

    for bad_sig in ["", "abcd", "zz".repeat(96).as_str(), &"a".repeat(191)] {
        let mut tampered = base.clone();
        tampered.signature.signature = bad_sig.to_string();
        let report =
            verify_session_receipt(&tampered, b"artifact", &default_binding(), &snap, 1_500);
        assert_eq!(report.disposition, Disposition::Reject);
        assert!(!report.signature_valid);
    }

    let mut wrong_domain = base.clone();
    wrong_domain.body.signing_domain = "sigil-receipt-v2".to_string();
    assert_ne!(wrong_domain.body.signing_domain, SESSION_SIGNING_DOMAIN);
    let report =
        verify_session_receipt(&wrong_domain, b"artifact", &default_binding(), &snap, 1_500);
    assert_eq!(report.disposition, Disposition::Reject);
    assert!(
        report
            .reasons
            .iter()
            .any(|x| matches!(x, Rejection::InvalidBody(_)))
    );

    let rep_receipt = br#"{"receipt_version":4,"raw_digest":"00","canonical_digest":"00","digest_algorithm":"sha384","normalization":"nfc","vocab":"cl100k_base","token_count":1}"#;
    assert!(SignedSessionReceipt::from_json(rep_receipt).is_err());

    let bad_dsse = SignedTrustSnapshot {
        payload_type: "application/vnd.sigil.wrong+json".to_string(),
        payload: "!!!not-base64!!!".to_string(),
        signatures: vec![],
    };
    let root_policy = TrustRootPolicy {
        threshold: 1,
        root_keys: vec![RootTrustKey {
            key_id: signer.key_id(),
            algorithm: signer.algorithm(),
            public_key: signer.public_key_pem().expect("pem"),
        }],
    };
    assert!(bad_dsse.verify(&root_policy).is_err());
}

#[test]
fn two_hundred_fifty_six_seeded_mutated_json_payloads_never_panic() {
    let signer = test_signer(17);
    let snap = good_snapshot(&signer);
    let receipt = valid_receipt(&signer);
    let receipt_bytes = receipt.to_json().expect("receipt json");
    let root_policy = TrustRootPolicy {
        threshold: 1,
        root_keys: vec![RootTrustKey {
            key_id: signer.key_id(),
            algorithm: signer.algorithm(),
            public_key: signer.public_key_pem().expect("pem"),
        }],
    };
    let signed_snap = SignedTrustSnapshot::sign(&snap, &[&signer]).expect("sign snap");
    let snap_bytes = signed_snap.to_json().expect("snap json");
    let policy_bytes = serde_json::to_vec(&root_policy).expect("policy json");
    let mut rng = SplitMix64(0x5167_5E55_10AA_C0DE);

    for idx in 0..256 {
        let m_receipt = rng.mutate_json_bytes(&receipt_bytes);
        let r_res = std::panic::catch_unwind(AssertUnwindSafe(|| {
            if let Ok(parsed) = SignedSessionReceipt::from_json(&m_receipt) {
                let rep =
                    verify_session_receipt(&parsed, b"artifact", &default_binding(), &snap, 1_500);
                assert_eq!(
                    rep.disposition,
                    Disposition::Reject,
                    "mutated receipt #{idx} accepted"
                );
            }
        }));
        assert!(r_res.is_ok(), "panicked on mutated receipt #{idx}");

        let m_snap = rng.mutate_json_bytes(&snap_bytes);
        let s_res = std::panic::catch_unwind(AssertUnwindSafe(|| {
            if let Ok(parsed) = SignedTrustSnapshot::from_json(&m_snap) {
                assert!(
                    parsed.verify(&root_policy).is_err(),
                    "mutated snapshot #{idx} verified"
                );
            }
        }));
        assert!(s_res.is_ok(), "panicked on mutated snapshot #{idx}");

        let m_pol = rng.mutate_json_bytes(&policy_bytes);
        let p_res = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _ = TrustRootPolicy::from_json(&m_pol);
        }));
        assert!(p_res.is_ok(), "panicked on mutated policy #{idx}");
    }
}

#[test]
fn jcs_utf16_html_and_safe_int_profile_boundaries() {
    let sorted = canonicalize(&json!({"\u{E000}": 1, "\u{1F600}": 2})).expect("utf16 sort");
    assert_eq!(
        String::from_utf8(sorted).expect("utf8"),
        "{\"\u{1F600}\":2,\"\u{E000}\":1}"
    );
    let html = canonicalize(&json!({"k<>&": "v<>&"})).expect("html chars");
    assert_eq!(
        String::from_utf8(html).expect("utf8"),
        "{\"k<>&\":\"v<>&\"}"
    );
    assert!(canonicalize(&json!(9_007_199_254_740_991_i64)).is_ok());
    assert!(canonicalize(&json!(-9_007_199_254_740_991_i64)).is_ok());
    assert_eq!(
        canonicalize(&json!(9_007_199_254_740_992_i64)),
        Err(CanonicalError::UnsafeInteger)
    );
    assert_eq!(
        canonicalize(&json!(-9_007_199_254_740_992_i64)),
        Err(CanonicalError::UnsafeInteger)
    );
    let frac: Value = serde_json::from_str("1.0").expect("float");
    assert_eq!(canonicalize(&frac), Err(CanonicalError::NonInteger));
    assert_eq!(canonicalize(&json!(-0.25)), Err(CanonicalError::NonInteger));
}

#[test]
fn caller_identity_and_verifier_id_enforce_graphic_ascii_bounds() {
    let signer = test_signer(21);
    let snap = good_snapshot(&signer);
    let spki = spki_key_id_for_signer(&signer).expect("spki");
    let base = valid_receipt(&signer);
    let max_ident = "x".repeat(MAX_IDENTITY_LEN);
    let over_ident = "x".repeat(MAX_IDENTITY_LEN + 1);
    let bad_values = [
        "id\0x",
        "id\nx",
        "id\x1bx",
        "id\x7fx",
        "id space",
        "id\u{e9}",
        "",
        over_ident.as_str(),
    ];

    for bad in bad_values {
        let mut r = base.clone();
        r.body.caller_identity = Some(bad.to_string());
        assert_invalid_body(&r, &snap);

        let mut v = base.clone();
        v.body.attempt.evidence_claims[0].verifier_id = bad.to_string();
        assert_invalid_body(&v, &snap);
        assert!(validate_outcome(&v.body.attempt).is_err());
    }

    let mut ok_outcome = base_outcome();
    ok_outcome.evidence_claims[0].verifier_id = max_ident.clone();
    let ok_receipt = issue_session_receipt(
        ok_outcome,
        b"artifact",
        1_000,
        &signer,
        &spki,
        Some(max_ident),
    )
    .expect("256-byte graphic ASCII accepted");
    assert_eq!(
        verify_session_receipt(&ok_receipt, b"artifact", &default_binding(), &snap, 1_500)
            .disposition,
        Disposition::Accept
    );
}

#[test]
fn lineage_and_evidence_claim_count_boundaries() {
    let signer = test_signer(23);
    let snap = good_snapshot(&signer);
    let base = valid_receipt(&signer);

    let mut deriv_no_parent = base_outcome();
    deriv_no_parent.artifact_role = ArtifactRole::Derivative;
    assert!(matches!(
        validate_outcome(&deriv_no_parent),
        Err(SessionReceiptError::Lineage(_))
    ));

    let mut deriv_receipt_parent = deriv_no_parent;
    deriv_receipt_parent.parent = Some(ParentRef {
        kind: ParentKind::Receipt,
        digest: sha384_hex(b"parent"),
    });
    assert!(matches!(
        validate_outcome(&deriv_receipt_parent),
        Err(SessionReceiptError::Lineage(_))
    ));

    let mut orig_art_parent = base_outcome();
    orig_art_parent.parent = Some(ParentRef {
        kind: ParentKind::Artifact,
        digest: sha384_hex(b"orig"),
    });
    assert!(matches!(
        validate_outcome(&orig_art_parent),
        Err(SessionReceiptError::Lineage(_))
    ));

    let mut zero_claims = base.clone();
    zero_claims.body.attempt.evidence_claims.clear();
    assert_eq!(
        validate_outcome(&zero_claims.body.attempt),
        Err(SessionReceiptError::MissingEvidenceBasis)
    );
    assert_invalid_body(&zero_claims, &snap);

    let mut max_claims = base_outcome();
    max_claims.evidence_claims = vec![gateway_claim(); MAX_EVIDENCE_CLAIMS];
    assert_eq!(validate_outcome(&max_claims), Ok(()));

    let mut over_claims = base;
    over_claims.body.attempt.evidence_claims = vec![gateway_claim(); MAX_EVIDENCE_CLAIMS + 1];
    assert_invalid_body(&over_claims, &snap);
}

#[test]
fn concurrent_hwm_instances_preserve_monotonicity_without_corruption() {
    let dir = std::env::temp_dir().join(format!("sigil-hwm-race-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let hwm_path = dir.join("hwm.json");
    let handles: Vec<_> = (1u64..=32)
        .map(|v| {
            let path = hwm_path.clone();
            std::thread::spawn(move || {
                let store = FileHighWaterMarkStore::new(path);
                let res = store.check_and_advance(v);
                assert!(
                    matches!(res, Ok(()) | Err(TrustError::RollbackDetected { .. })),
                    "unexpected HWM error for version {v}: {res:?}"
                );
            })
        })
        .collect();
    for handle in handles {
        handle.join().expect("hwm thread");
    }
    let final_store = FileHighWaterMarkStore::new(&hwm_path);
    assert_eq!(final_store.current(), Ok(Some(32)));
    assert!(matches!(
        final_store.check_and_advance(31),
        Err(TrustError::RollbackDetected {
            current: 32,
            candidate: 31
        })
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn signature_flood_rejected_on_dsse_and_signed_trust_snapshot() {
    let signer = test_signer(27);
    let snap = good_snapshot(&signer);
    let receipt = valid_receipt(&signer);
    let mut env = project_session_receipt_to_dsse(&receipt, &signer).expect("dsse");
    let first_sig = env.signatures[0].clone();
    env.signatures = std::iter::repeat_n(first_sig, 65).collect();
    let rep = verify_dsse_session_receipt(&env, b"artifact", &default_binding(), &snap, 1_500);
    assert!(!rep.signature_valid);
    assert!(rep.reasons.contains(&Rejection::SignatureInvalid));

    let policy = TrustRootPolicy {
        threshold: 1,
        root_keys: vec![RootTrustKey {
            key_id: signer.key_id(),
            algorithm: signer.algorithm(),
            public_key: signer.public_key_pem().expect("pem"),
        }],
    };
    let mut signed_snap = SignedTrustSnapshot::sign(&snap, &[&signer]).expect("sign snap");
    let first_snap_sig = signed_snap.signatures[0].clone();
    signed_snap.signatures = std::iter::repeat_n(first_snap_sig, 65).collect();
    assert!(matches!(
        signed_snap.verify(&policy),
        Err(TrustError::Malformed(_))
    ));
}
