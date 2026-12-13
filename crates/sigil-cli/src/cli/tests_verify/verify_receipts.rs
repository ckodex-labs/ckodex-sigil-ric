use crate::cli::commands::*;
use crate::cli::types::*;
use sigil_core::Vocab;

mod verify_receipt_tests {
    use super::*;
    use sigil_core::{EcdsaP384Signer, Policy, Sigil};
    use std::sync::Arc;

    fn signed_output_json() -> (String, String) {
        let signer =
            Arc::new(EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("valid scalar"));
        let key = signer.verification_key_hex();
        let engine = Sigil::new(Vocab::tiktoken("cl100k_base"), Policy::default())
            .expect("engine")
            .with_receipt_signer(signer);
        let output = engine.scan_text("verify me").expect("scan");
        let json = serde_json::to_string(&output).expect("serialize");
        (json, key)
    }

    #[test]
    fn verify_receipt_accepts_full_sigil_output_envelope() {
        let (json, key) = signed_output_json();
        let path = std::env::temp_dir().join("sigil-verify-receipt-full.json");
        std::fs::write(&path, json).expect("write");
        let outcome = verify_receipt_command(&VerifyReceiptCommand {
            receipt: path.clone(),
            key: Some(key),
            key_file: None,
            explain: false,
        })
        .expect("verify");
        std::fs::remove_file(path).ok();
        assert!(outcome.valid, "outcome: {outcome:?}");
        assert_eq!(outcome.algorithm.as_deref(), Some("ecdsa-p384-sha384"));
        assert_eq!(outcome.checks.len(), 4);
        assert!(outcome.checks.iter().all(|c| c.status == CheckStatus::Pass));
        assert!(outcome.reasons.is_empty());
    }

    #[test]
    fn verify_receipt_rejects_tampered_token_count() {
        let (json, key) = signed_output_json();
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        value["receipt"]["token_count"] = serde_json::json!(999);
        let path = std::env::temp_dir().join("sigil-verify-receipt-tampered.json");
        std::fs::write(&path, serde_json::to_string(&value).expect("serialize")).expect("write");
        let outcome = verify_receipt_command(&VerifyReceiptCommand {
            receipt: path.clone(),
            key: Some(key),
            key_file: None,
            explain: false,
        })
        .expect("verify");
        std::fs::remove_file(path).ok();
        assert!(!outcome.valid);
        assert!(outcome.error.is_some());
        assert!(
            outcome
                .reasons
                .iter()
                .any(|r| r.code == "signature_invalid")
        );
    }

    #[test]
    fn verify_receipt_reports_unsigned() {
        let engine = Sigil::new(Vocab::tiktoken("cl100k_base"), Policy::default()).expect("engine");
        let output = engine.scan_text("unsigned probe").expect("scan");
        let path = std::env::temp_dir().join("sigil-verify-receipt-unsigned.json");
        std::fs::write(&path, serde_json::to_string(&output).expect("serialize")).expect("write");
        let outcome = verify_receipt_command(&VerifyReceiptCommand {
            receipt: path.clone(),
            key: Some("00".repeat(97)),
            key_file: None,
            explain: false,
        })
        .expect("verify");
        std::fs::remove_file(path).ok();
        assert!(!outcome.valid);
        assert_eq!(outcome.error.as_deref(), Some("receipt is unsigned"));
        assert_eq!(outcome.reasons[0].code, "unsigned_receipt");
        assert_eq!(outcome.checks[0].name, "signature_present");
        assert_eq!(outcome.checks[0].status, CheckStatus::Fail);
        assert_eq!(outcome.checks[1].status, CheckStatus::Skip);
    }

    fn verify_mutated_receipt(
        dir: &std::path::Path,
        name: &str,
        key: String,
        mutate: impl FnOnce(&mut serde_json::Value),
    ) -> ReceiptVerificationOutcome {
        let (json, _) = signed_output_json();
        let mut value: serde_json::Value = serde_json::from_str(&json).expect("parse");
        mutate(&mut value);
        let path = dir.join(name);
        std::fs::write(&path, value.to_string()).expect("write");
        verify_receipt_command(&VerifyReceiptCommand {
            receipt: path,
            key: Some(key),
            key_file: None,
            explain: false,
        })
        .expect("verify")
    }

    #[test]
    fn verify_receipt_reports_diagnostics_for_metadata_and_version_failures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_, key) = signed_output_json();
        let alg = verify_mutated_receipt(dir.path(), "alg.json", key.clone(), |v| {
            v["receipt"]["signature"]["algorithm"] = serde_json::json!("ed25519");
        });
        assert!(!alg.valid);
        assert_eq!(alg.reasons[0].code, "unsupported_algorithm");

        let bad_key = verify_mutated_receipt(dir.path(), "valid.json", "bad-key".into(), |_| {});
        assert!(!bad_key.valid);
        assert_eq!(bad_key.reasons[0].code, "invalid_key");

        let bad_sig = verify_mutated_receipt(dir.path(), "bad_sig.json", key.clone(), |v| {
            v["receipt"]["signature"]["signature"] = serde_json::json!("zz");
        });
        assert!(!bad_sig.valid);
        assert_eq!(bad_sig.reasons[0].code, "invalid_signature_encoding");

        let bad_ver = verify_mutated_receipt(dir.path(), "bad_ver.json", key, |v| {
            v["receipt"]["receipt_version"] = serde_json::json!(99);
        });
        assert!(!bad_ver.valid);
        assert_eq!(bad_ver.reasons[0].code, "invalid_receipt_version");

        let other_key = EcdsaP384Signer::from_private_key_bytes(&[7u8; 48])
            .expect("valid scalar")
            .verification_key_hex();
        let mismatch = verify_mutated_receipt(dir.path(), "mismatch.json", other_key, |_| {});
        assert!(!mismatch.valid);
        assert_eq!(mismatch.reasons[0].code, "key_id_mismatch");
    }

    fn sample_attestation() -> (sigil_core::attestation::DsseEnvelope, String) {
        let signer =
            Arc::new(EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("valid scalar"));
        let key = signer.verification_key_hex();
        let engine = Sigil::new(Vocab::tiktoken("cl100k_base"), Policy::default())
            .expect("engine")
            .with_receipt_signer(signer.clone());
        let output = engine.scan_text("attest me").expect("scan");
        let envelope =
            sigil_core::attestation::attest_representation(&output.receipt, signer.as_ref())
                .expect("attest");
        (envelope, key)
    }

    fn verify_att_fixture(
        dir: &std::path::Path,
        name: &str,
        envelope: &sigil_core::attestation::DsseEnvelope,
        key: String,
    ) -> AttestationVerificationOutcome {
        let path = dir.join(name);
        std::fs::write(&path, serde_json::to_string(envelope).unwrap()).unwrap();
        verify_attestation_command(&VerifyAttestationCommand {
            attestation: path,
            key: Some(key),
            key_file: None,
            explain: false,
        })
        .expect("verify")
    }

    #[test]
    fn verify_attestation_valid_and_metadata_failures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (envelope, key) = sample_attestation();
        let ok = verify_att_fixture(dir.path(), "ok.json", &envelope, key.clone());
        assert!(ok.valid);
        assert_eq!(ok.checks.len(), 4);
        assert!(ok.checks.iter().all(|c| c.status == CheckStatus::Pass));
        assert!(ok.reasons.is_empty());

        let mut bad = envelope;
        bad.payload_type = "application/octet-stream".to_string();
        bad.signatures.clear();
        let out = verify_att_fixture(dir.path(), "bad.json", &bad, key);
        assert!(!out.valid);
        let codes: Vec<&str> = out.reasons.iter().map(|r| r.code.as_str()).collect();
        assert!(codes.contains(&"unexpected_payload_type"), "{codes:?}");
        assert!(codes.contains(&"missing_signature"), "{codes:?}");
    }

    #[test]
    fn verify_attestation_payload_and_signature_failures() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (envelope, key) = sample_attestation();
        let mut bad_payload = envelope.clone();
        bad_payload.payload = "not-valid-b64!".to_string();
        let bp_out = verify_att_fixture(dir.path(), "bad_payload.json", &bad_payload, key);
        assert!(!bp_out.valid);
        assert_eq!(bp_out.reasons[0].code, "invalid_payload");

        let wrong_key = EcdsaP384Signer::from_private_key_bytes(&[7u8; 48])
            .expect("valid scalar")
            .verification_key_hex();
        let sig_out = verify_att_fixture(dir.path(), "sig.json", &envelope, wrong_key);
        assert!(!sig_out.valid);
        assert_eq!(sig_out.reasons[0].code, "signature_invalid");
    }
}
