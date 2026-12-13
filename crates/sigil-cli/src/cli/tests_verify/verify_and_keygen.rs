use super::tx_fixtures::kg;
use crate::cli::commands::*;
use crate::cli::helpers::*;
use crate::cli::types::*;
use sigil_core::Vocab;
use sigil_core::policy::Policy;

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

mod keygen_signing_tests {
    use super::*;

    #[test]
    fn keygen_sign_verify_loop_through_cli_paths() {
        let dir = std::env::temp_dir().join("sigil-keygen-loop-test");
        std::fs::create_dir_all(&dir).expect("mkdir");
        let private = dir.join("private.pem");
        let public = dir.join("public.pem");

        // 1. keygen
        let outcome = keygen_command(&kg(private.clone(), public.clone())).expect("keygen");
        assert!(private.exists());
        assert!(public.exists());
        assert_eq!(outcome.verification_key_hex.len(), 97 * 2);

        // 2. sign through the loaded-key path
        let signer = load_signing_key(Some(&private))
            .expect("load")
            .expect("signer present");
        let engine = build_sigil(
            Vocab::tiktoken("cl100k_base"),
            Policy::default(),
            Some(&signer),
            None,
        )
        .expect("engine");
        let output = engine.scan_text("key loop probe").expect("scan");
        assert!(output.receipt.signature.is_some());

        // 3. verify through the verify-receipt command path
        let receipt_path = dir.join("signed.json");
        std::fs::write(
            &receipt_path,
            serde_json::to_string(&serde_json::json!({ "result": output })).expect("serialize"),
        )
        .expect("write");
        let verification = verify_receipt_command(&VerifyReceiptCommand {
            receipt: receipt_path.clone(),
            key: Some(outcome.verification_key_hex),
            key_file: None,
            explain: false,
        })
        .expect("verify");
        assert!(verification.valid, "verification: {verification:?}");

        // 4. off-curve / wrong key fails
        let wrong = verify_receipt_command(&VerifyReceiptCommand {
            receipt: receipt_path,
            key: Some("04".to_string() + &"ab".repeat(96)),
            key_file: None,
            explain: false,
        })
        .expect("verify");
        assert!(!wrong.valid);
        assert_eq!(wrong.reasons[0].code, "invalid_key");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn keygen_rejects_unwritable_private_path() {
        let outcome = keygen_command(&kg(
            std::path::PathBuf::from("/nonexistent-dir-xyz/key.pem"),
            std::path::PathBuf::from("/nonexistent-dir-xyz/pub.pem"),
        ));
        assert!(outcome.is_err());
    }

    #[test]
    fn keygen_rejects_colliding_private_and_public_paths() {
        let dir = tempfile::tempdir().expect("tempdir");
        let same = dir.path().join("same.pem");
        let err = keygen_command(&kg(same.clone(), same)).expect_err("colliding paths must fail");
        assert!(err.to_string().contains("distinct paths"));
    }

    #[cfg(unix)]
    #[test]
    fn keygen_tightens_existing_loose_permissions_to_0600() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let private = dir.path().join("priv.pem");
        let public = dir.path().join("pub.pem");
        std::fs::write(&private, "old").expect("seed");
        std::fs::set_permissions(&private, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        keygen_command(&kg(private.clone(), public)).expect("keygen");
        let mode = std::fs::metadata(&private)
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn attest_command_rejects_tampered_signed_receipt() {
        let dir = tempfile::tempdir().expect("tempdir");
        let private = dir.path().join("priv.pem");
        let public = dir.path().join("pub.pem");
        keygen_command(&kg(private.clone(), public)).expect("keygen");

        let signer = load_signing_key(Some(&private))
            .expect("load")
            .expect("signer");
        let engine = build_sigil(
            Vocab::tiktoken("cl100k_base"),
            Policy::default(),
            Some(&signer),
            None,
        )
        .expect("engine");
        let mut output = engine.scan_text("original payload").expect("scan");
        output.receipt.token_count = 999_999;
        let receipt_path = dir.path().join("tampered.json");
        std::fs::write(&receipt_path, serde_json::to_string(&output).unwrap()).unwrap();

        let err = attest_command(&AttestCommand {
            receipt: receipt_path,
            signing_key: private,
            receipt_key: None,
            receipt_key_file: None,
        })
        .expect_err("tampered signed receipt must be rejected before attest");
        assert!(err.to_string().contains("failed signature verification"));
    }

    fn generate_signed_fixture(
        dir: &std::path::Path,
        tag: &str,
    ) -> (std::path::PathBuf, String, sigil_core::SigilOutput) {
        let priv_path = dir.join(format!("priv_{tag}.pem"));
        let pub_path = dir.join(format!("pub_{tag}.pem"));
        let out = keygen_command(&kg(priv_path.clone(), pub_path)).expect("keygen");
        let signer = load_signing_key(Some(&priv_path))
            .expect("load")
            .expect("signer");
        let engine = build_sigil(
            Vocab::tiktoken("cl100k_base"),
            Policy::default(),
            Some(&signer),
            None,
        )
        .expect("engine");
        let output = engine.scan_text("cross key payload").expect("scan");
        (priv_path, out.verification_key_hex, output)
    }

    #[test]
    fn attest_and_verify_handle_id_only_key_id_spoofing() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (priv_a, pub_hex_a, output) = generate_signed_fixture(dir.path(), "a");
        let expected_id = sigil_core::signing::verifying_key_id_inline(&pub_hex_a).expect("key_id");
        let mut spoofed = output;
        spoofed.receipt.signature.as_mut().unwrap().key_id = "forged-key-id".to_string();
        let spoofed_path = dir.path().join("id_only_spoofed.json");
        std::fs::write(&spoofed_path, serde_json::to_string(&spoofed).unwrap()).unwrap();

        let verified = verify_receipt_command(&VerifyReceiptCommand {
            receipt: spoofed_path.clone(),
            key: Some(pub_hex_a),
            key_file: None,
            explain: false,
        })
        .expect("verify receipt");
        assert!(verified.valid);
        assert_eq!(verified.key_id.as_deref(), Some(expected_id.as_str()));

        let err = attest_command(&AttestCommand {
            receipt: spoofed_path,
            signing_key: priv_a,
            receipt_key: None,
            receipt_key_file: None,
        })
        .expect_err("ID-only spoofed key_id must fail before attest");
        assert!(err.to_string().contains("key_id"));
    }

    #[test]
    fn attest_command_supports_explicit_receipt_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (_, pub_hex_a, output) = generate_signed_fixture(dir.path(), "a");
        let (priv_b, _, _) = generate_signed_fixture(dir.path(), "b");
        let valid_path = dir.path().join("valid.json");
        let key_file = dir.path().join("a.pub.hex");
        std::fs::write(&valid_path, serde_json::to_string(&output).unwrap()).unwrap();
        std::fs::write(&key_file, &pub_hex_a).unwrap();
        assert!(
            attest_command(&AttestCommand {
                receipt: valid_path.clone(),
                signing_key: priv_b.clone(),
                receipt_key: None,
                receipt_key_file: None,
            })
            .is_err()
        );
        assert!(
            attest_command(&AttestCommand {
                receipt: valid_path.clone(),
                signing_key: priv_b.clone(),
                receipt_key: Some(pub_hex_a),
                receipt_key_file: None,
            })
            .is_ok()
        );
        assert!(
            attest_command(&AttestCommand {
                receipt: valid_path,
                signing_key: priv_b,
                receipt_key: None,
                receipt_key_file: Some(key_file),
            })
            .is_ok()
        );
    }

    #[cfg(unix)]
    #[test]
    fn keygen_rejects_symlink_and_hardlink_aliases() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let priv_target = dir.path().join("target.pem");
        std::fs::write(&priv_target, "SEED").expect("seed");
        let sym = dir.path().join("sym.pem");
        let hard = dir.path().join("hard.pem");
        symlink(&priv_target, &sym).expect("symlink");
        std::fs::hard_link(&priv_target, &hard).expect("hardlink");
        assert!(keygen_command(&kg(priv_target.clone(), sym)).is_err());
        assert!(keygen_command(&kg(priv_target, hard)).is_err());
    }

    #[test]
    fn lease_revoke_command_updates_atomically_without_leaving_temp() {
        let dir = tempfile::tempdir().expect("tempdir");
        let reg_path = dir.path().join("revocations.json");
        let reg = crate::cli::delegation::lease_revoke_command(&LeaseRevokeCommand {
            registry: reg_path.clone(),
            lease_id: "lease-1".to_string(),
            parent_id: None,
            advance_epoch: true,
            out: None,
        })
        .expect("revoke");
        assert!(reg.revoked_lease_ids.contains("lease-1"));
        assert_eq!(reg.current_epoch, 1);
        let entries: Vec<_> = std::fs::read_dir(dir.path())
            .expect("readdir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(!entries.iter().any(|name| name.contains(".tmp.")));
        assert!(entries.contains(&"revocations.json".to_string()));
        #[cfg(unix)]
        {
            let lock_path =
                crate::cli::delegation::registry_lock_path(&reg_path).expect("lock path");
            let lock_file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(lock_path)
                .expect("lock file exists");
            rustix::fs::flock(
                &lock_file,
                rustix::fs::FlockOperation::NonBlockingLockExclusive,
            )
            .expect("lock released cleanly");
            rustix::fs::flock(&lock_file, rustix::fs::FlockOperation::Unlock).ok();
        }
    }

    #[test]
    fn keygen_lock_namespace_allows_dot_lock_public_target_and_blocks_lock_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let priv_p = dir.path().join("k.pem");
        let dot_lock_pub = dir.path().join("k.pem.lock");
        assert!(keygen_command(&kg(priv_p.clone(), dot_lock_pub.clone())).is_ok());
        assert!(dot_lock_pub.exists());
        let inside_lock_dir = dir.path().join(".sigil-locks").join("bad.pem");
        assert!(keygen_command(&kg(priv_p, inside_lock_dir)).is_err());
    }

    #[test]
    fn clap_cli_definition_is_valid() {
        use clap::CommandFactory;
        Cli::command().debug_assert();
    }
}
