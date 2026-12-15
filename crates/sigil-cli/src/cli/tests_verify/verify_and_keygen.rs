use super::tx_fixtures::kg;
use crate::cli::commands::*;
use crate::cli::helpers::*;
use crate::cli::types::*;
use sigil_core::Vocab;
use sigil_core::policy::Policy;

mod keygen_signing_tests {
    use super::*;

    fn verify_with_key(path: &std::path::Path, key: String) -> ReceiptVerificationOutcome {
        verify_receipt_command(&VerifyReceiptCommand {
            receipt: path.to_path_buf(),
            key: Some(key),
            key_file: None,
            explain: false,
        })
        .expect("verify")
    }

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
        let verification = verify_with_key(&receipt_path, outcome.verification_key_hex);
        assert!(verification.valid, "verification: {verification:?}");

        // 4. off-curve / wrong key fails
        let wrong = verify_with_key(&receipt_path, "04".to_string() + &"ab".repeat(96));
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

        let verified = verify_with_key(&spoofed_path, pub_hex_a);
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

    fn keygen_mldsa87(
        priv_p: std::path::PathBuf,
        pub_p: std::path::PathBuf,
        pass_p: Option<std::path::PathBuf>,
        auth: bool,
    ) -> KeygenOutcome {
        keygen_command(&KeygenCommand {
            out_private: priv_p,
            out_public: pub_p,
            algorithm: KeyAlgorithmArg::MlDsa87,
            encrypt_passphrase_file: pass_p,
            authenticated_encryption: auth,
            recover_only: false,
        })
        .expect("mldsa87 keygen")
    }

    #[test]
    fn ml_dsa_87_authenticated_keygen_receipt_and_attest_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (priv_p, pub_p, pass_p) = (
            dir.path().join("mldsa87.priv.pem"),
            dir.path().join("mldsa87.pub.pem"),
            dir.path().join("mldsa87.pass"),
        );
        std::fs::write(&pass_p, "sovereign-cli-passphrase\n").expect("pass");
        let kg_out = keygen_mldsa87(priv_p.clone(), pub_p.clone(), Some(pass_p.clone()), true);
        let raw_priv = std::fs::read_to_string(&priv_p).expect("read");
        assert!(raw_priv.contains("SIGIL AUTHENTICATED PRIVATE KEY"));
        let signer = load_signing_key_with_passphrase(Some(&priv_p), Some(&pass_p))
            .expect("load")
            .expect("signer");
        let engine = build_sigil(
            Vocab::tiktoken("cl100k_base"),
            Policy::default(),
            Some(&signer),
            None,
        )
        .expect("engine");
        let r_path = dir.path().join("receipt.json");
        let receipt = engine
            .scan_text("ml-dsa-87 cli scan")
            .expect("scan")
            .receipt;
        std::fs::write(&r_path, serde_json::to_vec(&receipt).expect("json")).expect("write");
        let v_out = verify_receipt_command(&VerifyReceiptCommand {
            receipt: r_path.clone(),
            key: None,
            key_file: Some(pub_p),
            explain: false,
        })
        .expect("verify");
        assert!(v_out.valid);
        assert_eq!(v_out.key_id.as_deref(), Some(kg_out.key_id.as_str()));
        let dsse = attest_command_with_passphrase(
            &AttestCommand {
                receipt: r_path,
                signing_key: priv_p,
                receipt_key: None,
                receipt_key_file: None,
            },
            Some(&pass_p),
        )
        .expect("attest");
        assert_eq!(dsse.signatures[0].keyid, kg_out.key_id);
    }

    #[test]
    fn ml_dsa_87_trust_snapshot_add_key_and_sign_verify_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (priv_p, pub_p, snap_p, signed_p) = (
            dir.path().join("root87.priv"),
            dir.path().join("root87.pub"),
            dir.path().join("snap.json"),
            dir.path().join("snap.signed.json"),
        );
        keygen_mldsa87(priv_p.clone(), pub_p.clone(), None, false);
        crate::cli::trust::trust_init_command(&crate::cli::trust::TrustInitCommand {
            id: "snap-cli-87".into(),
            version: 1,
            issued_at: Some(1_000),
            expires: Some(2_000),
            max_age: 1_000,
            out: snap_p.clone(),
        })
        .expect("init");
        crate::cli::trust::trust_add_key_command(&crate::cli::trust::TrustAddKeyCommand {
            snapshot: snap_p.clone(),
            key_file: pub_p.clone(),
            valid_from: None,
            valid_until: None,
        })
        .expect("add");
        let sign_out =
            crate::cli::trust::trust_sign_command(&crate::cli::trust::TrustSignCommand {
                snapshot: snap_p,
                signing_key: vec![priv_p],
                out: signed_p.clone(),
            })
            .expect("sign");
        let loaded =
            sigil_session::SignedTrustSnapshot::from_json(&std::fs::read(&signed_p).expect("r"))
                .expect("parse");
        let root_policy = sigil_session::TrustRootPolicy {
            threshold: 1,
            root_keys: vec![sigil_session::RootTrustKey {
                key_id: sign_out.signer_key_ids[0].clone(),
                algorithm: sigil_core::signing::ML_DSA_87_ALGORITHM.into(),
                public_key: std::fs::read_to_string(&pub_p).expect("pub"),
            }],
        };
        assert_eq!(
            loaded.verify(&root_policy).expect("verify").keys[0].algorithm,
            "ml-dsa-87"
        );
    }
}
