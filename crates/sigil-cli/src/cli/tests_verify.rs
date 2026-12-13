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
        })
        .expect("verify");
        std::fs::remove_file(path).ok();
        assert!(outcome.valid, "outcome: {outcome:?}");
        assert_eq!(outcome.algorithm.as_deref(), Some("ecdsa-p384-sha384"));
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
        })
        .expect("verify");
        std::fs::remove_file(path).ok();
        assert!(!outcome.valid);
        assert!(outcome.error.is_some());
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
        })
        .expect("verify");
        std::fs::remove_file(path).ok();
        assert!(!outcome.valid);
        assert_eq!(outcome.error.as_deref(), Some("receipt is unsigned"));
    }
}

#[cfg(test)]
mod keygen_signing_tests {
    use super::*;

    fn kg(out_private: std::path::PathBuf, out_public: std::path::PathBuf) -> KeygenCommand {
        KeygenCommand {
            out_private,
            out_public,
            recover_only: false,
        }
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
        let verification = verify_receipt_command(&VerifyReceiptCommand {
            receipt: receipt_path.clone(),
            key: Some(outcome.verification_key_hex),
            key_file: None,
        })
        .expect("verify");
        assert!(verification.valid, "verification: {verification:?}");

        // 4. wrong key fails
        let wrong = verify_receipt_command(&VerifyReceiptCommand {
            receipt: receipt_path,
            key: Some("04".to_string() + &"ab".repeat(96)),
            key_file: None,
        })
        .expect("verify");
        assert!(!wrong.valid);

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

    #[cfg(unix)]
    fn open_locked_tx_handles(
        out_priv: &std::path::Path,
        out_pub: &std::path::Path,
    ) -> KeygenTxHandles {
        let mut priv_dest = crate::cli::delegation::resolve_dest(out_priv, false).unwrap();
        let mut pub_dest = crate::cli::delegation::resolve_dest(out_pub, false).unwrap();
        let g1 = crate::cli::delegation::lock_resolved_dest(&priv_dest).unwrap();
        let g2 = crate::cli::delegation::lock_resolved_dest(&pub_dest).unwrap();
        crate::cli::delegation::init_locked_dest_id(&mut priv_dest, &g1).unwrap();
        crate::cli::delegation::init_locked_dest_id(&mut pub_dest, &g2).unwrap();
        open_keygen_tx_handles(priv_dest, pub_dest).unwrap()
    }

    #[cfg(unix)]
    fn tx_fixture_dirs(
        priv_dir: &std::path::Path,
        pub_dir: &std::path::Path,
        priv_file: &str,
        pub_file: &str,
        priv_bytes: &[u8],
        pub_bytes: &[u8],
        prior_priv: Option<&[u8]>,
    ) -> (KeygenTxHandles, String, KeygenJournal) {
        let (out_priv, out_pub) = (priv_dir.join(priv_file), pub_dir.join(pub_file));
        let handles = open_locked_tx_handles(&out_priv, &out_pub);
        let pair_tag = keygen_pair_tag(&handles.priv_dest.dest_id, &handles.pub_dest.dest_id);
        let priv_tx = priv_dir.join(".sigil-tx");
        let pub_tx = pub_dir.join(".sigil-tx");
        let priv_st = format!("priv-staged.{pair_tag}.0");
        let pub_st = format!("pub-staged.{pair_tag}.0");
        let pub_fence =
            keygen_pub_fence_name(&handles.pub_dest.dest_id, &handles.priv_dest.dest_id);
        let (priv_bak, prior_sha) = match prior_priv {
            Some(bytes) => {
                let b = format!("priv-backup.{pair_tag}.0");
                std::fs::write(priv_tx.join(&b), bytes).unwrap();
                std::fs::write(&out_priv, bytes).unwrap();
                (Some(b), Some(sha256_hex(bytes)))
            }
            None => (None, None),
        };
        std::fs::write(priv_tx.join(&priv_st), priv_bytes).unwrap();
        std::fs::write(pub_tx.join(&pub_st), pub_bytes).unwrap();
        let fence_json = serde_json::json!({
            "out_private_name": priv_file,
            "out_public_name": pub_file,
        })
        .to_string();
        std::fs::write(pub_tx.join(&pub_fence), fence_json).unwrap();
        let j_name = keygen_journal_name(&handles.priv_dest.dest_id, &handles.pub_dest.dest_id);
        let j = KeygenJournal {
            phase: KeygenPhase::CommitPending,
            out_private_dest_id: handles.priv_dest.dest_id.clone(),
            out_public_dest_id: handles.pub_dest.dest_id.clone(),
            out_private_name: priv_file.to_string(),
            out_public_name: pub_file.to_string(),
            same_parent_dir: Some(
                crate::cli::delegation::fd_dev_ino(&handles.priv_dest.dir_fd).unwrap()
                    == crate::cli::delegation::fd_dev_ino(&handles.pub_dest.dir_fd).unwrap(),
            ),
            priv_staged_name: priv_st,
            pub_staged_name: pub_st,
            priv_backup_name: priv_bak,
            pub_backup_name: None,
            pub_fence_name: pub_fence,
            priv_sha256: sha256_hex(priv_bytes),
            pub_sha256: sha256_hex(pub_bytes),
            prior_priv_sha256: prior_sha,
        };
        (handles, j_name, j)
    }

    #[cfg(unix)]
    fn tx_fixture(
        canon: &std::path::Path,
        priv_file: &str,
        pub_file: &str,
        priv_bytes: &[u8],
        pub_bytes: &[u8],
        prior_priv: Option<&[u8]>,
    ) -> (KeygenTxHandles, String, KeygenJournal) {
        tx_fixture_dirs(
            canon, canon, priv_file, pub_file, priv_bytes, pub_bytes, prior_priv,
        )
    }

    #[cfg(unix)]
    #[test]
    fn keygen_journal_rollback_preserves_backup_and_recovers_interrupted_commit() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (h, j_name, j) = tx_fixture(
            &canon,
            "priv.pem",
            "pub.pem",
            b"NEW_PRIV",
            b"NEW_PUB",
            Some(b"PRIOR_PRIV"),
        );
        let j_path = canon.join(".sigil-tx").join(&j_name);
        assert!(
            commit_key_pair_with(&h, &j_name, &j, |_, _| Err(anyhow::anyhow!("boom"))).is_err()
        );
        assert_eq!(
            std::fs::read(canon.join("priv.pem")).unwrap(),
            b"PRIOR_PRIV"
        );
        assert!(!j_path.exists());

        let (h2, j_name2, j2) = tx_fixture(
            &canon,
            "priv.pem",
            "pub.pem",
            b"NEW_PRIV_2",
            b"NEW_PUB_2",
            Some(b"PRIOR_PRIV"),
        );
        persist_keygen_journal(&h2, &j_name2, &j2).unwrap();
        let tx_dir = canon.join(".sigil-tx");
        std::fs::rename(tx_dir.join(&j2.priv_staged_name), canon.join("priv.pem")).unwrap();
        recover_interrupted_keygen(&h2).expect("recover");
        assert_eq!(
            std::fs::read(canon.join("priv.pem")).unwrap(),
            b"NEW_PRIV_2"
        );
        assert_eq!(std::fs::read(canon.join("pub.pem")).unwrap(), b"NEW_PUB_2");
        assert!(!tx_dir.join(&j_name2).exists());
    }

    #[cfg(unix)]
    #[test]
    fn keygen_failed_rollback_preserves_backup_and_recovers_on_mismatch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (h, j_name, mut j) = tx_fixture(
            &canon,
            "priv.pem",
            "pub.pem",
            b"NEW_PRIV",
            b"NEW_PUB",
            Some(b"PRIOR_PRIV"),
        );
        let tx_dir = canon.join(".sigil-tx");
        std::fs::write(canon.join("pub.pem"), b"OLD_PUB").unwrap();
        std::fs::remove_file(tx_dir.join(&j.priv_staged_name)).unwrap();
        std::fs::remove_file(tx_dir.join(&j.pub_staged_name)).unwrap();
        std::fs::write(canon.join("priv.pem"), b"NEW_PRIV").unwrap();
        j.pub_sha256 = "00".repeat(32);
        persist_keygen_journal(&h, &j_name, &j).unwrap();
        let err = recover_interrupted_keygen(&h).expect_err("mismatch must trigger rollback");
        assert!(err.to_string().contains("does not match"));
        assert_eq!(
            std::fs::read(canon.join("priv.pem")).unwrap(),
            b"PRIOR_PRIV"
        );
        assert!(!tx_dir.join(&j_name).exists());

        let evil_j = KeygenJournal {
            priv_staged_name: "../outside.txt".to_string(),
            same_parent_dir: Some(true),
            ..j.clone()
        };
        persist_keygen_journal(&h, &j_name, &evil_j).unwrap();
        assert!(recover_interrupted_keygen(&h).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn keygen_failed_rollback_preserves_real_backup_and_recovers_on_retry() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (h, j_name, j) = tx_fixture(
            &canon,
            "priv.pem",
            "pub.pem",
            b"NEW_PRIV",
            b"NEW_PUB",
            Some(b"PRIOR_PRIV"),
        );
        let tx_dir = canon.join(".sigil-tx");
        let real_bak = j.priv_backup_name.as_ref().unwrap().clone();
        let out_priv = canon.join("priv.pem");
        let err = commit_key_pair_with(&h, &j_name, &j, |_, _| {
            std::fs::remove_file(&out_priv).unwrap();
            std::fs::create_dir(&out_priv).unwrap();
            Err(anyhow::anyhow!("inner pub io error").context("pub fail"))
        })
        .expect_err("rollback onto directory must fail");
        let msg = format!("{err:#}");
        let (cause_part, rb_part) = msg
            .split_once("; rollback failed (")
            .expect("rollback error must preserve primary and rollback chains");
        assert!(
            cause_part.contains("pub fail") && cause_part.contains("inner pub io error"),
            "cause_part={cause_part}"
        );
        assert!(
            rb_part.contains("must be a regular file"),
            "rb_part={rb_part}"
        );
        assert!(msg.contains(&real_bak));
        assert!(tx_dir.join(&real_bak).exists() && tx_dir.join(&j.pub_staged_name).exists());
        assert!(tx_dir.join(&j_name).exists());
        std::fs::remove_dir(&out_priv).unwrap();
        recover_interrupted_keygen(&h).expect("complete interrupted rollback");
        assert_eq!(std::fs::read(&out_priv).unwrap(), b"PRIOR_PRIV");
        assert!(!canon.join("pub.pem").exists());
        assert!(!tx_dir.join(&real_bak).exists() && !tx_dir.join(&j_name).exists());
    }

    #[cfg(unix)]
    #[test]
    fn keygen_rollback_failure_preserves_both_nested_causal_chains() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (h, j_name, j) =
            tx_fixture(&canon, "priv.pem", "pub.pem", b"NP", b"NU", Some(b"PRIOR"));
        let tx_dir = canon.join(".sigil-tx");
        let err = commit_key_pair_with(&h, &j_name, &j, |_, _| {
            std::fs::set_permissions(&tx_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
            Err(anyhow::anyhow!("inner pub io error").context("pub fail"))
        })
        .expect_err("read-only tx dir must fail rollback journal persistence");
        std::fs::set_permissions(&tx_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let msg = format!("{err:#}");
        let (cause_part, rb_part) = msg
            .split_once("; rollback failed (")
            .expect("rollback error must preserve both nested causal chains");
        assert!(
            cause_part.contains("pub fail") && cause_part.contains("inner pub io error"),
            "cause_part={cause_part}"
        );
        let eacces = std::io::Error::from(rustix::io::Errno::ACCESS).to_string();
        assert!(
            rb_part.contains("journal-tmp") && rb_part.contains(&eacces),
            "rb_part={rb_part}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn keygen_crash_after_rollback_restore_never_publishes_staged_public() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (h, j_name, mut j) = tx_fixture(
            &canon,
            "priv.pem",
            "pub.pem",
            b"NEW_PRIV",
            b"NEW_PUB",
            Some(b"PRIOR_PRIV"),
        );
        let tx_dir = canon.join(".sigil-tx");
        std::fs::write(canon.join("pub.pem"), b"OLD_PUB").unwrap();
        j.phase = KeygenPhase::RollingBack;
        std::fs::remove_file(tx_dir.join(j.priv_backup_name.as_ref().unwrap())).unwrap();
        std::fs::remove_file(tx_dir.join(&j.priv_staged_name)).unwrap();
        persist_keygen_journal(&h, &j_name, &j).unwrap();
        recover_interrupted_keygen(&h).expect("complete rollback");
        assert_eq!(
            std::fs::read(canon.join("priv.pem")).unwrap(),
            b"PRIOR_PRIV"
        );
        assert_eq!(std::fs::read(canon.join("pub.pem")).unwrap(), b"OLD_PUB");
        assert!(!tx_dir.join(&j.pub_staged_name).exists() && !tx_dir.join(&j_name).exists());
    }

    #[cfg(unix)]
    #[test]
    fn keygen_fences_separate_dir_pairs_malformed_journal_and_newer_key() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (dir_a, dir_b, dir_c) = (canon.join("a"), canon.join("b"), canon.join("c"));
        for d in [&dir_a, &dir_b, &dir_c] {
            std::fs::create_dir(d).unwrap();
        }
        let (h, j_name, mut j) = tx_fixture_dirs(
            &dir_a,
            &dir_b,
            "priv1.pem",
            "pub1.pem",
            b"NEW_PRIV",
            b"NEW_PUB",
            Some(b"PRIOR_PRIV"),
        );
        persist_keygen_journal(&h, &j_name, &j).unwrap();
        let err_pub = keygen_command(&kg(dir_c.join("priv2.pem"), dir_b.join("pub1.pem")))
            .expect_err("separate-dir pub fence must block priv2 sharing pub1");
        assert!(
            err_pub
                .to_string()
                .contains("conflicting pending keygen fence")
        );
        std::fs::write(dir_a.join(".sigil-tx").join(&j_name), b"{corrupt").unwrap();
        let err_priv = keygen_command(&kg(dir_a.join("priv1.pem"), dir_c.join("pub2.pem")))
            .expect_err("malformed matching journal must fail closed");
        assert!(
            err_priv
                .to_string()
                .contains("conflicting pending keygen journal")
        );
        std::fs::write(dir_a.join("priv1.pem"), b"NEWER_PRIV").unwrap();
        j.phase = KeygenPhase::RollingBack;
        persist_keygen_journal(&h, &j_name, &j).unwrap();
        let err_rb = recover_interrupted_keygen(&h).expect_err("refuse overwriting NEWER_PRIV");
        assert!(
            err_rb
                .to_string()
                .contains("newer unrecognized private key")
        );
        assert_eq!(
            std::fs::read(dir_a.join("priv1.pem")).unwrap(),
            b"NEWER_PRIV"
        );
    }

    #[cfg(unix)]
    #[test]
    fn keygen_recovers_orphan_fence_without_rotating_keys() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (dir_a, dir_b, dir_c) = (canon.join("a"), canon.join("b"), canon.join("c"));
        for d in [&dir_a, &dir_b, &dir_c] {
            std::fs::create_dir(d).unwrap();
        }
        let (priv1, pub1) = (dir_a.join("priv1.pem"), dir_b.join("pub1.pem"));
        std::fs::write(&priv1, b"PRIOR_PRIV").unwrap();
        std::fs::write(&pub1, b"PRIOR_PUB").unwrap();
        let (_h, j_name, _j) = tx_fixture_dirs(
            &dir_a,
            &dir_b,
            "priv1.pem",
            "pub1.pem",
            b"NEW_PRIV",
            b"NEW_PUB",
            None,
        );
        let _ = std::fs::remove_file(dir_a.join(".sigil-tx").join(&j_name));
        assert!(keygen_command(&kg(dir_c.join("priv2.pem"), pub1.clone())).is_err());
        let outcome = recover_keygen_pair(&priv1, &pub1).expect("recover orphan fence cleanly");
        assert!(outcome.recovered);
        assert_eq!(std::fs::read(&priv1).unwrap(), b"PRIOR_PRIV");
        assert_eq!(std::fs::read(&pub1).unwrap(), b"PRIOR_PUB");
        assert!(keygen_command(&kg(dir_c.join("priv2.pem"), pub1)).is_ok());
    }

    #[cfg(unix)]
    fn probe_fs_entry_aliases(dir: &std::path::Path, a: &str, b: &str) -> bool {
        use std::os::unix::fs::MetadataExt;
        let sub = dir.join(format!("probe_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&sub);
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join(a), b"x").unwrap();
        let aliased = match (
            std::fs::symlink_metadata(sub.join(a)),
            std::fs::symlink_metadata(sub.join(b)),
        ) {
            (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
            _ => false,
        };
        let _ = std::fs::remove_dir_all(&sub);
        aliased
    }

    #[cfg(unix)]
    #[test]
    fn keygen_rejects_absent_filesystem_aliases_and_symlink_backup() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        for (idx, (a, b)) in [
            ("Key.pem", "key.pem"),
            ("\u{00e9}.pem", "e\u{0301}.pem"),
            ("k.pem", "\u{212a}.pem"),
        ]
        .into_iter()
        .enumerate()
        {
            let expected_aliased = probe_fs_entry_aliases(&canon, a, b);
            let sub = canon.join(format!("c_{idx}"));
            std::fs::create_dir(&sub).unwrap();
            let res = keygen_command(&kg(sub.join(a), sub.join(b)));
            assert_eq!(res.is_err(), expected_aliased, "pair ({a}, {b})");
        }
        let tmp_priv = canon.join("priv.tmp.pem");
        keygen_command(&kg(tmp_priv.clone(), canon.join("pub.tmp.pem"))).expect(".tmp. ok");
        let (h, j_name, j) = tx_fixture(
            &canon,
            "priv.pem",
            "pub.pem",
            b"N_PR",
            b"N_PU",
            Some(b"P_PR"),
        );
        let bak = canon
            .join(".sigil-tx")
            .join(j.priv_backup_name.as_ref().unwrap());
        std::fs::remove_file(&bak).unwrap();
        std::os::unix::fs::symlink(&tmp_priv, &bak).unwrap();
        persist_keygen_journal(&h, &j_name, &j).unwrap();
        assert!(recover_interrupted_keygen(&h).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn keygen_parent_dir_alias_shares_dest_id_fences_and_recovers() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (upper, other) = (canon.join("Sub"), canon.join("other"));
        std::fs::create_dir(&upper).unwrap();
        std::fs::create_dir(&other).unwrap();
        let aliased = match (
            std::fs::symlink_metadata(&upper),
            std::fs::symlink_metadata(canon.join("sub")),
        ) {
            (Ok(mu), Ok(ml)) => mu.dev() == ml.dev() && mu.ino() == ml.ino(),
            _ => false,
        };
        if !aliased {
            return;
        }
        let (h, jn, j) =
            tx_fixture_dirs(&upper, &upper, "Key.pem", "Pub.pem", b"U_PR", b"U_PU", None);
        persist_keygen_journal(&h, &jn, &j).unwrap();
        assert!(keygen_command(&kg(other.join("priv2.pem"), canon.join("sub/Pub.pem"))).is_err());
        std::fs::rename(
            upper.join(".sigil-tx").join(&j.priv_staged_name),
            upper.join("Key.pem"),
        )
        .unwrap();
        let rec = recover_keygen_pair(&canon.join("sub/key.pem"), &canon.join("sub/pub.pem"))
            .expect("parent dir alias recovers pending pair");
        assert!(rec.recovered);
        assert_eq!(std::fs::read(upper.join("Pub.pem")).unwrap(), b"U_PU");
    }

    #[cfg(unix)]
    #[test]
    fn keygen_rejects_overlapping_and_malformed_marker_filenames() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let tx_dir = canon.join(".sigil-tx");
        let seed_tx = tx_fixture(&canon, "seed_p.pem", "seed_u.pem", b"A", b"B", None);
        drop(seed_tx);
        for bad in [
            "journal.json",
            "pub-fence.json",
            "journal...json",
            "journal.bad.bad.json",
            "pub-fence.bad.bad.json",
        ] {
            std::fs::write(tx_dir.join(bad), b"{}").unwrap();
            let err = keygen_command(&kg(canon.join("p.pem"), canon.join("u.pem")))
                .expect_err("malformed marker must fail closed without panic");
            assert!(
                err.to_string().contains("malformed pending keygen"),
                "unexpected error for {bad}: {err}"
            );
            std::fs::remove_file(tx_dir.join(bad)).unwrap();
        }
    }

    #[cfg(unix)]
    #[test]
    fn keygen_dual_persist_and_cleanup_failure_preserves_both_chains() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().as_raw() == 0 {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (h, j_name, j) = tx_fixture(&canon, "priv.pem", "pub.pem", b"NP", b"NU", None);
        let tx_dir = canon.join(".sigil-tx");
        std::fs::write(tx_dir.join(&j_name), b"{}").unwrap();
        std::fs::set_permissions(&tx_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let err = commit_key_pair_with(&h, &j_name, &j, |_, _| Ok(()))
            .expect_err("read-only tx dir must fail both persist and cleanup");
        std::fs::set_permissions(&tx_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let msg = format!("{err:#}");
        let eacces = std::io::Error::from(rustix::io::Errno::ACCESS).to_string();
        let split_marker = format!("; cleanup for {j_name} also failed (");
        let (primary_part, cleanup_part) = msg
            .split_once(&split_marker)
            .expect("error must preserve both primary and cleanup chains");
        assert!(primary_part.contains("journal-tmp"), "msg={msg}");
        assert!(
            primary_part.contains(&eacces),
            "primary_part={primary_part}"
        );
        assert!(cleanup_part.contains("unlink"), "msg={msg}");
        assert!(
            cleanup_part.contains(&eacces),
            "cleanup_part={cleanup_part}"
        );
    }

    #[cfg(unix)]
    fn copy_tree_with_mode(src: &std::path::Path, dst: &std::path::Path) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(dst).unwrap();
        let mode = std::fs::metadata(src).unwrap().permissions().mode();
        for entry in std::fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let sp = entry.path();
            let dp = dst.join(entry.file_name());
            if entry.file_type().unwrap().is_dir() {
                copy_tree_with_mode(&sp, &dp);
            } else {
                std::fs::copy(&sp, &dp).unwrap();
                let fm = std::fs::metadata(&sp).unwrap().permissions().mode();
                std::fs::set_permissions(&dp, std::fs::Permissions::from_mode(fm)).unwrap();
            }
        }
        std::fs::set_permissions(dst, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn keygen_sentinel_dest_id_survives_remount_and_rejects_corruption() {
        let dir_a = tempfile::tempdir().expect("tempdir a");
        let canon_a = std::fs::canonicalize(dir_a.path()).unwrap();
        let (h, jn, j) = tx_fixture(
            &canon_a,
            "priv.pem",
            "pub.pem",
            b"NEW_PR",
            b"NEW_PU",
            Some(b"OLD_PR"),
        );
        persist_keygen_journal(&h, &jn, &j).unwrap();
        std::fs::rename(
            canon_a.join(".sigil-tx").join(&j.priv_staged_name),
            canon_a.join("priv.pem"),
        )
        .unwrap();
        drop(h);

        let dir_b = tempfile::tempdir().expect("tempdir b");
        let canon_b = std::fs::canonicalize(dir_b.path()).unwrap();
        copy_tree_with_mode(&canon_a, &canon_b);
        let rec = recover_keygen_pair(&canon_b.join("priv.pem"), &canon_b.join("pub.pem"))
            .expect("sentinel dest_id must recover across changed dev/inode");
        assert!(rec.recovered);
        assert_eq!(std::fs::read(canon_b.join("pub.pem")).unwrap(), b"NEW_PU");

        let sentinel = canon_b.join(".sigil-locks/names/priv.pem");
        std::fs::write(&sentinel, b"corrupted-sentinel-id").unwrap();
        let err = keygen_command(&kg(canon_b.join("priv.pem"), canon_b.join("pub.pem")))
            .expect_err("corrupted sentinel id must fail closed");
        assert!(
            err.to_string().contains("corrupted destination id"),
            "err={err}"
        );
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"corrupted-sentinel-id");
    }

    #[cfg(unix)]
    #[test]
    fn resolve_dest_blocks_branching_symlink_dag_and_sibling_chains() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        std::os::unix::fs::symlink(".", canon.join("s15")).unwrap();
        for idx in (0..15).rev() {
            let next = format!("s{}/s{}", idx + 1, idx + 1);
            std::os::unix::fs::symlink(&next, canon.join(format!("s{idx}"))).unwrap();
        }
        let dag_err =
            match crate::cli::delegation::resolve_dest(&canon.join("s0/target.json"), false) {
                Ok(_) => panic!("branching symlink DAG must trigger ELOOP"),
                Err(err) => err,
            };
        assert!(
            dag_err
                .to_string()
                .contains("too many levels of symbolic links"),
            "err={dag_err}"
        );

        std::os::unix::fs::symlink(".", canon.join("loop")).unwrap();
        let mut sibling = canon.clone();
        for _ in 0..41 {
            sibling.push("loop");
        }
        let sib_err =
            match crate::cli::delegation::resolve_dest(&sibling.join("target.json"), false) {
                Ok(_) => panic!("41 sibling symlinks must trigger ELOOP"),
                Err(err) => err,
            };
        assert!(
            sib_err
                .to_string()
                .contains("too many levels of symbolic links"),
            "err={sib_err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn keygen_rejects_non_utf8_marker_bytes() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        for (raw, prefix, kind) in [
            (&b"journal.\xff\xfe.json"[..], "journal.", "journal"),
            (&b"pub-fence.\xff.json"[..], "pub-fence.", "fence"),
            (&b"journal.\x80"[..], "journal.", "journal"),
            (&b"journal.json"[..], "journal.", "journal"),
        ] {
            let err = parse_two_id_marker_bytes(raw, prefix, kind)
                .expect_err("non-UTF-8 or malformed marker must fail closed");
            assert!(
                err.to_string()
                    .contains(&format!("malformed pending keygen {kind}")),
                "err={err}"
            );
        }
        assert!(
            parse_two_id_marker_bytes(b"unrelated.\xff", "journal.", "journal")
                .unwrap()
                .is_none()
        );

        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let seed = tx_fixture(&canon, "seed_p.pem", "seed_u.pem", b"A", b"B", None);
        drop(seed);
        let bad_name = OsStr::from_bytes(b"journal.\xff.json");
        if std::fs::write(canon.join(".sigil-tx").join(bad_name), b"{}").is_ok() {
            let err = keygen_command(&kg(canon.join("p.pem"), canon.join("u.pem")))
                .expect_err("live non-UTF-8 journal file must fail closed");
            assert!(
                err.to_string().contains("malformed pending keygen journal"),
                "err={err}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn keygen_rejects_live_malformed_fence_and_cleans_orphan_staging() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (h, _, j) = tx_fixture(&canon, "p.pem", "u.pem", b"P", b"U", None);
        let tx = canon.join(".sigil-tx");
        std::fs::remove_file(tx.join(&j.priv_staged_name)).unwrap();
        std::fs::remove_file(tx.join(&j.pub_staged_name)).unwrap();
        std::fs::remove_file(tx.join(&j.pub_fence_name)).unwrap();
        for bad in [
            OsStr::new("pub-fence.bad.bad.json"),
            OsStr::from_bytes(b"pub-fence.\xff.json"),
        ] {
            if std::fs::write(tx.join(bad), b"{}").is_ok() {
                let err = keygen_command(&kg(canon.join("p.pem"), canon.join("u.pem")))
                    .expect_err("malformed fence must fail closed");
                assert!(
                    err.to_string().contains("malformed pending keygen fence"),
                    "err={err}"
                );
                std::fs::remove_file(tx.join(bad)).unwrap();
            }
        }
        let pair_tag = keygen_pair_tag(&h.priv_dest.dest_id, &h.pub_dest.dest_id);
        let orphan_pub = tx.join(format!("pub-staged.{pair_tag}.orphan"));
        let mut raw_bytes = format!("pub-staged.{pair_tag}.").into_bytes();
        raw_bytes.push(0xff);
        let raw_orphan = tx.join(OsStr::from_bytes(&raw_bytes));
        std::fs::write(tx.join(&j.pub_fence_name), r#"{"out_public_name":"u.pem"}"#).unwrap();
        std::fs::write(&orphan_pub, b"orphan").unwrap();
        let raw_created = std::fs::write(&raw_orphan, b"raw-orphan").is_ok();
        let rec = recover_keygen_pair(&canon.join("p.pem"), &canon.join("u.pem")).unwrap();
        assert!(rec.recovered);
        assert!(!tx.join(&j.pub_fence_name).exists() && !orphan_pub.exists());
        assert!(!raw_created || !raw_orphan.exists());
    }

    #[cfg(unix)]
    #[test]
    fn keygen_empty_sentinel_with_pending_markers_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (h, jn, j) = tx_fixture(&canon, "priv.pem", "pub.pem", b"NP", b"NU", None);
        persist_keygen_journal(&h, &jn, &j).unwrap();
        drop(h);
        let priv_sentinel = canon.join(".sigil-locks/names/priv.pem");
        std::fs::write(&priv_sentinel, b"").unwrap();
        for res in [
            recover_keygen_pair(&canon.join("priv.pem"), &canon.join("pub.pem")).map(|_| ()),
            keygen_command(&kg(canon.join("priv.pem"), canon.join("pub.pem"))).map(|_| ()),
        ] {
            let err = res.expect_err("empty sentinel with pending journal must fail closed");
            assert!(err.to_string().contains("empty lock sentinel"), "err={err}");
            assert!(std::fs::read(&priv_sentinel).unwrap().is_empty());
        }
        let (d1, d2) = (canon.join("d1"), canon.join("d2"));
        std::fs::create_dir(&d1).unwrap();
        std::fs::create_dir(&d2).unwrap();
        let (hx, jnx, jx) = tx_fixture_dirs(&d1, &d2, "p.pem", "u.pem", b"P2", b"U2", None);
        persist_keygen_journal(&hx, &jnx, &jx).unwrap();
        drop(hx);
        let pub_sentinel = d2.join(".sigil-locks/names/u.pem");
        std::fs::write(&pub_sentinel, b"").unwrap();
        let err = recover_keygen_pair(&d1.join("p.pem"), &d2.join("u.pem"))
            .expect_err("empty pub sentinel with pending fence must fail closed");
        assert!(err.to_string().contains("empty lock sentinel"), "err={err}");
        assert!(
            err.to_string().contains("pending keygen fence"),
            "err={err}"
        );
        assert!(std::fs::read(&pub_sentinel).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn keygen_rejects_foreign_markers_with_empty_or_unsafe_body_names() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (p, u) = (canon.join("p.pem"), canon.join("u.pem"));
        keygen_command(&kg(p.clone(), u.clone())).unwrap();
        let tx = canon.join(".sigil-tx");
        let (f1, f2) = (&"1".repeat(32), &"2".repeat(32));
        let fence = tx.join(format!("pub-fence.{f2}.{f1}.json"));
        for body in ["{}", r#"{"out_public_name":"../escape"}"#] {
            std::fs::write(&fence, body).unwrap();
            let err = keygen_command(&kg(p.clone(), u.clone())).unwrap_err();
            assert!(
                err.to_string().contains("missing valid out_public_name"),
                "err={err}"
            );
        }
        std::fs::remove_file(&fence).unwrap();
        let (_h, jn, mut j) = tx_fixture(&canon, "p.pem", "u.pem", b"P", b"U", None);
        drop(_h);
        std::fs::remove_file(tx.join(&j.priv_staged_name)).unwrap();
        std::fs::remove_file(tx.join(&j.pub_staged_name)).unwrap();
        std::fs::remove_file(tx.join(&j.pub_fence_name)).unwrap();
        let foreign_j = tx.join(format!("journal.{f1}.{f2}.json"));
        j.out_private_dest_id = f1.clone();
        j.out_public_dest_id = f2.clone();
        j.out_private_name = "../escape".to_string();
        let _ = jn;
        std::fs::write(&foreign_j, serde_json::to_vec(&j).unwrap()).unwrap();
        let err = keygen_command(&kg(p, u)).unwrap_err();
        assert!(
            err.to_string().contains("unsafe destination filename"),
            "err={err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn keygen_split_dir_pending_journal_allows_unrelated_shared_basename() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (d_a, d_b, d_c) = (canon.join("a"), canon.join("b"), canon.join("c"));
        for d in [&d_a, &d_b, &d_c] {
            std::fs::create_dir(d).unwrap();
        }
        let (h, jn, j) = tx_fixture_dirs(&d_a, &d_b, "priv1.pem", "shared.pem", b"P1", b"U1", None);
        persist_keygen_journal(&h, &jn, &j).unwrap();
        drop(h);
        let rec = recover_keygen_pair(&d_a.join("shared.pem"), &d_c.join("pub2.pem")).unwrap();
        assert!(!rec.recovered);
        keygen_command(&kg(d_a.join("shared.pem"), d_c.join("pub2.pem")))
            .expect("unrelated shared basename in priv dir must not be blocked");
        let err = keygen_command(&kg(d_b.join("shared.pem"), d_c.join("pub3.pem")))
            .expect_err("actual pending public target in dir B must still be fenced");
        assert!(
            err.to_string().contains("conflicting pending keygen fence"),
            "err={err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn keygen_recovers_pre_fence_orphan_staging_and_handles_non_utf8_hints() {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;
        let bad_parent = std::path::PathBuf::from(OsString::from_vec(b"/tmp/bad\xffdir".to_vec()));
        let bytes = build_pub_fence_payload(
            &bad_parent,
            std::ffi::OsStr::new("priv.pem"),
            &bad_parent,
            std::ffi::OsStr::new("pub.pem"),
        )
        .expect("non-UTF-8 parent path hint must serialize cleanly");
        let val: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(val["out_public_name"], "pub.pem");

        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let (p, u) = (canon.join("p.pem"), canon.join("u.pem"));
        let (h, _jn, j) = tx_fixture(&canon, "p.pem", "u.pem", b"NP", b"NU", Some(b"OLD"));
        drop(h);
        let tx = canon.join(".sigil-tx");
        std::fs::remove_file(tx.join(&j.pub_fence_name)).unwrap();
        let rec = recover_keygen_pair(&p, &u).unwrap();
        assert!(rec.recovered, "pre-fence orphan staging must be recovered");
        assert!(!tx.join(&j.priv_staged_name).exists());
        assert!(!tx.join(&j.pub_staged_name).exists());
        assert!(!tx.join(j.priv_backup_name.unwrap()).exists());
        assert!(!recover_keygen_pair(&p, &u).unwrap().recovered);
    }

    #[cfg(unix)]
    #[test]
    fn lease_revoke_blocks_unicode_and_dotdot_symlinks_into_reserved_dirs() {
        let dir = tempfile::tempdir().expect("tempdir");
        let canon = std::fs::canonicalize(dir.path()).unwrap();
        let existing = canon.join("existing");
        std::fs::create_dir(&existing).unwrap();
        let root_fd = crate::cli::delegation::resolve_dest(&canon.join("seed.json"), false)
            .unwrap()
            .dir_fd;
        let _ =
            crate::cli::delegation::open_verified_subdir(&root_fd, &canon, ".sigil-locks").unwrap();
        let _ =
            crate::cli::delegation::open_verified_subdir(&root_fd, &canon, ".sigil-tx").unwrap();
        let link_dir = existing.join("alias-locks");
        std::os::unix::fs::symlink(canon.join(".sigil-locks"), &link_dir).unwrap();

        for target in [
            existing.join("missing/../alias-locks/newsub/rev.json"),
            canon.join(".\u{017f}igil-tx/infiltrated.json"),
            canon.join(".sigil-loc\u{212a}s/infiltrated2.json"),
        ] {
            let err = crate::cli::delegation::lease_revoke_command(&LeaseRevokeCommand {
                registry: target.clone(),
                lease_id: "l-1".to_string(),
                parent_id: None,
                advance_epoch: false,
                out: None,
            })
            .expect_err("reserved dir alias or dotdot symlink must be rejected");
            assert!(
                err.to_string().contains("reserved lock/tx directory"),
                "err={err}"
            );
        }
        assert!(!canon.join(".sigil-locks/newsub").exists());
        assert!(!canon.join(".sigil-tx/infiltrated.json").exists());
        assert!(!canon.join(".sigil-locks/infiltrated2.json").exists());
    }
}
