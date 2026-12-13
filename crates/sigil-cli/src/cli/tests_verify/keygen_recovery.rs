#![cfg(unix)]

use super::tx_fixtures::{kg, tx_fixture, tx_fixture_dirs};
use crate::cli::commands::*;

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
    assert!(commit_key_pair_with(&h, &j_name, &j, |_, _| Err(anyhow::anyhow!("boom"))).is_err());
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

#[test]
fn keygen_rollback_failure_preserves_both_nested_causal_chains() {
    use std::os::unix::fs::PermissionsExt;
    if rustix::process::geteuid().as_raw() == 0 {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let canon = std::fs::canonicalize(dir.path()).unwrap();
    let (h, j_name, j) = tx_fixture(&canon, "priv.pem", "pub.pem", b"NP", b"NU", Some(b"PRIOR"));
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
