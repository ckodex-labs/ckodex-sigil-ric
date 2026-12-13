#![cfg(unix)]

use super::tx_fixtures::{kg, tx_fixture, tx_fixture_dirs};
use crate::cli::commands::*;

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
    let (h, jn, j) = tx_fixture_dirs(&upper, &upper, "Key.pem", "Pub.pem", b"U_PR", b"U_PU", None);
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

#[test]
fn resolve_dest_blocks_branching_symlink_dag_and_sibling_chains() {
    let dir = tempfile::tempdir().expect("tempdir");
    let canon = std::fs::canonicalize(dir.path()).unwrap();
    std::os::unix::fs::symlink(".", canon.join("s15")).unwrap();
    for idx in (0..15).rev() {
        let next = format!("s{}/s{}", idx + 1, idx + 1);
        std::os::unix::fs::symlink(&next, canon.join(format!("s{idx}"))).unwrap();
    }
    let dag_err = match crate::cli::delegation::resolve_dest(&canon.join("s0/target.json"), false) {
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
    let sib_err = match crate::cli::delegation::resolve_dest(&sibling.join("target.json"), false) {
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
