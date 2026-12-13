#![cfg(unix)]

use super::tx_fixtures::{kg, tx_fixture, tx_fixture_dirs};
use crate::cli::commands::*;
use crate::cli::types::*;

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

#[test]
fn lease_revoke_blocks_unicode_and_dotdot_symlinks_into_reserved_dirs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let canon = std::fs::canonicalize(dir.path()).unwrap();
    let existing = canon.join("existing");
    std::fs::create_dir(&existing).unwrap();
    let root_fd = crate::cli::delegation::resolve_dest(&canon.join("seed.json"), false)
        .unwrap()
        .dir_fd;
    let _ = crate::cli::delegation::open_verified_subdir(&root_fd, &canon, ".sigil-locks").unwrap();
    let _ = crate::cli::delegation::open_verified_subdir(&root_fd, &canon, ".sigil-tx").unwrap();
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
