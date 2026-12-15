use crate::cli::commands::*;
use crate::cli::types::*;

pub(super) fn kg(out_private: std::path::PathBuf, out_public: std::path::PathBuf) -> KeygenCommand {
    KeygenCommand {
        out_private,
        out_public,
        algorithm: KeyAlgorithmArg::EcdsaP384,
        encrypt_passphrase_file: None,
        authenticated_encryption: false,
        recover_only: false,
    }
}

#[cfg(unix)]
pub(super) fn open_locked_tx_handles(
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
pub(super) fn tx_fixture_dirs(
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
    let pub_fence = keygen_pub_fence_name(&handles.pub_dest.dest_id, &handles.priv_dest.dest_id);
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
pub(super) fn tx_fixture(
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
