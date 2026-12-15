use super::keygen_recovery::{commit_key_pair_with, recover_interrupted_keygen};
use super::keygen_tx::{
    KeygenJournal, KeygenPhase, KeygenTxHandles, MAX_KEY_FILE_BYTES, check_os_str_dest_valid,
    keygen_journal_name, keygen_pair_tag, keygen_pub_fence_name, lock_and_open_pair, sha256_hex,
};
use crate::cli::helpers::{LoadedSigner, harden_process_memory};
use crate::cli::types::*;
use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use sigil_core::signing::ReceiptSigner;
use std::fs;

#[derive(Debug, Serialize)]
pub struct KeygenOutcome {
    pub key_id: String,
    pub verification_key_hex: String,
    pub private_key_path: String,
    pub public_key_path: String,
}

#[derive(Debug, Serialize)]
pub struct KeygenRecoveryOutcome {
    pub recovered: bool,
    pub private_key_path: String,
    pub public_key_path: String,
}

#[cfg(unix)]
pub fn recover_keygen_pair(
    priv_path: &std::path::Path,
    pub_path: &std::path::Path,
) -> Result<KeygenRecoveryOutcome> {
    let (handles, _locks) = lock_and_open_pair(priv_path, pub_path)?;
    let recovered = recover_interrupted_keygen(&handles)?;
    Ok(KeygenRecoveryOutcome {
        recovered,
        private_key_path: priv_path.display().to_string(),
        public_key_path: pub_path.display().to_string(),
    })
}

#[cfg(not(unix))]
pub fn recover_keygen_pair(
    _priv_path: &std::path::Path,
    _pub_path: &std::path::Path,
) -> Result<KeygenRecoveryOutcome> {
    Err(anyhow!(
        "crash-safe descriptor-confined keygen recovery requires a Unix host"
    ))
}

#[cfg(unix)]
pub fn keygen_command(command: &KeygenCommand) -> Result<KeygenOutcome> {
    if command.recover_only {
        return Err(anyhow!(
            "keygen_command cannot be called with recover_only=true; use recover_keygen_pair"
        ));
    }
    if command.authenticated_encryption && command.encrypt_passphrase_file.is_none() {
        return Err(anyhow!(
            "--authenticated-encryption requires --encrypt-passphrase-file"
        ));
    }
    harden_process_memory()?;
    let (handles, _locks) = lock_and_open_pair(&command.out_private, &command.out_public)?;
    recover_interrupted_keygen(&handles)?;

    let signer = LoadedSigner::generate(command.algorithm)?;
    let passphrase = command
        .encrypt_passphrase_file
        .as_deref()
        .map(crate::cli::helpers::read_passphrase_file_zeroizing)
        .transpose()?;
    let journal_name = keygen_journal_name(&handles.priv_dest.dest_id, &handles.pub_dest.dest_id);
    let journal = prepare_keygen_journal(
        &handles,
        &signer,
        passphrase.as_deref().map(String::as_str),
        command.authenticated_encryption,
    )?;
    commit_key_pair_with(&handles, &journal_name, &journal, |h, j| {
        crate::cli::delegation::rename_entry_at(
            &h.pub_tx_fd,
            std::ffi::OsStr::new(&j.pub_staged_name),
            &h.pub_dest.dir_fd,
            std::ffi::OsStr::new(&j.out_public_name),
        )
    })?;

    Ok(KeygenOutcome {
        key_id: signer.key_id(),
        verification_key_hex: signer.verification_key_hex(),
        private_key_path: command.out_private.display().to_string(),
        public_key_path: command.out_public.display().to_string(),
    })
}

#[cfg(not(unix))]
pub fn keygen_command(_command: &KeygenCommand) -> Result<KeygenOutcome> {
    Err(anyhow!(
        "crash-safe descriptor-confined keygen requires a Unix host"
    ))
}

#[cfg(unix)]
fn backup_existing_key_at(
    src_dir_fd: &fs::File,
    src_name: &std::ffi::OsStr,
    tx_fd: &fs::File,
    tx_display: &std::path::Path,
    prefix: &str,
    private: bool,
) -> Result<Option<(String, String)>> {
    match crate::cli::delegation::read_regular_at(src_dir_fd, src_name, MAX_KEY_FILE_BYTES)? {
        Some(existing) => {
            let digest = sha256_hex(&existing);
            let staged = crate::cli::delegation::stage_file_in_dir_fd(
                tx_fd, tx_display, prefix, &existing, private,
            )?;
            Ok(Some((staged, digest)))
        }
        None => Ok(None),
    }
}

#[cfg(unix)]
fn backup_key_pair_at(
    h: &KeygenTxHandles,
    pair_tag: &str,
) -> Result<(Option<String>, Option<String>, Option<String>)> {
    let priv_bak = backup_existing_key_at(
        &h.priv_dest.dir_fd,
        &h.priv_dest.file_name,
        &h.priv_tx_fd,
        &h.priv_dest.canon_parent.join(".sigil-tx"),
        &format!("priv-backup.{pair_tag}"),
        true,
    )?;
    let (priv_backup_name, prior_priv_sha256) = match priv_bak {
        Some((n, d)) => (Some(n), Some(d)),
        None => (None, None),
    };
    let pub_backup_name = backup_existing_key_at(
        &h.pub_dest.dir_fd,
        &h.pub_dest.file_name,
        &h.pub_tx_fd,
        &h.pub_dest.canon_parent.join(".sigil-tx"),
        &format!("pub-backup.{pair_tag}"),
        true,
    )
    .inspect_err(|_| cleanup_stage_names(h, None, None, priv_backup_name.as_deref(), None, None))?
    .map(|(n, _)| n);
    Ok((priv_backup_name, prior_priv_sha256, pub_backup_name))
}

#[cfg(unix)]
fn prepare_keygen_journal(
    h: &KeygenTxHandles,
    signer: &LoadedSigner,
    passphrase: Option<&str>,
    authenticated_encryption: bool,
) -> Result<KeygenJournal> {
    let private_pem = match (passphrase, authenticated_encryption) {
        (Some(pass), true) => signer.to_authenticated_pkcs8_pem(pass)?,
        (Some(pass), false) => signer.to_encrypted_pkcs8_pem(pass)?,
        (None, _) => signer.to_pkcs8_pem()?,
    };
    let public_pem = signer.public_key_pem()?;
    let pair_tag = keygen_pair_tag(&h.priv_dest.dest_id, &h.pub_dest.dest_id);
    let out_private_name = check_os_str_dest_valid(&h.priv_dest.file_name)?;
    let out_public_name = check_os_str_dest_valid(&h.pub_dest.file_name)?;
    let (priv_backup_name, prior_priv_sha256, pub_backup_name) = backup_key_pair_at(h, &pair_tag)?;
    let (priv_staged_name, pub_staged_name) =
        stage_key_pair_at(h, &pair_tag, &private_pem, &public_pem).inspect_err(|_| {
            let pb = priv_backup_name.as_deref();
            let ub = pub_backup_name.as_deref();
            cleanup_stage_names(h, None, None, pb, ub, None);
        })?;
    let pub_fence_name = keygen_pub_fence_name(&h.pub_dest.dest_id, &h.priv_dest.dest_id);
    if let Err(err) = write_pub_fence_at(h, &pub_fence_name) {
        let (pb, ub) = (priv_backup_name.as_deref(), pub_backup_name.as_deref());
        cleanup_stage_names(
            h,
            Some(&priv_staged_name),
            Some(&pub_staged_name),
            pb,
            ub,
            Some(&pub_fence_name),
        );
        return Err(err);
    }
    let same_parent_dir = Some(
        crate::cli::delegation::fd_dev_ino(&h.priv_dest.dir_fd)?
            == crate::cli::delegation::fd_dev_ino(&h.pub_dest.dir_fd)?,
    );
    Ok(KeygenJournal {
        phase: KeygenPhase::CommitPending,
        out_private_dest_id: h.priv_dest.dest_id.clone(),
        out_public_dest_id: h.pub_dest.dest_id.clone(),
        out_private_name,
        out_public_name,
        same_parent_dir,
        priv_staged_name,
        pub_staged_name,
        priv_backup_name,
        pub_backup_name,
        pub_fence_name,
        priv_sha256: sha256_hex(private_pem.as_bytes()),
        pub_sha256: sha256_hex(public_pem.as_bytes()),
        prior_priv_sha256,
    })
}

#[cfg(unix)]
fn cleanup_stage_names(
    h: &KeygenTxHandles,
    priv_staged: Option<&str>,
    pub_staged: Option<&str>,
    priv_backup: Option<&str>,
    pub_backup: Option<&str>,
    pub_fence: Option<&str>,
) {
    for name in [priv_staged, priv_backup].into_iter().flatten() {
        let _ =
            crate::cli::delegation::unlink_if_exists_at(&h.priv_tx_fd, std::ffi::OsStr::new(name));
    }
    for name in [pub_staged, pub_backup, pub_fence].into_iter().flatten() {
        let _ =
            crate::cli::delegation::unlink_if_exists_at(&h.pub_tx_fd, std::ffi::OsStr::new(name));
    }
}

#[cfg(any(unix, test))]
pub(in crate::cli) fn build_pub_fence_payload(
    priv_parent: &std::path::Path,
    priv_name: &std::ffi::OsStr,
    pub_parent: &std::path::Path,
    pub_name: &std::ffi::OsStr,
) -> Result<Vec<u8>> {
    let priv_hint = priv_parent.join(priv_name).to_string_lossy().into_owned();
    let pub_hint = pub_parent.join(pub_name).to_string_lossy().into_owned();
    Ok(serde_json::to_vec(&serde_json::json!({
        "out_private_name": priv_name.to_string_lossy().into_owned(),
        "out_public_name": pub_name.to_string_lossy().into_owned(),
        "out_private_hint": priv_hint,
        "out_public_hint": pub_hint,
    }))?)
}

#[cfg(unix)]
fn write_pub_fence_at(h: &KeygenTxHandles, fence_name: &str) -> Result<()> {
    let payload = build_pub_fence_payload(
        &h.priv_dest.canon_parent,
        &h.priv_dest.file_name,
        &h.pub_dest.canon_parent,
        &h.pub_dest.file_name,
    )?;
    let tx_display = h.pub_dest.canon_parent.join(".sigil-tx");
    crate::cli::delegation::write_entry_atomic_at(
        &h.pub_tx_fd,
        &tx_display,
        "fence-tmp",
        fence_name,
        &payload,
        true,
    )
}

#[cfg(unix)]
fn stage_key_pair_at(
    h: &KeygenTxHandles,
    pair_tag: &str,
    private_pem: &str,
    public_pem: &str,
) -> Result<(String, String)> {
    let priv_tx_display = h.priv_dest.canon_parent.join(".sigil-tx");
    let pub_tx_display = h.pub_dest.canon_parent.join(".sigil-tx");
    let priv_name = crate::cli::delegation::stage_file_in_dir_fd(
        &h.priv_tx_fd,
        &priv_tx_display,
        &format!("priv-staged.{pair_tag}"),
        private_pem.as_bytes(),
        true,
    )?;
    let pub_name = crate::cli::delegation::stage_file_in_dir_fd(
        &h.pub_tx_fd,
        &pub_tx_display,
        &format!("pub-staged.{pair_tag}"),
        public_pem.as_bytes(),
        false,
    )
    .inspect_err(|_| {
        let _ = crate::cli::delegation::unlink_if_exists_at(
            &h.priv_tx_fd,
            std::ffi::OsStr::new(&priv_name),
        );
    })?;
    Ok((priv_name, pub_name))
}

pub fn restrict_private_key_permissions(path: &std::path::Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .with_context(|| format!("set 0600 permissions on {}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}
