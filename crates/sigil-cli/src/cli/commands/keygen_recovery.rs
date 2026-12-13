#[cfg(unix)]
use super::keygen_fencing::{check_no_conflicting_pending_tx, validate_journal};
#[cfg(unix)]
use super::keygen_tx::{
    KeygenJournal, KeygenPhase, KeygenTxHandles, MAX_JOURNAL_BYTES, MAX_KEY_FILE_BYTES,
    keygen_journal_name, keygen_pair_tag, keygen_pub_fence_name, persist_keygen_journal,
    sha256_hex,
};
#[cfg(unix)]
use anyhow::{Context, Result, anyhow};

#[cfg(unix)]
fn cleanup_orphan_fence_and_staging(
    h: &KeygenTxHandles,
    pair_tag: &str,
    own_fence: &str,
) -> Result<bool> {
    use std::os::unix::ffi::OsStrExt;
    let mut removed_any = false;
    let priv_st = format!("priv-staged.{pair_tag}.");
    let priv_bak = format!("priv-backup.{pair_tag}.");
    for entry in crate::cli::delegation::list_entry_names_at(&h.priv_tx_fd)? {
        let bytes = entry.as_bytes();
        if bytes.starts_with(priv_st.as_bytes()) || bytes.starts_with(priv_bak.as_bytes()) {
            crate::cli::delegation::unlink_if_exists_at(&h.priv_tx_fd, &entry)?;
            removed_any = true;
        }
    }
    let pub_st = format!("pub-staged.{pair_tag}.");
    let pub_bak = format!("pub-backup.{pair_tag}.");
    for entry in crate::cli::delegation::list_entry_names_at(&h.pub_tx_fd)? {
        let bytes = entry.as_bytes();
        if bytes == own_fence.as_bytes()
            || bytes.starts_with(pub_st.as_bytes())
            || bytes.starts_with(pub_bak.as_bytes())
        {
            crate::cli::delegation::unlink_if_exists_at(&h.pub_tx_fd, &entry)?;
            removed_any = true;
        }
    }
    if removed_any {
        h.priv_tx_fd.sync_all().context("sync priv tx dir")?;
        h.pub_tx_fd.sync_all().context("sync pub tx dir")?;
    }
    Ok(removed_any)
}

#[cfg(unix)]
pub(in crate::cli) fn recover_interrupted_keygen(h: &KeygenTxHandles) -> Result<bool> {
    let pair_tag = keygen_pair_tag(&h.priv_dest.dest_id, &h.pub_dest.dest_id);
    let journal_name = keygen_journal_name(&h.priv_dest.dest_id, &h.pub_dest.dest_id);
    let own_fence = keygen_pub_fence_name(&h.pub_dest.dest_id, &h.priv_dest.dest_id);
    check_no_conflicting_pending_tx(h, &journal_name, &own_fence)?;
    let Some(bytes) = crate::cli::delegation::read_regular_at(
        &h.priv_tx_fd,
        std::ffi::OsStr::new(&journal_name),
        MAX_JOURNAL_BYTES,
    )?
    else {
        let fence_os = std::ffi::OsStr::new(&own_fence);
        crate::cli::delegation::ensure_regular_if_present_at(&h.pub_tx_fd, fence_os)?;
        return cleanup_orphan_fence_and_staging(h, &pair_tag, &own_fence);
    };
    let j: KeygenJournal = serde_json::from_slice(&bytes)
        .with_context(|| format!("parse keygen journal {journal_name}"))?;
    validate_journal(h, &journal_name, &j)?;
    recover_journal_entry(h, &journal_name, &j)?;
    Ok(true)
}

#[cfg(unix)]
fn cleanup_journal_then_tx(
    h: &KeygenTxHandles,
    journal_name: &str,
    j: &KeygenJournal,
) -> Result<()> {
    crate::cli::delegation::unlink_if_exists_at(&h.priv_tx_fd, std::ffi::OsStr::new(journal_name))?;
    h.priv_tx_fd
        .sync_all()
        .context("sync priv tx dir after journal unlink")?;
    crate::cli::delegation::unlink_if_exists_at(
        &h.priv_tx_fd,
        std::ffi::OsStr::new(&j.priv_staged_name),
    )?;
    if let Some(ref b) = j.priv_backup_name {
        crate::cli::delegation::unlink_if_exists_at(&h.priv_tx_fd, std::ffi::OsStr::new(b))?;
    }
    crate::cli::delegation::unlink_if_exists_at(
        &h.pub_tx_fd,
        std::ffi::OsStr::new(&j.pub_staged_name),
    )?;
    if let Some(ref b) = j.pub_backup_name {
        crate::cli::delegation::unlink_if_exists_at(&h.pub_tx_fd, std::ffi::OsStr::new(b))?;
    }
    crate::cli::delegation::unlink_if_exists_at(
        &h.pub_tx_fd,
        std::ffi::OsStr::new(&j.pub_fence_name),
    )?;
    h.priv_tx_fd.sync_all().context("sync priv tx dir")?;
    h.pub_tx_fd.sync_all().context("sync pub tx dir")?;
    Ok(())
}

#[cfg(unix)]
fn sync_private_commit(h: &KeygenTxHandles) -> Result<()> {
    h.priv_dest
        .lock_names_fd
        .sync_all()
        .context("sync priv lock names dir")?;
    h.priv_dest
        .dir_fd
        .sync_all()
        .with_context(|| format!("sync private dir {}", h.priv_dest.canon_parent.display()))?;
    h.priv_tx_fd.sync_all().context("sync priv tx dir")?;
    Ok(())
}

#[cfg(unix)]
fn sync_public_commit(h: &KeygenTxHandles) -> Result<()> {
    h.pub_dest
        .lock_names_fd
        .sync_all()
        .context("sync pub lock names dir")?;
    h.pub_dest
        .dir_fd
        .sync_all()
        .with_context(|| format!("sync public dir {}", h.pub_dest.canon_parent.display()))?;
    h.pub_tx_fd.sync_all().context("sync pub tx dir")?;
    Ok(())
}

#[cfg(unix)]
fn sync_commit_parents(h: &KeygenTxHandles) -> Result<()> {
    sync_private_commit(h)?;
    sync_public_commit(h)?;
    Ok(())
}

#[cfg(unix)]
fn try_roll_forward_public(
    h: &KeygenTxHandles,
    journal_name: &str,
    j: &KeygenJournal,
) -> Result<()> {
    let live_priv = crate::cli::delegation::read_regular_at(
        &h.priv_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_private_name),
        MAX_KEY_FILE_BYTES,
    )?;
    if live_priv.is_none_or(|b| sha256_hex(&b) != j.priv_sha256) {
        let msg = format!(
            "live private key {} does not match journal",
            j.out_private_name
        );
        return rollback_private_commit(h, journal_name, j, anyhow!("{msg}"));
    }
    let staged_pub = crate::cli::delegation::read_regular_at(
        &h.pub_tx_fd,
        std::ffi::OsStr::new(&j.pub_staged_name),
        MAX_KEY_FILE_BYTES,
    )?;
    if staged_pub.is_none_or(|b| sha256_hex(&b) != j.pub_sha256) {
        let msg = format!(
            "staged public key {} failed digest check",
            j.pub_staged_name
        );
        return rollback_private_commit(h, journal_name, j, anyhow!("{msg}"));
    }
    match crate::cli::delegation::rename_entry_at(
        &h.pub_tx_fd,
        std::ffi::OsStr::new(&j.pub_staged_name),
        &h.pub_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_public_name),
    ) {
        Ok(()) => {
            sync_public_commit(h)?;
            cleanup_journal_then_tx(h, journal_name, j)
        }
        Err(pub_err) => {
            let msg = format!("recover interrupted public key {}", j.out_public_name);
            rollback_private_commit(h, journal_name, j, pub_err.context(msg))
        }
    }
}

#[cfg(unix)]
fn recover_journal_entry(h: &KeygenTxHandles, journal_name: &str, j: &KeygenJournal) -> Result<()> {
    if j.phase == KeygenPhase::RollingBack {
        return complete_rollback(h, journal_name, j);
    }
    let live_priv_is_new = crate::cli::delegation::read_regular_at(
        &h.priv_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_private_name),
        MAX_KEY_FILE_BYTES,
    )?
    .is_some_and(|b| sha256_hex(&b) == j.priv_sha256);
    if !live_priv_is_new {
        if crate::cli::delegation::is_regular_at(
            &h.priv_tx_fd,
            std::ffi::OsStr::new(&j.priv_staged_name),
        )? {
            return cleanup_journal_then_tx(h, journal_name, j);
        }
        return complete_rollback(h, journal_name, j);
    }
    sync_private_commit(h)?;
    if let Some(pub_bytes) = crate::cli::delegation::read_regular_at(
        &h.pub_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_public_name),
        MAX_KEY_FILE_BYTES,
    )? && sha256_hex(&pub_bytes) == j.pub_sha256
    {
        sync_public_commit(h)?;
        return cleanup_journal_then_tx(h, journal_name, j);
    }
    if crate::cli::delegation::is_regular_at(
        &h.pub_tx_fd,
        std::ffi::OsStr::new(&j.pub_staged_name),
    )? {
        return try_roll_forward_public(h, journal_name, j);
    }
    rollback_private_commit(
        h,
        journal_name,
        j,
        anyhow!(
            "public key {} does not match incomplete journal",
            j.out_public_name
        ),
    )
}

#[cfg(unix)]
fn abort_with_cleanup(
    h: &KeygenTxHandles,
    journal_name: &str,
    j: &KeygenJournal,
    primary_err: anyhow::Error,
) -> anyhow::Error {
    match cleanup_journal_then_tx(h, journal_name, j) {
        Ok(()) => primary_err,
        Err(clean_err) => anyhow!(
            "{primary_err:#}; cleanup for {journal_name} also failed ({clean_err:#}); recovery artifacts may remain"
        ),
    }
}

#[cfg(unix)]
pub(in crate::cli) fn commit_key_pair_with<F>(
    h: &KeygenTxHandles,
    journal_name: &str,
    j: &KeygenJournal,
    mut rename_pub: F,
) -> Result<()>
where
    F: FnMut(&KeygenTxHandles, &KeygenJournal) -> Result<()>,
{
    if let Err(err) = sync_commit_parents(h) {
        return Err(abort_with_cleanup(h, journal_name, j, err));
    }
    if let Err(err) = persist_keygen_journal(h, journal_name, j) {
        return Err(abort_with_cleanup(h, journal_name, j, err));
    }
    if let Err(err) = crate::cli::delegation::rename_entry_at(
        &h.priv_tx_fd,
        std::ffi::OsStr::new(&j.priv_staged_name),
        &h.priv_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_private_name),
    ) {
        let primary = err.context(format!("commit private key {}", j.out_private_name));
        return Err(abort_with_cleanup(h, journal_name, j, primary));
    }
    if let Err(err) = sync_private_commit(h) {
        return rollback_private_commit(h, journal_name, j, err);
    }
    if let Err(err) = rename_pub(h, j) {
        return rollback_private_commit(
            h,
            journal_name,
            j,
            err.context(format!("commit public key {}", j.out_public_name)),
        );
    }
    sync_public_commit(h)?;
    cleanup_journal_then_tx(h, journal_name, j)?;
    Ok(())
}

#[cfg(unix)]
fn restore_from_backup_at(h: &KeygenTxHandles, j: &KeygenJournal, backup_name: &str) -> Result<()> {
    let expected = j
        .prior_priv_sha256
        .as_deref()
        .ok_or_else(|| anyhow!("missing prior_priv_sha256 in rollback journal"))?;
    let bak_os = std::ffi::OsStr::new(backup_name);
    let live_os = std::ffi::OsStr::new(&j.out_private_name);
    if let Some(bak_bytes) =
        crate::cli::delegation::read_regular_at(&h.priv_tx_fd, bak_os, MAX_KEY_FILE_BYTES)?
    {
        if sha256_hex(&bak_bytes) != expected {
            return Err(anyhow!(
                "backup private key {} failed digest check",
                backup_name
            ));
        }
        if let Some(live) = crate::cli::delegation::read_regular_at(
            &h.priv_dest.dir_fd,
            live_os,
            MAX_KEY_FILE_BYTES,
        )? {
            let live_sha = sha256_hex(&live);
            if live_sha != j.priv_sha256 && live_sha != expected {
                return Err(anyhow!(
                    "refusing to overwrite newer unrecognized private key {}",
                    j.out_private_name
                ));
            }
        }
        crate::cli::delegation::rename_entry_at(
            &h.priv_tx_fd,
            bak_os,
            &h.priv_dest.dir_fd,
            live_os,
        )?;
    } else if crate::cli::delegation::read_regular_at(
        &h.priv_dest.dir_fd,
        live_os,
        MAX_KEY_FILE_BYTES,
    )?
    .is_none_or(|b| sha256_hex(&b) != expected)
    {
        return Err(anyhow!(
            "backup {} missing and live private key {} does not match prior digest",
            backup_name,
            j.out_private_name
        ));
    }
    sync_private_commit(h)
}

#[cfg(unix)]
fn restore_or_verify_prior_private(h: &KeygenTxHandles, j: &KeygenJournal) -> Result<()> {
    if let Some(backup_name) = j.priv_backup_name.as_deref() {
        return restore_from_backup_at(h, j, backup_name);
    }
    let live_os = std::ffi::OsStr::new(&j.out_private_name);
    if let Some(live) =
        crate::cli::delegation::read_regular_at(&h.priv_dest.dir_fd, live_os, MAX_KEY_FILE_BYTES)?
    {
        if sha256_hex(&live) != j.priv_sha256 {
            return Err(anyhow!(
                "refusing to remove unrecognized private key {}",
                j.out_private_name
            ));
        }
        crate::cli::delegation::unlink_if_exists_at(&h.priv_dest.dir_fd, live_os)?;
    }
    sync_private_commit(h)
}

#[cfg(unix)]
fn complete_rollback(h: &KeygenTxHandles, journal_name: &str, j: &KeygenJournal) -> Result<()> {
    if j.phase != KeygenPhase::RollingBack {
        let rb = KeygenJournal {
            phase: KeygenPhase::RollingBack,
            ..j.clone()
        };
        persist_keygen_journal(h, journal_name, &rb)?;
    }
    restore_or_verify_prior_private(h, j)?;
    cleanup_journal_then_tx(h, journal_name, j)
}

#[cfg(unix)]
fn rollback_private_commit(
    h: &KeygenTxHandles,
    journal_name: &str,
    j: &KeygenJournal,
    cause: anyhow::Error,
) -> Result<()> {
    match complete_rollback(h, journal_name, j) {
        Ok(()) => Err(cause),
        Err(rb_err) => Err(anyhow!(
            "{cause:#}; rollback failed ({rb_err:#}); backup {:?} and journal kept at {journal_name}",
            j.priv_backup_name
        )),
    }
}
