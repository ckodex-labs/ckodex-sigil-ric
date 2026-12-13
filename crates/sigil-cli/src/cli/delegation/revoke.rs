#[cfg(unix)]
use super::dest_lock::lock_resolved_dest;
#[cfg(unix)]
use super::dest_resolve::{open_verified_subdir, resolve_dest};
#[cfg(unix)]
use super::fs_tx::{
    ensure_regular_if_present_at, read_regular_at, rename_entry_at, stage_file_in_dir_fd,
    unlink_if_exists_at,
};
#[cfg(unix)]
use super::lease::load_revocation_registry_from_path;
use crate::cli::types::*;
#[cfg(unix)]
use anyhow::Context;
use anyhow::Result;
#[cfg(not(unix))]
use anyhow::anyhow;

#[cfg(unix)]
fn lease_revoke_unix(command: &LeaseRevokeCommand) -> Result<sigil_core::RevocationRegistry> {
    use sigil_core::RevocationRegistry;

    let out_path = command.out.as_ref().unwrap_or(&command.registry);
    let dest = resolve_dest(out_path, true)?;
    let _lock = lock_resolved_dest(&dest)?;
    ensure_regular_if_present_at(&dest.dir_fd, &dest.file_name)?;

    let mut registry = if command.out.is_none() {
        match read_regular_at(&dest.dir_fd, &dest.file_name, 16 * 1024 * 1024)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .context("parse RevocationRegistry JSON from target registry")?,
            None => RevocationRegistry::new(),
        }
    } else if command.registry.exists() {
        load_revocation_registry_from_path(&command.registry)?
    } else {
        RevocationRegistry::new()
    };

    registry.revoke(&command.lease_id);
    if let Some(ref parent) = command.parent_id {
        registry.record_lineage(&command.lease_id, parent);
    }
    if command.advance_epoch {
        registry.advance_epoch();
    }

    let json = serde_json::to_string_pretty(&registry)?;
    let tx_fd = open_verified_subdir(&dest.dir_fd, &dest.canon_parent, ".sigil-tx")?;
    let tx_display = dest.canon_parent.join(".sigil-tx");
    let staged = stage_file_in_dir_fd(&tx_fd, &tx_display, "revocation", json.as_bytes(), false)?;
    dest.dir_fd
        .sync_all()
        .with_context(|| format!("sync parent dir {}", dest.canon_parent.display()))?;
    if let Err(err) = rename_entry_at(
        &tx_fd,
        std::ffi::OsStr::new(&staged),
        &dest.dir_fd,
        &dest.file_name,
    ) {
        let _ = unlink_if_exists_at(&tx_fd, std::ffi::OsStr::new(&staged));
        return Err(err)
            .with_context(|| format!("commit revocation registry {}", out_path.display()));
    }
    dest.dir_fd
        .sync_all()
        .with_context(|| format!("sync parent dir {}", dest.canon_parent.display()))?;
    Ok(registry)
}

/// Revokes a capability lease in a revocation registry and optionally advances epoch.
pub fn lease_revoke_command(
    command: &LeaseRevokeCommand,
) -> Result<sigil_core::RevocationRegistry> {
    #[cfg(unix)]
    {
        lease_revoke_unix(command)
    }
    #[cfg(not(unix))]
    {
        let _ = command;
        Err(anyhow!(
            "OS-backed crash-safe file locking requires a Unix host"
        ))
    }
}
