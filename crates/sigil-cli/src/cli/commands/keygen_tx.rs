use super::keygen_fencing::ensure_no_pending_markers_for_empty_sentinel;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use std::fs;

pub(super) const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;
pub(super) const MAX_JOURNAL_BYTES: u64 = 64 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(in crate::cli) enum KeygenPhase {
    CommitPending,
    RollingBack,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(in crate::cli) struct KeygenJournal {
    pub(in crate::cli) phase: KeygenPhase,
    pub(in crate::cli) out_private_dest_id: String,
    pub(in crate::cli) out_public_dest_id: String,
    pub(in crate::cli) out_private_name: String,
    pub(in crate::cli) out_public_name: String,
    #[serde(default)]
    pub(in crate::cli) same_parent_dir: Option<bool>,
    pub(in crate::cli) priv_staged_name: String,
    pub(in crate::cli) pub_staged_name: String,
    pub(in crate::cli) priv_backup_name: Option<String>,
    pub(in crate::cli) pub_backup_name: Option<String>,
    pub(in crate::cli) pub_fence_name: String,
    pub(in crate::cli) priv_sha256: String,
    pub(in crate::cli) pub_sha256: String,
    pub(in crate::cli) prior_priv_sha256: Option<String>,
}

#[cfg(unix)]
pub(in crate::cli) struct KeygenTxHandles {
    pub(in crate::cli) priv_dest: crate::cli::delegation::ResolvedDest,
    pub(in crate::cli) pub_dest: crate::cli::delegation::ResolvedDest,
    pub(in crate::cli) priv_tx_fd: fs::File,
    pub(in crate::cli) pub_tx_fd: fs::File,
}

#[cfg(unix)]
pub(in crate::cli) fn open_keygen_tx_handles(
    priv_dest: crate::cli::delegation::ResolvedDest,
    pub_dest: crate::cli::delegation::ResolvedDest,
) -> Result<KeygenTxHandles> {
    if !crate::cli::delegation::is_valid_dest_id(&priv_dest.dest_id)
        || !crate::cli::delegation::is_valid_dest_id(&pub_dest.dest_id)
        || priv_dest.dest_id == pub_dest.dest_id
    {
        return Err(anyhow!(
            "keygen destinations must have distinct initialized sentinel ids"
        ));
    }
    let priv_tx_fd = crate::cli::delegation::open_verified_subdir(
        &priv_dest.dir_fd,
        &priv_dest.canon_parent,
        ".sigil-tx",
    )?;
    let pub_tx_fd = crate::cli::delegation::open_verified_subdir(
        &pub_dest.dir_fd,
        &pub_dest.canon_parent,
        ".sigil-tx",
    )?;
    Ok(KeygenTxHandles {
        priv_dest,
        pub_dest,
        priv_tx_fd,
        pub_tx_fd,
    })
}

pub(super) fn is_safe_single_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

#[cfg(unix)]
pub(super) fn check_os_str_dest_valid(name: &std::ffi::OsStr) -> Result<String> {
    let s = name
        .to_str()
        .ok_or_else(|| anyhow!("key filename must be valid UTF-8"))?;
    if !is_safe_single_filename(s) || s.starts_with(".sigil-keygen-journal") {
        return Err(anyhow!("destination filename {:?} is not allowed", s));
    }
    Ok(s.to_string())
}

#[cfg(unix)]
fn check_path_dest_valid(path: &std::path::Path) -> Result<String> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("target must include a file name: {}", path.display()))?;
    check_os_str_dest_valid(name)
}

#[cfg(unix)]
fn init_dest_id_if_consistent(
    dest: &mut crate::cli::delegation::ResolvedDest,
    guard: &crate::cli::delegation::RegistryLockGuard,
) -> Result<()> {
    if let Some(id) = crate::cli::delegation::read_locked_dest_id(dest, guard)? {
        dest.dest_id = id;
        return Ok(());
    }
    ensure_no_pending_markers_for_empty_sentinel(dest)?;
    crate::cli::delegation::write_new_locked_dest_id(dest, guard)
}

#[cfg(unix)]
fn acquire_key_pair_locks(
    priv_dest: &mut crate::cli::delegation::ResolvedDest,
    pub_dest: &mut crate::cli::delegation::ResolvedDest,
) -> Result<(
    crate::cli::delegation::RegistryLockGuard,
    crate::cli::delegation::RegistryLockGuard,
)> {
    let a_key = (priv_dest.lock_dev, priv_dest.lock_ino);
    let b_key = (pub_dest.lock_dev, pub_dest.lock_ino);
    if a_key == b_key {
        return Err(anyhow!(
            "--out-private and --out-public resolve to the same lock identity"
        ));
    }
    let (first, second) = if a_key <= b_key {
        (priv_dest, pub_dest)
    } else {
        (pub_dest, priv_dest)
    };
    let g1 = crate::cli::delegation::lock_resolved_dest(first)?;
    let g2 = crate::cli::delegation::lock_resolved_dest(second)?;
    init_dest_id_if_consistent(first, &g1)?;
    init_dest_id_if_consistent(second, &g2)?;
    if first.dest_id == second.dest_id {
        return Err(anyhow!(
            "--out-private and --out-public share duplicate destination id in lock sentinels"
        ));
    }
    Ok((g1, g2))
}

#[cfg(unix)]
pub(super) fn lock_and_open_pair(
    priv_path: &std::path::Path,
    pub_path: &std::path::Path,
) -> Result<(
    KeygenTxHandles,
    (
        crate::cli::delegation::RegistryLockGuard,
        crate::cli::delegation::RegistryLockGuard,
    ),
)> {
    let _ = check_path_dest_valid(priv_path)?;
    let _ = check_path_dest_valid(pub_path)?;
    let mut priv_dest = crate::cli::delegation::resolve_dest(priv_path, false)?;
    let mut pub_dest = crate::cli::delegation::resolve_dest(pub_path, false)?;
    let _ = check_os_str_dest_valid(&priv_dest.file_name)?;
    let _ = check_os_str_dest_valid(&pub_dest.file_name)?;
    if (priv_dest.lock_dev, priv_dest.lock_ino) == (pub_dest.lock_dev, pub_dest.lock_ino)
        || crate::cli::delegation::same_entry_inode_at(&priv_dest, &pub_dest)
    {
        return Err(anyhow!(
            "--out-private and --out-public must be distinct paths"
        ));
    }
    let locks = acquire_key_pair_locks(&mut priv_dest, &mut pub_dest)?;
    if crate::cli::delegation::same_entry_inode_at(&priv_dest, &pub_dest) {
        return Err(anyhow!(
            "--out-private and --out-public resolve to the same file inode"
        ));
    }
    crate::cli::delegation::ensure_regular_if_present_at(&priv_dest.dir_fd, &priv_dest.file_name)?;
    crate::cli::delegation::ensure_regular_if_present_at(&pub_dest.dir_fd, &pub_dest.file_name)?;
    let handles = open_keygen_tx_handles(priv_dest, pub_dest)?;
    Ok((handles, locks))
}

pub(in crate::cli) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(in crate::cli) fn keygen_pair_tag(priv_id: &str, pub_id: &str) -> String {
    format!("{priv_id}.{pub_id}")
}

pub(in crate::cli) fn keygen_journal_name(priv_id: &str, pub_id: &str) -> String {
    format!("journal.{priv_id}.{pub_id}.json")
}

pub(in crate::cli) fn keygen_pub_fence_name(pub_id: &str, priv_id: &str) -> String {
    format!("pub-fence.{pub_id}.{priv_id}.json")
}

#[cfg(unix)]
pub(in crate::cli) fn persist_keygen_journal(
    h: &KeygenTxHandles,
    journal_name: &str,
    journal: &KeygenJournal,
) -> Result<()> {
    let tx_display = h.priv_dest.canon_parent.join(".sigil-tx");
    let encoded = serde_json::to_vec(journal)?;
    h.priv_dest
        .dir_fd
        .sync_all()
        .with_context(|| format!("sync parent dir {}", h.priv_dest.canon_parent.display()))?;
    crate::cli::delegation::write_entry_atomic_at(
        &h.priv_tx_fd,
        &tx_display,
        "journal-tmp",
        journal_name,
        &encoded,
        true,
    )
}
