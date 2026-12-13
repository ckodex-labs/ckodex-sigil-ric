use crate::cli::types::*;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use sigil_core::EcdsaP384Signer;
use sigil_core::signing::ReceiptSigner;
use std::fs;

#[derive(Debug, Serialize)]
pub struct KeygenOutcome {
    pub key_id: String,
    pub verification_key_hex: String,
    pub private_key_path: String,
    pub public_key_path: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) enum KeygenPhase {
    CommitPending,
    RollingBack,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(super) struct KeygenJournal {
    pub(super) phase: KeygenPhase,
    pub(super) out_private_dest_id: String,
    pub(super) out_public_dest_id: String,
    pub(super) out_private_name: String,
    pub(super) out_public_name: String,
    #[serde(default)]
    pub(super) same_parent_dir: Option<bool>,
    pub(super) priv_staged_name: String,
    pub(super) pub_staged_name: String,
    pub(super) priv_backup_name: Option<String>,
    pub(super) pub_backup_name: Option<String>,
    pub(super) pub_fence_name: String,
    pub(super) priv_sha256: String,
    pub(super) pub_sha256: String,
    pub(super) prior_priv_sha256: Option<String>,
}

#[cfg(unix)]
pub(super) struct KeygenTxHandles {
    pub(super) priv_dest: super::delegation::ResolvedDest,
    pub(super) pub_dest: super::delegation::ResolvedDest,
    pub(super) priv_tx_fd: fs::File,
    pub(super) pub_tx_fd: fs::File,
}

#[cfg(unix)]
pub(super) fn open_keygen_tx_handles(
    priv_dest: super::delegation::ResolvedDest,
    pub_dest: super::delegation::ResolvedDest,
) -> Result<KeygenTxHandles> {
    if !super::delegation::is_valid_dest_id(&priv_dest.dest_id)
        || !super::delegation::is_valid_dest_id(&pub_dest.dest_id)
        || priv_dest.dest_id == pub_dest.dest_id
    {
        return Err(anyhow!(
            "keygen destinations must have distinct initialized sentinel ids"
        ));
    }
    let priv_tx_fd = super::delegation::open_verified_subdir(
        &priv_dest.dir_fd,
        &priv_dest.canon_parent,
        ".sigil-tx",
    )?;
    let pub_tx_fd = super::delegation::open_verified_subdir(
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

#[cfg(unix)]
fn check_os_str_dest_valid(name: &std::ffi::OsStr) -> Result<String> {
    let s = name
        .to_str()
        .ok_or_else(|| anyhow!("key filename must be valid UTF-8"))?;
    if !is_safe_single_filename(s) || s.starts_with(".sigil-keygen-journal") {
        return Err(anyhow!("destination filename {:?} is not allowed", s));
    }
    Ok(s.to_string())
}

#[derive(Debug, Serialize)]
pub struct KeygenRecoveryOutcome {
    pub recovered: bool,
    pub private_key_path: String,
    pub public_key_path: String,
}

#[cfg(unix)]
fn check_path_dest_valid(path: &std::path::Path) -> Result<String> {
    let name = path
        .file_name()
        .ok_or_else(|| anyhow!("target must include a file name: {}", path.display()))?;
    check_os_str_dest_valid(name)
}

#[cfg(unix)]
fn lock_and_open_pair(
    priv_path: &std::path::Path,
    pub_path: &std::path::Path,
) -> Result<(
    KeygenTxHandles,
    (
        super::delegation::RegistryLockGuard,
        super::delegation::RegistryLockGuard,
    ),
)> {
    let _ = check_path_dest_valid(priv_path)?;
    let _ = check_path_dest_valid(pub_path)?;
    let mut priv_dest = super::delegation::resolve_dest(priv_path, false)?;
    let mut pub_dest = super::delegation::resolve_dest(pub_path, false)?;
    let _ = check_os_str_dest_valid(&priv_dest.file_name)?;
    let _ = check_os_str_dest_valid(&pub_dest.file_name)?;
    if (priv_dest.lock_dev, priv_dest.lock_ino) == (pub_dest.lock_dev, pub_dest.lock_ino)
        || super::delegation::same_entry_inode_at(&priv_dest, &pub_dest)
    {
        return Err(anyhow!(
            "--out-private and --out-public must be distinct paths"
        ));
    }
    let locks = acquire_key_pair_locks(&mut priv_dest, &mut pub_dest)?;
    if super::delegation::same_entry_inode_at(&priv_dest, &pub_dest) {
        return Err(anyhow!(
            "--out-private and --out-public resolve to the same file inode"
        ));
    }
    super::delegation::ensure_regular_if_present_at(&priv_dest.dir_fd, &priv_dest.file_name)?;
    super::delegation::ensure_regular_if_present_at(&pub_dest.dir_fd, &pub_dest.file_name)?;
    let handles = open_keygen_tx_handles(priv_dest, pub_dest)?;
    Ok((handles, locks))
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
    let (handles, _locks) = lock_and_open_pair(&command.out_private, &command.out_public)?;
    recover_interrupted_keygen(&handles)?;

    let signer = EcdsaP384Signer::generate().map_err(|e| anyhow!("{e}"))?;
    let journal_name = keygen_journal_name(&handles.priv_dest.dest_id, &handles.pub_dest.dest_id);
    let journal = prepare_keygen_journal(&handles, &signer)?;
    commit_key_pair_with(&handles, &journal_name, &journal, |h, j| {
        super::delegation::rename_entry_at(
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
fn prepare_keygen_journal(h: &KeygenTxHandles, signer: &EcdsaP384Signer) -> Result<KeygenJournal> {
    let private_pem = signer.to_pkcs8_pem().map_err(|e| anyhow!("{e}"))?;
    let public_pem = signer.public_key_pem().map_err(|e| anyhow!("{e}"))?;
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
        super::delegation::fd_dev_ino(&h.priv_dest.dir_fd)?
            == super::delegation::fd_dev_ino(&h.pub_dest.dir_fd)?,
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

pub(super) fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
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
        let _ = super::delegation::unlink_if_exists_at(&h.priv_tx_fd, std::ffi::OsStr::new(name));
    }
    for name in [pub_staged, pub_backup, pub_fence].into_iter().flatten() {
        let _ = super::delegation::unlink_if_exists_at(&h.pub_tx_fd, std::ffi::OsStr::new(name));
    }
}

#[cfg(any(unix, test))]
pub(super) fn build_pub_fence_payload(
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
    super::delegation::write_entry_atomic_at(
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
    let priv_name = super::delegation::stage_file_in_dir_fd(
        &h.priv_tx_fd,
        &priv_tx_display,
        &format!("priv-staged.{pair_tag}"),
        private_pem.as_bytes(),
        true,
    )?;
    let pub_name = super::delegation::stage_file_in_dir_fd(
        &h.pub_tx_fd,
        &pub_tx_display,
        &format!("pub-staged.{pair_tag}"),
        public_pem.as_bytes(),
        false,
    )
    .inspect_err(|_| {
        let _ =
            super::delegation::unlink_if_exists_at(&h.priv_tx_fd, std::ffi::OsStr::new(&priv_name));
    })?;
    Ok((priv_name, pub_name))
}

#[cfg(unix)]
fn journal_targets_any_dest(
    j: &KeygenJournal,
    entry: &str,
    dests: &[&super::delegation::ResolvedDest],
) -> Result<bool> {
    if !is_safe_single_filename(&j.out_private_name) || !is_safe_single_filename(&j.out_public_name)
    {
        return Err(anyhow!(
            "malformed pending keygen journal {entry} contains unsafe destination filename"
        ));
    }
    let check_pub = j.same_parent_dir != Some(false);
    for d in dests {
        if super::delegation::entry_matches_dest_lock(d, std::ffi::OsStr::new(&j.out_private_name))?
            || (check_pub
                && super::delegation::entry_matches_dest_lock(
                    d,
                    std::ffi::OsStr::new(&j.out_public_name),
                )?)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(unix)]
fn parse_fence_public_name<'a>(val: &'a serde_json::Value, entry: &str) -> Result<&'a str> {
    match val.get("out_public_name").and_then(|v| v.as_str()) {
        Some(name) if is_safe_single_filename(name) => Ok(name),
        _ => Err(anyhow!(
            "malformed pending keygen fence {entry} missing valid out_public_name"
        )),
    }
}

#[cfg(unix)]
fn check_empty_sentinel_journal(
    tx_fd: &fs::File,
    entry: &str,
    dest: &super::delegation::ResolvedDest,
) -> Result<()> {
    let Some(bytes) =
        super::delegation::read_regular_at(tx_fd, std::ffi::OsStr::new(entry), MAX_JOURNAL_BYTES)?
    else {
        return Ok(());
    };
    let j: KeygenJournal = serde_json::from_slice(&bytes)
        .with_context(|| format!("malformed pending keygen journal {entry}"))?;
    if journal_targets_any_dest(&j, entry, &[dest])? {
        return Err(anyhow!(
            "empty lock sentinel {:?} has pending keygen journal {entry}; refusing to assign a new destination id",
            dest.file_name
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn check_empty_sentinel_fence(
    tx_fd: &fs::File,
    entry: &str,
    dest: &super::delegation::ResolvedDest,
) -> Result<()> {
    let Some(bytes) =
        super::delegation::read_regular_at(tx_fd, std::ffi::OsStr::new(entry), MAX_JOURNAL_BYTES)?
    else {
        return Ok(());
    };
    let val: serde_json::Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("malformed pending keygen fence {entry}"))?;
    let name = parse_fence_public_name(&val, entry)?;
    if super::delegation::entry_matches_dest_lock(dest, std::ffi::OsStr::new(name))? {
        return Err(anyhow!(
            "empty lock sentinel {:?} has pending keygen fence {entry}; refusing to assign a new destination id",
            dest.file_name
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn ensure_no_pending_markers_for_empty_sentinel(
    dest: &super::delegation::ResolvedDest,
) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let Some(tx_fd) = super::delegation::open_existing_verified_subdir(
        &dest.dir_fd,
        &dest.canon_parent,
        ".sigil-tx",
    )?
    else {
        return Ok(());
    };
    for raw_entry in super::delegation::list_entry_names_at(&tx_fd)? {
        let bytes = raw_entry.as_bytes();
        if let Some((entry, _, _)) = parse_two_id_marker_bytes(bytes, "journal.", "journal")? {
            check_empty_sentinel_journal(&tx_fd, entry, dest)?;
        } else if let Some((entry, _, _)) = parse_two_id_marker_bytes(bytes, "pub-fence.", "fence")?
        {
            check_empty_sentinel_fence(&tx_fd, entry, dest)?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn init_dest_id_if_consistent(
    dest: &mut super::delegation::ResolvedDest,
    guard: &super::delegation::RegistryLockGuard,
) -> Result<()> {
    if let Some(id) = super::delegation::read_locked_dest_id(dest, guard)? {
        dest.dest_id = id;
        return Ok(());
    }
    ensure_no_pending_markers_for_empty_sentinel(dest)?;
    super::delegation::write_new_locked_dest_id(dest, guard)
}

#[cfg(unix)]
fn acquire_key_pair_locks(
    priv_dest: &mut super::delegation::ResolvedDest,
    pub_dest: &mut super::delegation::ResolvedDest,
) -> Result<(
    super::delegation::RegistryLockGuard,
    super::delegation::RegistryLockGuard,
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
    let g1 = super::delegation::lock_resolved_dest(first)?;
    let g2 = super::delegation::lock_resolved_dest(second)?;
    init_dest_id_if_consistent(first, &g1)?;
    init_dest_id_if_consistent(second, &g2)?;
    if first.dest_id == second.dest_id {
        return Err(anyhow!(
            "--out-private and --out-public share duplicate destination id in lock sentinels"
        ));
    }
    Ok((g1, g2))
}

const MAX_KEY_FILE_BYTES: u64 = 1024 * 1024;
const MAX_JOURNAL_BYTES: u64 = 64 * 1024;

fn is_safe_single_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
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
    match super::delegation::read_regular_at(src_dir_fd, src_name, MAX_KEY_FILE_BYTES)? {
        Some(existing) => {
            let digest = sha256_hex(&existing);
            let staged = super::delegation::stage_file_in_dir_fd(
                tx_fd, tx_display, prefix, &existing, private,
            )?;
            Ok(Some((staged, digest)))
        }
        None => Ok(None),
    }
}

pub(super) fn keygen_pair_tag(priv_id: &str, pub_id: &str) -> String {
    format!("{priv_id}.{pub_id}")
}

pub(super) fn keygen_journal_name(priv_id: &str, pub_id: &str) -> String {
    format!("journal.{priv_id}.{pub_id}.json")
}

pub(super) fn keygen_pub_fence_name(pub_id: &str, priv_id: &str) -> String {
    format!("pub-fence.{pub_id}.{priv_id}.json")
}

#[cfg(unix)]
pub(super) fn persist_keygen_journal(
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
    super::delegation::write_entry_atomic_at(
        &h.priv_tx_fd,
        &tx_display,
        "journal-tmp",
        journal_name,
        &encoded,
        true,
    )
}

fn ensure_distinct_names(names: &[&str]) -> Result<()> {
    for (i, a) in names.iter().enumerate() {
        for b in names.iter().skip(i + 1) {
            if a == b {
                return Err(anyhow!("keygen journal contains aliased entry {:?}", a));
            }
        }
    }
    Ok(())
}

fn parse_two_id_marker<'a>(entry: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    let stem = entry.strip_prefix(prefix)?.strip_suffix(".json")?;
    let (a, b) = stem.split_once('.')?;
    if super::delegation::is_valid_dest_id(a) && super::delegation::is_valid_dest_id(b) {
        Some((a, b))
    } else {
        None
    }
}

#[cfg(any(unix, test))]
pub(super) fn parse_two_id_marker_bytes<'a>(
    raw: &'a [u8],
    prefix: &str,
    kind: &str,
) -> Result<Option<(&'a str, &'a str, &'a str)>> {
    if !raw.starts_with(prefix.as_bytes()) {
        return Ok(None);
    }
    let entry = std::str::from_utf8(raw).map_err(|_| {
        anyhow!(
            "malformed pending keygen {kind} ({:?}) blocks transaction",
            String::from_utf8_lossy(raw)
        )
    })?;
    let (a, b) = parse_two_id_marker(entry, prefix)
        .ok_or_else(|| anyhow!("malformed pending keygen {kind} {entry} blocks transaction"))?;
    Ok(Some((entry, a, b)))
}

#[cfg(unix)]
fn validate_foreign_journal_body(
    tx_fd: &fs::File,
    entry: &str,
    expected_priv: &str,
    expected_pub: &str,
    local_dests: &[&super::delegation::ResolvedDest],
) -> Result<()> {
    let Some(bytes) =
        super::delegation::read_regular_at(tx_fd, std::ffi::OsStr::new(entry), MAX_JOURNAL_BYTES)?
    else {
        return Ok(());
    };
    let other: KeygenJournal = serde_json::from_slice(&bytes)
        .with_context(|| format!("malformed pending keygen journal {entry}"))?;
    if other.out_private_dest_id != expected_priv || other.out_public_dest_id != expected_pub {
        return Err(anyhow!(
            "inconsistent pending keygen journal {entry} blocks transaction"
        ));
    }
    if journal_targets_any_dest(&other, entry, local_dests)? {
        return Err(anyhow!(
            "conflicting pending keygen journal {entry} blocks transaction on destination"
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn check_journals_in_tx_dir(
    tx_fd: &fs::File,
    priv_id: &str,
    pub_id: &str,
    own_journal: &str,
    local_dests: &[&super::delegation::ResolvedDest],
) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    for raw_entry in super::delegation::list_entry_names_at(tx_fd)? {
        let bytes = raw_entry.as_bytes();
        if !own_journal.is_empty() && bytes == own_journal.as_bytes() {
            continue;
        }
        let Some((entry, j_priv, j_pub)) = parse_two_id_marker_bytes(bytes, "journal.", "journal")?
        else {
            continue;
        };
        if j_priv == priv_id || j_priv == pub_id || j_pub == priv_id || j_pub == pub_id {
            return Err(anyhow!(
                "conflicting pending keygen journal {entry} blocks transaction on destination"
            ));
        }
        validate_foreign_journal_body(tx_fd, entry, j_priv, j_pub, local_dests)?;
    }
    Ok(())
}

#[cfg(unix)]
fn validate_foreign_fence_body(
    tx_fd: &fs::File,
    entry: &str,
    local_dests: &[&super::delegation::ResolvedDest],
) -> Result<()> {
    let Some(bytes) =
        super::delegation::read_regular_at(tx_fd, std::ffi::OsStr::new(entry), MAX_JOURNAL_BYTES)?
    else {
        return Ok(());
    };
    let val: serde_json::Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("malformed pending keygen fence {entry}"))?;
    let name = parse_fence_public_name(&val, entry)?;
    for d in local_dests {
        if super::delegation::entry_matches_dest_lock(d, std::ffi::OsStr::new(name))? {
            return Err(anyhow!(
                "conflicting pending keygen fence {entry} blocks transaction"
            ));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_fences_in_tx_dir(
    tx_fd: &fs::File,
    priv_id: &str,
    pub_id: &str,
    own_fence: &str,
    local_dests: &[&super::delegation::ResolvedDest],
) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    for raw_entry in super::delegation::list_entry_names_at(tx_fd)? {
        let bytes = raw_entry.as_bytes();
        if !own_fence.is_empty() && bytes == own_fence.as_bytes() {
            continue;
        }
        let Some((entry, f_pub, f_priv)) = parse_two_id_marker_bytes(bytes, "pub-fence.", "fence")?
        else {
            continue;
        };
        if f_pub == priv_id || f_pub == pub_id || f_priv == priv_id || f_priv == pub_id {
            let hint = super::delegation::read_regular_at(
                tx_fd,
                std::ffi::OsStr::new(entry),
                MAX_JOURNAL_BYTES,
            )
            .ok()
            .flatten()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .and_then(|v| {
                v.get("out_private_hint")
                    .and_then(|s| s.as_str())
                    .map(str::to_string)
            })
            .unwrap_or_else(|| "unknown private destination".to_string());
            return Err(anyhow!(
                "conflicting pending keygen fence {entry} (private target {hint}) blocks transaction"
            ));
        }
        validate_foreign_fence_body(tx_fd, entry, local_dests)?;
    }
    Ok(())
}

#[cfg(unix)]
fn scan_tx_dir(
    tx_fd: &fs::File,
    h: &KeygenTxHandles,
    own_journal: &str,
    own_fence: &str,
    local_dests: &[&super::delegation::ResolvedDest],
) -> Result<()> {
    check_journals_in_tx_dir(
        tx_fd,
        &h.priv_dest.dest_id,
        &h.pub_dest.dest_id,
        own_journal,
        local_dests,
    )?;
    check_fences_in_tx_dir(
        tx_fd,
        &h.priv_dest.dest_id,
        &h.pub_dest.dest_id,
        own_fence,
        local_dests,
    )
}

#[cfg(unix)]
fn check_no_conflicting_pending_tx(
    h: &KeygenTxHandles,
    own_journal: &str,
    own_fence: &str,
) -> Result<()> {
    if super::delegation::fd_dev_ino(&h.priv_tx_fd)? == super::delegation::fd_dev_ino(&h.pub_tx_fd)?
    {
        return scan_tx_dir(
            &h.priv_tx_fd,
            h,
            own_journal,
            own_fence,
            &[&h.priv_dest, &h.pub_dest],
        );
    }
    scan_tx_dir(&h.priv_tx_fd, h, own_journal, "", &[&h.priv_dest])?;
    scan_tx_dir(&h.pub_tx_fd, h, "", own_fence, &[&h.pub_dest])?;
    Ok(())
}

#[cfg(unix)]
fn validate_journal_roles(h: &KeygenTxHandles, j: &KeygenJournal, pair_tag: &str) -> Result<()> {
    if !is_safe_single_filename(&j.out_private_name)
        || !is_safe_single_filename(&j.out_public_name)
        || !j
            .priv_staged_name
            .starts_with(&format!("priv-staged.{pair_tag}."))
        || !j
            .pub_staged_name
            .starts_with(&format!("pub-staged.{pair_tag}."))
        || !is_safe_single_filename(&j.priv_staged_name)
        || !is_safe_single_filename(&j.pub_staged_name)
        || j.pub_fence_name != keygen_pub_fence_name(&h.pub_dest.dest_id, &h.priv_dest.dest_id)
    {
        return Err(anyhow!("keygen journal entry name violates confinement"));
    }
    if let Some(ref b) = j.priv_backup_name {
        if !b.starts_with(&format!("priv-backup.{pair_tag}."))
            || !is_safe_single_filename(b)
            || j.prior_priv_sha256.is_none()
        {
            return Err(anyhow!("keygen journal invalid private backup entry"));
        }
    } else if j.prior_priv_sha256.is_some() {
        return Err(anyhow!("prior_priv_sha256 set without priv_backup_name"));
    }
    if let Some(ref b) = j.pub_backup_name
        && (!b.starts_with(&format!("pub-backup.{pair_tag}.")) || !is_safe_single_filename(b))
    {
        return Err(anyhow!("keygen journal invalid public backup entry"));
    }
    if let Some(expected_same) = j.same_parent_dir {
        let actual_same = super::delegation::fd_dev_ino(&h.priv_dest.dir_fd)?
            == super::delegation::fd_dev_ino(&h.pub_dest.dir_fd)?;
        if actual_same != expected_same {
            return Err(anyhow!("keygen journal parent directory layout mismatch"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn validate_journal(h: &KeygenTxHandles, journal_name: &str, j: &KeygenJournal) -> Result<()> {
    if j.out_private_dest_id != h.priv_dest.dest_id
        || j.out_public_dest_id != h.pub_dest.dest_id
        || j.out_private_dest_id == j.out_public_dest_id
    {
        return Err(anyhow!(
            "keygen journal destinations do not match locked identities"
        ));
    }
    let pair_tag = keygen_pair_tag(&h.priv_dest.dest_id, &h.pub_dest.dest_id);
    validate_journal_roles(h, j, &pair_tag)?;
    if !super::delegation::entry_matches_dest_lock(
        &h.priv_dest,
        std::ffi::OsStr::new(&j.out_private_name),
    )? || !super::delegation::entry_matches_dest_lock(
        &h.pub_dest,
        std::ffi::OsStr::new(&j.out_public_name),
    )? {
        return Err(anyhow!(
            "keygen journal destination names are not locked aliases"
        ));
    }
    let mut priv_tx_names = vec![journal_name, j.priv_staged_name.as_str()];
    if let Some(ref b) = j.priv_backup_name {
        priv_tx_names.push(b.as_str());
    }
    ensure_distinct_names(&priv_tx_names)?;
    let mut pub_tx_names = vec![j.pub_staged_name.as_str(), j.pub_fence_name.as_str()];
    if let Some(ref b) = j.pub_backup_name {
        pub_tx_names.push(b.as_str());
    }
    ensure_distinct_names(&pub_tx_names)?;
    super::delegation::ensure_regular_if_present_at(
        &h.priv_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_private_name),
    )?;
    super::delegation::ensure_regular_if_present_at(
        &h.pub_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_public_name),
    )?;
    for name in priv_tx_names {
        super::delegation::ensure_regular_if_present_at(&h.priv_tx_fd, std::ffi::OsStr::new(name))?;
    }
    for name in pub_tx_names {
        super::delegation::ensure_regular_if_present_at(&h.pub_tx_fd, std::ffi::OsStr::new(name))?;
    }
    Ok(())
}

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
    for entry in super::delegation::list_entry_names_at(&h.priv_tx_fd)? {
        let bytes = entry.as_bytes();
        if bytes.starts_with(priv_st.as_bytes()) || bytes.starts_with(priv_bak.as_bytes()) {
            super::delegation::unlink_if_exists_at(&h.priv_tx_fd, &entry)?;
            removed_any = true;
        }
    }
    let pub_st = format!("pub-staged.{pair_tag}.");
    let pub_bak = format!("pub-backup.{pair_tag}.");
    for entry in super::delegation::list_entry_names_at(&h.pub_tx_fd)? {
        let bytes = entry.as_bytes();
        if bytes == own_fence.as_bytes()
            || bytes.starts_with(pub_st.as_bytes())
            || bytes.starts_with(pub_bak.as_bytes())
        {
            super::delegation::unlink_if_exists_at(&h.pub_tx_fd, &entry)?;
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
pub(super) fn recover_interrupted_keygen(h: &KeygenTxHandles) -> Result<bool> {
    let pair_tag = keygen_pair_tag(&h.priv_dest.dest_id, &h.pub_dest.dest_id);
    let journal_name = keygen_journal_name(&h.priv_dest.dest_id, &h.pub_dest.dest_id);
    let own_fence = keygen_pub_fence_name(&h.pub_dest.dest_id, &h.priv_dest.dest_id);
    check_no_conflicting_pending_tx(h, &journal_name, &own_fence)?;
    let Some(bytes) = super::delegation::read_regular_at(
        &h.priv_tx_fd,
        std::ffi::OsStr::new(&journal_name),
        MAX_JOURNAL_BYTES,
    )?
    else {
        let fence_os = std::ffi::OsStr::new(&own_fence);
        super::delegation::ensure_regular_if_present_at(&h.pub_tx_fd, fence_os)?;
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
    super::delegation::unlink_if_exists_at(&h.priv_tx_fd, std::ffi::OsStr::new(journal_name))?;
    h.priv_tx_fd
        .sync_all()
        .context("sync priv tx dir after journal unlink")?;
    super::delegation::unlink_if_exists_at(
        &h.priv_tx_fd,
        std::ffi::OsStr::new(&j.priv_staged_name),
    )?;
    if let Some(ref b) = j.priv_backup_name {
        super::delegation::unlink_if_exists_at(&h.priv_tx_fd, std::ffi::OsStr::new(b))?;
    }
    super::delegation::unlink_if_exists_at(&h.pub_tx_fd, std::ffi::OsStr::new(&j.pub_staged_name))?;
    if let Some(ref b) = j.pub_backup_name {
        super::delegation::unlink_if_exists_at(&h.pub_tx_fd, std::ffi::OsStr::new(b))?;
    }
    super::delegation::unlink_if_exists_at(&h.pub_tx_fd, std::ffi::OsStr::new(&j.pub_fence_name))?;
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
    let live_priv = super::delegation::read_regular_at(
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
    let staged_pub = super::delegation::read_regular_at(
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
    match super::delegation::rename_entry_at(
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
    let live_priv_is_new = super::delegation::read_regular_at(
        &h.priv_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_private_name),
        MAX_KEY_FILE_BYTES,
    )?
    .is_some_and(|b| sha256_hex(&b) == j.priv_sha256);
    if !live_priv_is_new {
        if super::delegation::is_regular_at(
            &h.priv_tx_fd,
            std::ffi::OsStr::new(&j.priv_staged_name),
        )? {
            return cleanup_journal_then_tx(h, journal_name, j);
        }
        return complete_rollback(h, journal_name, j);
    }
    sync_private_commit(h)?;
    if let Some(pub_bytes) = super::delegation::read_regular_at(
        &h.pub_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_public_name),
        MAX_KEY_FILE_BYTES,
    )? && sha256_hex(&pub_bytes) == j.pub_sha256
    {
        sync_public_commit(h)?;
        return cleanup_journal_then_tx(h, journal_name, j);
    }
    if super::delegation::is_regular_at(&h.pub_tx_fd, std::ffi::OsStr::new(&j.pub_staged_name))? {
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
pub(super) fn commit_key_pair_with<F>(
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
    if let Err(err) = super::delegation::rename_entry_at(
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
        super::delegation::read_regular_at(&h.priv_tx_fd, bak_os, MAX_KEY_FILE_BYTES)?
    {
        if sha256_hex(&bak_bytes) != expected {
            return Err(anyhow!(
                "backup private key {} failed digest check",
                backup_name
            ));
        }
        if let Some(live) =
            super::delegation::read_regular_at(&h.priv_dest.dir_fd, live_os, MAX_KEY_FILE_BYTES)?
        {
            let live_sha = sha256_hex(&live);
            if live_sha != j.priv_sha256 && live_sha != expected {
                return Err(anyhow!(
                    "refusing to overwrite newer unrecognized private key {}",
                    j.out_private_name
                ));
            }
        }
        super::delegation::rename_entry_at(&h.priv_tx_fd, bak_os, &h.priv_dest.dir_fd, live_os)?;
    } else if super::delegation::read_regular_at(&h.priv_dest.dir_fd, live_os, MAX_KEY_FILE_BYTES)?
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
        super::delegation::read_regular_at(&h.priv_dest.dir_fd, live_os, MAX_KEY_FILE_BYTES)?
    {
        if sha256_hex(&live) != j.priv_sha256 {
            return Err(anyhow!(
                "refusing to remove unrecognized private key {}",
                j.out_private_name
            ));
        }
        super::delegation::unlink_if_exists_at(&h.priv_dest.dir_fd, live_os)?;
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

/// Outcome of `sigil-cli verify-receipt`. `valid` is true only when the
/// signature exists, the algorithm is the mandated ECDSA P-384, and the
/// signature verifies over the reconstructed receipt message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptVerificationOutcome {
    pub valid: bool,
    pub algorithm: Option<String>,
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

fn format_key_error(err_msg: String, hint: Option<String>) -> (Option<String>, Option<String>) {
    match hint {
        Some(h) => (Some(format!("{err_msg} (hint: {h})")), Some(h)),
        None => (Some(err_msg), None),
    }
}

pub fn verify_receipt_command(
    command: &VerifyReceiptCommand,
) -> Result<ReceiptVerificationOutcome> {
    use crate::cli::helpers::{MAX_INPUT_BYTES, inline_key_path_hint, read_bounded_to_string};
    use sigil_core::receipt::verify_receipt_returning_key_id;

    let contents = read_bounded_to_string(&command.receipt, MAX_INPUT_BYTES, "receipt")?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)?;
    // Unwrap the CLI envelope (`{"result": …}`) if present, then accept
    // either a bare receipt object or a full SigilOutput (`receipt` field).
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let receipt_value = value.get("receipt").unwrap_or(&value);
    let receipt: sigil_core::RepresentationReceipt = serde_json::from_value(receipt_value.clone())?;

    let key = crate::cli::helpers::resolve_key_input(
        command.key.as_deref(),
        command.key_file.as_ref(),
        "verification key",
    )?
    .ok_or_else(|| anyhow!("either --key or --key-file is required"))?;

    // The message is chosen by receipt_version: v2 receipts keep verifying,
    // v4 receipts also bind their consumed block.
    let signature = receipt.signature.as_ref();
    match verify_receipt_returning_key_id(&receipt, &key) {
        Ok(verified_key_id) => Ok(ReceiptVerificationOutcome {
            valid: true,
            algorithm: signature.map(|s| s.algorithm.clone()),
            key_id: Some(verified_key_id),
            error: None,
            hint: None,
        }),
        Err(err) => {
            let hint = inline_key_path_hint(command.key.as_deref(), "--key-file");
            let (error, hint) = format_key_error(err.to_string(), hint);
            Ok(ReceiptVerificationOutcome {
                valid: false,
                algorithm: signature.map(|s| s.algorithm.clone()),
                key_id: signature.map(|s| s.key_id.clone()),
                error,
                hint,
            })
        }
    }
}

/// Outcome of `sigil-cli verify-attestation`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestationVerificationOutcome {
    pub valid: bool,
    pub payload_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

fn resolve_receipt_key(command: &AttestCommand, signer: &EcdsaP384Signer) -> Result<String> {
    use crate::cli::helpers::{MAX_KEY_BYTES, read_bounded_to_string};
    if let Some(ref path) = command.receipt_key_file {
        return read_bounded_to_string(path, MAX_KEY_BYTES, "receipt verification key");
    }
    if let Some(ref rk) = command.receipt_key {
        return Ok(rk.clone());
    }
    Ok(signer.verification_key_hex())
}

fn verify_receipt_before_attest(
    command: &AttestCommand,
    receipt: &sigil_core::RepresentationReceipt,
    sig: &sigil_core::signing::ReceiptSignature,
    signer: &EcdsaP384Signer,
) -> Result<()> {
    use crate::cli::helpers::inline_key_path_hint;
    use sigil_core::receipt::verify_receipt_inline_returning_key_id;

    let receipt_key = resolve_receipt_key(command, signer)?;
    let expected_key_id =
        verify_receipt_inline_returning_key_id(receipt, &receipt_key).map_err(|e| {
            if let Some(hint) =
                inline_key_path_hint(command.receipt_key.as_deref(), "--receipt-key-file")
            {
                anyhow!("receipt failed signature verification before attest: {e} (hint: {hint})")
            } else if command.receipt_key.is_none()
                && command.receipt_key_file.is_none()
                && sig.key_id != signer.key_id()
            {
                anyhow!(
                    "receipt failed signature verification before attest: {e} (pass --receipt-key or --receipt-key-file if signed by a different key)"
                )
            } else {
                anyhow!("receipt failed signature verification before attest: {e}")
            }
        })?;
    if sig.key_id != expected_key_id {
        return Err(anyhow!(
            "receipt signature key_id ({}) does not match verified key ({expected_key_id})",
            sig.key_id
        ));
    }
    Ok(())
}

pub fn attest_command(command: &AttestCommand) -> Result<sigil_core::attestation::DsseEnvelope> {
    use crate::cli::helpers::{MAX_KEY_BYTES, read_bounded_to_string};
    use sigil_core::attestation::attest_representation;

    let pem = read_bounded_to_string(&command.signing_key, MAX_KEY_BYTES, "signing key")?;
    let signer = EcdsaP384Signer::from_pkcs8_pem(&pem).map_err(|_| {
        anyhow!(
            "invalid PKCS#8 PEM signing key in {}",
            command.signing_key.display()
        )
    })?;
    let receipt = load_receipt(&command.receipt)?;
    let sig = receipt
        .signature
        .as_ref()
        .ok_or_else(|| anyhow!("receipt is unsigned — attest a signed receipt"))?;
    if sig.algorithm != "ecdsa-p384-sha384"
        || sig.key_id.is_empty()
        || sig.signature.len() != 192
        || !sig.signature.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(anyhow!(
            "receipt has malformed signature metadata — refusing to attest"
        ));
    }
    verify_receipt_before_attest(command, &receipt, sig, &signer)?;
    // A receipt with a consumed block is attested under the v4 predicate,
    // which carries the block; others keep the v2 predicate.
    attest_representation(&receipt, &signer).map_err(|e| anyhow!("{e}"))
}

pub fn verify_attestation_command(
    command: &VerifyAttestationCommand,
) -> Result<AttestationVerificationOutcome> {
    use crate::cli::helpers::{MAX_INPUT_BYTES, inline_key_path_hint, read_bounded_to_string};
    use sigil_core::attestation::{DsseEnvelope, verify_attestation};

    let contents = read_bounded_to_string(&command.attestation, MAX_INPUT_BYTES, "attestation")?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)?;
    // Unwrap the CLI envelope (`{"result": …}`) if present.
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let envelope: DsseEnvelope = serde_json::from_value(value)?;
    let key = crate::cli::helpers::resolve_key_input(
        command.key.as_deref(),
        command.key_file.as_ref(),
        "verification key",
    )?
    .ok_or_else(|| anyhow!("either --key or --key-file is required"))?;
    match verify_attestation(&envelope, &key) {
        Ok(()) => Ok(AttestationVerificationOutcome {
            valid: true,
            payload_type: Some(envelope.payload_type),
            error: None,
            hint: None,
        }),
        Err(err) => {
            let hint = inline_key_path_hint(command.key.as_deref(), "--key-file");
            let (error, hint) = format_key_error(err.to_string(), hint);
            Ok(AttestationVerificationOutcome {
                valid: false,
                payload_type: Some(envelope.payload_type),
                error,
                hint,
            })
        }
    }
}

/// Load a receipt from a bare object, a SigilOutput, or the CLI envelope.
pub fn load_receipt(path: &std::path::Path) -> Result<sigil_core::RepresentationReceipt> {
    use crate::cli::helpers::{MAX_INPUT_BYTES, read_bounded_to_string};
    let contents = read_bounded_to_string(path, MAX_INPUT_BYTES, "receipt")?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)?;
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let receipt_value = value.get("receipt").unwrap_or(&value);
    Ok(serde_json::from_value(receipt_value.clone())?)
}

/// Sniff container magic to a modality name. `None` means "no opinion" —
/// unknown or text-ish bytes leave the declared hint alone.
pub use super::delegation::*;
pub use super::perceive::*;
