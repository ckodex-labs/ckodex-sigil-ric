#[cfg(unix)]
use super::keygen_tx::{
    KeygenJournal, KeygenTxHandles, MAX_JOURNAL_BYTES, is_safe_single_filename, keygen_pair_tag,
    keygen_pub_fence_name,
};
#[cfg(unix)]
use anyhow::Context;
use anyhow::{Result, anyhow};
#[cfg(unix)]
use std::fs;

#[cfg(unix)]
fn journal_targets_any_dest(
    j: &KeygenJournal,
    entry: &str,
    dests: &[&crate::cli::delegation::ResolvedDest],
) -> Result<bool> {
    if !is_safe_single_filename(&j.out_private_name) || !is_safe_single_filename(&j.out_public_name)
    {
        return Err(anyhow!(
            "malformed pending keygen journal {entry} contains unsafe destination filename"
        ));
    }
    let check_pub = j.same_parent_dir != Some(false);
    for d in dests {
        if crate::cli::delegation::entry_matches_dest_lock(
            d,
            std::ffi::OsStr::new(&j.out_private_name),
        )? || (check_pub
            && crate::cli::delegation::entry_matches_dest_lock(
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
    dest: &crate::cli::delegation::ResolvedDest,
) -> Result<()> {
    let Some(bytes) = crate::cli::delegation::read_regular_at(
        tx_fd,
        std::ffi::OsStr::new(entry),
        MAX_JOURNAL_BYTES,
    )?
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
    dest: &crate::cli::delegation::ResolvedDest,
) -> Result<()> {
    let Some(bytes) = crate::cli::delegation::read_regular_at(
        tx_fd,
        std::ffi::OsStr::new(entry),
        MAX_JOURNAL_BYTES,
    )?
    else {
        return Ok(());
    };
    let val: serde_json::Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("malformed pending keygen fence {entry}"))?;
    let name = parse_fence_public_name(&val, entry)?;
    if crate::cli::delegation::entry_matches_dest_lock(dest, std::ffi::OsStr::new(name))? {
        return Err(anyhow!(
            "empty lock sentinel {:?} has pending keygen fence {entry}; refusing to assign a new destination id",
            dest.file_name
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn ensure_no_pending_markers_for_empty_sentinel(
    dest: &crate::cli::delegation::ResolvedDest,
) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let Some(tx_fd) = crate::cli::delegation::open_existing_verified_subdir(
        &dest.dir_fd,
        &dest.canon_parent,
        ".sigil-tx",
    )?
    else {
        return Ok(());
    };
    for raw_entry in crate::cli::delegation::list_entry_names_at(&tx_fd)? {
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

#[cfg(any(unix, test))]
fn parse_two_id_marker<'a>(entry: &'a str, prefix: &str) -> Option<(&'a str, &'a str)> {
    let stem = entry.strip_prefix(prefix)?.strip_suffix(".json")?;
    let (a, b) = stem.split_once('.')?;
    if crate::cli::delegation::is_valid_dest_id(a) && crate::cli::delegation::is_valid_dest_id(b) {
        Some((a, b))
    } else {
        None
    }
}

#[cfg(any(unix, test))]
pub(in crate::cli) fn parse_two_id_marker_bytes<'a>(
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
    local_dests: &[&crate::cli::delegation::ResolvedDest],
) -> Result<()> {
    let Some(bytes) = crate::cli::delegation::read_regular_at(
        tx_fd,
        std::ffi::OsStr::new(entry),
        MAX_JOURNAL_BYTES,
    )?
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
    local_dests: &[&crate::cli::delegation::ResolvedDest],
) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    for raw_entry in crate::cli::delegation::list_entry_names_at(tx_fd)? {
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
    local_dests: &[&crate::cli::delegation::ResolvedDest],
) -> Result<()> {
    let Some(bytes) = crate::cli::delegation::read_regular_at(
        tx_fd,
        std::ffi::OsStr::new(entry),
        MAX_JOURNAL_BYTES,
    )?
    else {
        return Ok(());
    };
    let val: serde_json::Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("malformed pending keygen fence {entry}"))?;
    let name = parse_fence_public_name(&val, entry)?;
    for d in local_dests {
        if crate::cli::delegation::entry_matches_dest_lock(d, std::ffi::OsStr::new(name))? {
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
    local_dests: &[&crate::cli::delegation::ResolvedDest],
) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    for raw_entry in crate::cli::delegation::list_entry_names_at(tx_fd)? {
        let bytes = raw_entry.as_bytes();
        if !own_fence.is_empty() && bytes == own_fence.as_bytes() {
            continue;
        }
        let Some((entry, f_pub, f_priv)) = parse_two_id_marker_bytes(bytes, "pub-fence.", "fence")?
        else {
            continue;
        };
        if f_pub == priv_id || f_pub == pub_id || f_priv == priv_id || f_priv == pub_id {
            let hint = crate::cli::delegation::read_regular_at(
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
    local_dests: &[&crate::cli::delegation::ResolvedDest],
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
pub(super) fn check_no_conflicting_pending_tx(
    h: &KeygenTxHandles,
    own_journal: &str,
    own_fence: &str,
) -> Result<()> {
    if crate::cli::delegation::fd_dev_ino(&h.priv_tx_fd)?
        == crate::cli::delegation::fd_dev_ino(&h.pub_tx_fd)?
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
        let actual_same = crate::cli::delegation::fd_dev_ino(&h.priv_dest.dir_fd)?
            == crate::cli::delegation::fd_dev_ino(&h.pub_dest.dir_fd)?;
        if actual_same != expected_same {
            return Err(anyhow!("keygen journal parent directory layout mismatch"));
        }
    }
    Ok(())
}

#[cfg(unix)]
fn check_journal_tx_entries_regular(
    h: &KeygenTxHandles,
    journal_name: &str,
    j: &KeygenJournal,
) -> Result<()> {
    use crate::cli::delegation::ensure_regular_if_present_at;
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
    ensure_regular_if_present_at(
        &h.priv_dest.dir_fd,
        std::ffi::OsStr::new(&j.out_private_name),
    )?;
    ensure_regular_if_present_at(&h.pub_dest.dir_fd, std::ffi::OsStr::new(&j.out_public_name))?;
    for name in priv_tx_names {
        ensure_regular_if_present_at(&h.priv_tx_fd, std::ffi::OsStr::new(name))?;
    }
    for name in pub_tx_names {
        ensure_regular_if_present_at(&h.pub_tx_fd, std::ffi::OsStr::new(name))?;
    }
    Ok(())
}

#[cfg(unix)]
pub(super) fn validate_journal(
    h: &KeygenTxHandles,
    journal_name: &str,
    j: &KeygenJournal,
) -> Result<()> {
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
    if !crate::cli::delegation::entry_matches_dest_lock(
        &h.priv_dest,
        std::ffi::OsStr::new(&j.out_private_name),
    )? || !crate::cli::delegation::entry_matches_dest_lock(
        &h.pub_dest,
        std::ffi::OsStr::new(&j.out_public_name),
    )? {
        return Err(anyhow!(
            "keygen journal destination names are not locked aliases"
        ));
    }
    check_journal_tx_entries_regular(h, journal_name, j)
}
