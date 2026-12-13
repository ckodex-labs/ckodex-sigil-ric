use super::dest_resolve::{ResolvedDest, resolve_dest};
use anyhow::{Context, Result, anyhow};
use std::fs;

#[cfg(unix)]
pub(crate) struct RegistryLockGuard(fs::File);

#[cfg(unix)]
impl Drop for RegistryLockGuard {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

#[cfg(not(unix))]
pub(crate) struct RegistryLockGuard;

pub(crate) fn is_valid_dest_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(unix)]
fn generate_dest_id(dest: &ResolvedDest) -> String {
    use sha2::{Digest, Sha256};
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = Sha256::new();
    hasher.update(b"sigil-dest-v2\0");
    for idx in 0..4u64 {
        hasher.update(RandomState::new().hash_one(idx).to_le_bytes());
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    hasher.update(dest.lock_ino.to_le_bytes());
    hasher.update(dest.file_name.as_bytes());
    let digest = hasher.finalize();
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(unix)]
pub(crate) fn read_locked_dest_id(
    dest: &ResolvedDest,
    _lock: &RegistryLockGuard,
) -> Result<Option<String>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = &dest.lock_file;
    file.seek(SeekFrom::Start(0))
        .with_context(|| format!("seek lock sentinel {:?}", dest.file_name))?;
    let mut buf = Vec::new();
    (&dest.lock_file)
        .take(65)
        .read_to_end(&mut buf)
        .with_context(|| format!("read lock sentinel {:?}", dest.file_name))?;
    if buf.is_empty() {
        return Ok(None);
    }
    let text = std::str::from_utf8(&buf).map_err(|_| {
        anyhow!(
            "corrupted destination id in lock sentinel {:?}",
            dest.file_name
        )
    })?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    if !is_valid_dest_id(trimmed) {
        return Err(anyhow!(
            "corrupted destination id in lock sentinel {:?}",
            dest.file_name
        ));
    }
    dest.lock_file
        .sync_all()
        .with_context(|| format!("sync lock sentinel {:?}", dest.file_name))?;
    dest.lock_names_fd
        .sync_all()
        .context("sync .sigil-locks/names")?;
    Ok(Some(trimmed.to_string()))
}

#[cfg(unix)]
pub(crate) fn write_new_locked_dest_id(
    dest: &mut ResolvedDest,
    _lock: &RegistryLockGuard,
) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};

    let id = generate_dest_id(dest);
    let mut writer = &dest.lock_file;
    writer
        .seek(SeekFrom::Start(0))
        .and_then(|_| writer.write_all(id.as_bytes()))
        .and_then(|_| writer.set_len(id.len() as u64))
        .with_context(|| format!("write destination id to lock sentinel {:?}", dest.file_name))?;
    dest.lock_file
        .sync_all()
        .with_context(|| format!("sync lock sentinel {:?}", dest.file_name))?;
    dest.lock_names_fd
        .sync_all()
        .context("sync .sigil-locks/names")?;
    dest.dest_id = id;
    Ok(())
}

#[cfg(unix)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn init_locked_dest_id(dest: &mut ResolvedDest, lock: &RegistryLockGuard) -> Result<()> {
    if let Some(id) = read_locked_dest_id(dest, lock)? {
        dest.dest_id = id;
        return Ok(());
    }
    write_new_locked_dest_id(dest, lock)
}

#[cfg(unix)]
pub(crate) fn entry_matches_dest_lock(dest: &ResolvedDest, name: &std::ffi::OsStr) -> Result<bool> {
    use rustix::fs::{AtFlags, FileType};
    use rustix::io::Errno;

    match rustix::fs::statat(&dest.lock_names_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && i128::from(st.st_dev) == dest.lock_dev
            && st.st_ino == dest.lock_ino),
        Err(Errno::NOENT) => Ok(false),
        Err(err) => {
            Err(std::io::Error::from(err)).with_context(|| format!("stat lock name {:?}", name))
        }
    }
}

#[cfg(unix)]
pub(crate) fn lock_resolved_dest(dest: &ResolvedDest) -> Result<RegistryLockGuard> {
    let locks_display = dest.canon_parent.join(".sigil-locks").join("names");
    let file = dest
        .lock_file
        .try_clone()
        .with_context(|| format!("clone lock handle for {}", locks_display.display()))?;
    flock_exclusive(file, &locks_display, &dest.file_name.to_string_lossy())
}

#[cfg(unix)]
fn flock_exclusive(
    file: fs::File,
    lock_dir: &std::path::Path,
    file_name: &str,
) -> Result<RegistryLockGuard> {
    for _ in 0..50 {
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(RegistryLockGuard(file)),
            Err(err) if err == rustix::io::Errno::WOULDBLOCK || err == rustix::io::Errno::AGAIN => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(err) => {
                return Err(std::io::Error::from(err))
                    .with_context(|| format!("acquire lock {}/{file_name}", lock_dir.display()));
            }
        }
    }
    Err(anyhow!(
        "timed out acquiring lock {}/{file_name} for registry update",
        lock_dir.display()
    ))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn registry_lock_path(target: &std::path::Path) -> Result<std::path::PathBuf> {
    #[cfg(unix)]
    {
        let dest = resolve_dest(target, true)?;
        Ok(dest
            .canon_parent
            .join(".sigil-locks")
            .join("names")
            .join(&dest.file_name))
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        Err(anyhow!(
            "OS-backed crash-safe file locking requires a Unix host"
        ))
    }
}
