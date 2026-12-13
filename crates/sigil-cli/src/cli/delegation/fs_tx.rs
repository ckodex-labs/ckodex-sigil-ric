#[cfg(unix)]
use super::dest_resolve::ResolvedDest;
#[cfg(unix)]
use anyhow::{Context, Result, anyhow};
#[cfg(unix)]
use std::fs;

#[cfg(unix)]
fn write_and_sync_dir_entry(
    dir_fd: &fs::File,
    dir_display: &std::path::Path,
    file_name: &str,
    mut file: fs::File,
    bytes: &[u8],
    private: bool,
) -> Result<String> {
    use rustix::fs::AtFlags;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let res = (|| -> Result<()> {
        file.write_all(bytes)
            .with_context(|| format!("write {}/{file_name}", dir_display.display()))?;
        if private {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| format!("set 0600 on {}/{file_name}", dir_display.display()))?;
        }
        file.sync_all()
            .with_context(|| format!("sync {}/{file_name}", dir_display.display()))?;
        dir_fd
            .sync_all()
            .with_context(|| format!("sync private dir {}", dir_display.display()))?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = rustix::fs::unlinkat(dir_fd, file_name, AtFlags::empty());
        return Err(err);
    }
    Ok(file_name.to_string())
}

#[cfg(unix)]
pub(crate) fn stage_file_in_dir_fd(
    dir_fd: &fs::File,
    dir_display: &std::path::Path,
    prefix: &str,
    bytes: &[u8],
    private: bool,
) -> Result<String> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let mode = Mode::from_raw_mode(if private { 0o600 } else { 0o644 });
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for attempt in 0..32u32 {
        let file_name = format!("{prefix}.{}.{attempt}", std::process::id());
        match rustix::fs::openat(dir_fd, &file_name, flags, mode) {
            Ok(fd) => {
                return write_and_sync_dir_entry(
                    dir_fd,
                    dir_display,
                    &file_name,
                    fs::File::from(fd),
                    bytes,
                    private,
                );
            }
            Err(Errno::EXIST) => continue,
            Err(err) => {
                return Err(std::io::Error::from(err))
                    .with_context(|| format!("create {}/{file_name}", dir_display.display()));
            }
        }
    }
    Err(anyhow!(
        "failed to allocate staging file under {}",
        dir_display.display()
    ))
}

#[cfg(unix)]
pub(crate) fn rename_entry_at(
    from_fd: &fs::File,
    from_name: &std::ffi::OsStr,
    to_fd: &fs::File,
    to_name: &std::ffi::OsStr,
) -> Result<()> {
    rustix::fs::renameat(from_fd, from_name, to_fd, to_name)
        .map_err(std::io::Error::from)
        .with_context(|| format!("rename {:?} -> {:?}", from_name, to_name))
}

#[cfg(unix)]
pub(crate) fn unlink_if_exists_at(dir_fd: &fs::File, name: &std::ffi::OsStr) -> Result<()> {
    use rustix::fs::AtFlags;
    use rustix::io::Errno;
    match rustix::fs::unlinkat(dir_fd, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(std::io::Error::from(err)).with_context(|| format!("unlink {:?}", name)),
    }
}

#[cfg(unix)]
pub(crate) fn open_regular_at(
    dir_fd: &fs::File,
    name: &std::ffi::OsStr,
) -> Result<Option<fs::File>> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    match rustix::fs::openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = fs::File::from(fd);
            let meta = file
                .metadata()
                .with_context(|| format!("stat existing entry {:?}", name))?;
            if !meta.file_type().is_file() {
                return Err(anyhow!("entry {:?} must be a regular file", name));
            }
            Ok(Some(file))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP) => Err(anyhow!("entry {:?} must not be a symlink", name)),
        Err(err) => {
            Err(std::io::Error::from(err)).with_context(|| format!("open entry {:?}", name))
        }
    }
}

#[cfg(unix)]
pub(crate) fn read_regular_at(
    dir_fd: &fs::File,
    name: &std::ffi::OsStr,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let Some(file) = open_regular_at(dir_fd, name)? else {
        return Ok(None);
    };
    let meta = file
        .metadata()
        .with_context(|| format!("stat entry {:?}", name))?;
    if meta.len() > max_bytes {
        return Err(anyhow!(
            "entry {:?} exceeds maximum allowed size ({max_bytes} bytes)",
            name
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read entry {:?}", name))?;
    if bytes.len() as u64 > max_bytes {
        return Err(anyhow!(
            "entry {:?} exceeds maximum allowed size ({max_bytes} bytes)",
            name
        ));
    }
    Ok(Some(bytes))
}

#[cfg(unix)]
pub(crate) fn is_regular_at(dir_fd: &fs::File, name: &std::ffi::OsStr) -> Result<bool> {
    use rustix::fs::{AtFlags, FileType};
    use rustix::io::Errno;
    match rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(FileType::from_raw_mode(st.st_mode) == FileType::RegularFile),
        Err(Errno::NOENT) => Ok(false),
        Err(err) => Err(std::io::Error::from(err)).with_context(|| format!("stat {:?}", name)),
    }
}

#[cfg(unix)]
pub(crate) fn ensure_regular_if_present_at(
    dir_fd: &fs::File,
    name: &std::ffi::OsStr,
) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    use rustix::io::Errno;
    match rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
            Err(anyhow!("entry {:?} must be a regular file", name))
        }
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(std::io::Error::from(err)).with_context(|| format!("stat {:?}", name)),
    }
}

#[cfg(unix)]
pub(crate) fn same_entry_inode_at(a: &ResolvedDest, b: &ResolvedDest) -> bool {
    use rustix::fs::AtFlags;
    let Ok(sa) = rustix::fs::statat(&a.dir_fd, &a.file_name, AtFlags::empty()) else {
        return false;
    };
    let Ok(sb) = rustix::fs::statat(&b.dir_fd, &b.file_name, AtFlags::empty()) else {
        return false;
    };
    sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino
}

#[cfg(unix)]
pub(crate) fn list_entry_names_at(dir_fd: &fs::File) -> Result<Vec<std::ffi::OsString>> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::ffi::OsStringExt;

    let dup = rustix::fs::openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)
    .context("reopen verified directory for listing")?;
    let dir = rustix::fs::Dir::new(dup).map_err(std::io::Error::from)?;
    let mut out = Vec::new();
    for entry in dir {
        let entry = entry.map_err(std::io::Error::from)?;
        let bytes = entry.file_name().to_bytes();
        if bytes != b"." && bytes != b".." {
            out.push(std::ffi::OsString::from_vec(bytes.to_vec()));
        }
    }
    Ok(out)
}

#[cfg(unix)]
pub(crate) fn write_entry_atomic_at(
    dir_fd: &fs::File,
    dir_display: &std::path::Path,
    prefix: &str,
    final_name: &str,
    bytes: &[u8],
    private: bool,
) -> Result<()> {
    let tmp_name = stage_file_in_dir_fd(dir_fd, dir_display, prefix, bytes, private)?;
    let tmp_os = std::ffi::OsStr::new(&tmp_name);
    if let Err(err) = rename_entry_at(dir_fd, tmp_os, dir_fd, std::ffi::OsStr::new(final_name)) {
        let _ = unlink_if_exists_at(dir_fd, tmp_os);
        return Err(err).with_context(|| format!("commit {}/{final_name}", dir_display.display()));
    }
    dir_fd
        .sync_all()
        .with_context(|| format!("sync dir {}", dir_display.display()))?;
    Ok(())
}
