use anyhow::{Context, Result, anyhow};
use std::fs;

pub(crate) fn is_reserved_dir_name(name: &str) -> bool {
    let folded = name.to_uppercase().to_lowercase();
    folded == ".sigil-locks" || folded == ".sigil-tx"
}

pub(crate) fn has_reserved_internal_dir(path: &std::path::Path) -> bool {
    path.components()
        .any(|c| is_reserved_dir_name(&c.as_os_str().to_string_lossy()))
}

pub(crate) struct ResolvedDest {
    pub(crate) canon_parent: std::path::PathBuf,
    pub(crate) file_name: std::ffi::OsString,
    pub(crate) dest_id: String,
    #[cfg(unix)]
    pub(crate) lock_dev: i128,
    #[cfg(unix)]
    pub(crate) lock_ino: u64,
    #[cfg(unix)]
    pub(crate) dir_fd: fs::File,
    #[cfg(unix)]
    pub(crate) lock_names_fd: fs::File,
    #[cfg(unix)]
    pub(crate) lock_file: fs::File,
}

#[cfg(unix)]
pub(crate) fn fd_dev_ino(file: &fs::File) -> Result<(i128, u64)> {
    let st = rustix::fs::fstat(file)
        .map_err(std::io::Error::from)
        .context("fstat verified file descriptor")?;
    Ok((i128::from(st.st_dev), st.st_ino))
}

#[cfg(unix)]
fn verify_private_dir_meta(dir_file: &fs::File, display: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir_meta = dir_file
        .metadata()
        .with_context(|| format!("stat private dir {}", display.display()))?;
    if !dir_meta.is_dir()
        || dir_meta.uid() != rustix::process::geteuid().as_raw()
        || dir_meta.permissions().mode() & 0o077 != 0
    {
        return Err(anyhow!(
            "private dir {} has unsafe owner or permissions",
            display.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn open_verified_subdir(
    parent_fd: &fs::File,
    parent_display: &std::path::Path,
    name: &str,
) -> Result<fs::File> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let display = parent_display.join(name);
    match rustix::fs::mkdirat(parent_fd, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(err) => {
            return Err(std::io::Error::from(err))
                .with_context(|| format!("create private dir {}", display.display()));
        }
    }
    let fd = rustix::fs::openat(
        parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        anyhow!(
            "private dir {} invalid or symlinked: {err}",
            display.display()
        )
    })?;
    let dir_file = fs::File::from(fd);
    verify_private_dir_meta(&dir_file, &display)?;
    Ok(dir_file)
}

#[cfg(unix)]
pub(crate) fn open_existing_verified_subdir(
    parent_fd: &fs::File,
    parent_display: &std::path::Path,
    name: &str,
) -> Result<Option<fs::File>> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let display = parent_display.join(name);
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(parent_fd, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => {
            return Err(anyhow!(
                "private dir {} invalid or symlinked: {err}",
                display.display()
            ));
        }
    };
    let dir_file = fs::File::from(fd);
    verify_private_dir_meta(&dir_file, &display)?;
    Ok(Some(dir_file))
}

#[cfg(unix)]
fn open_dir_nofollow(path: &std::path::Path) -> Result<fs::File> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)
    .with_context(|| format!("open directory {}", path.display()))?;
    Ok(fs::File::from(fd))
}

#[cfg(unix)]
fn matches_existing_reserved_dir(parent_fd: &fs::File, candidate_fd: &fs::File) -> Result<bool> {
    use rustix::fs::AtFlags;
    use rustix::io::Errno;

    let (c_dev, c_ino) = fd_dev_ino(candidate_fd)?;
    for name in [".sigil-locks", ".sigil-tx"] {
        match rustix::fs::statat(parent_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if i128::from(st.st_dev) == c_dev && st.st_ino == c_ino => return Ok(true),
            Ok(_) | Err(Errno::NOENT) => {}
            Err(err) => {
                return Err(std::io::Error::from(err))
                    .with_context(|| format!("stat reserved directory {name}"));
            }
        }
    }
    Ok(false)
}

#[cfg(unix)]
const MAX_SYMLINK_EXPANSIONS: u32 = 40;

#[cfg(unix)]
fn step_symlink_dir_component(
    cur_canon: &mut std::path::PathBuf,
    cur_fd: &mut fs::File,
    seg: &std::ffi::OsStr,
    symlinks_followed: &mut u32,
) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    use std::os::unix::ffi::OsStringExt;

    let st = rustix::fs::statat(&*cur_fd, seg, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(std::io::Error::from)
        .with_context(|| format!("stat component {}", cur_canon.join(seg).display()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
        return Err(anyhow!(
            "parent component {} is not a directory",
            cur_canon.join(seg).display()
        ));
    }
    if *symlinks_followed >= MAX_SYMLINK_EXPANSIONS {
        return Err(anyhow!("too many levels of symbolic links"));
    }
    *symlinks_followed += 1;
    let target_c = rustix::fs::readlinkat(&*cur_fd, seg, Vec::new())
        .map_err(std::io::Error::from)
        .with_context(|| format!("read symlink {}", cur_canon.join(seg).display()))?;
    let target_path = std::path::PathBuf::from(std::ffi::OsString::from_vec(target_c.into_bytes()));
    if target_path.is_absolute() {
        *cur_canon = std::path::PathBuf::from("/");
        *cur_fd = open_dir_nofollow(std::path::Path::new("/"))?;
    }
    walk_components(cur_canon, cur_fd, &target_path, false, symlinks_followed)
}

#[cfg(unix)]
fn step_normal_dir_component(
    cur_canon: &mut std::path::PathBuf,
    cur_fd: &mut fs::File,
    seg: &std::ffi::OsStr,
    create_parent: bool,
    symlinks_followed: &mut u32,
) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    if is_reserved_dir_name(&seg.to_string_lossy()) {
        return Err(anyhow!(
            "target path cannot reside inside reserved lock/tx directory: {}",
            cur_canon.join(seg).display()
        ));
    }
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let next_fd = match rustix::fs::openat(&*cur_fd, seg, dir_flags, Mode::empty()) {
        Ok(fd) => fs::File::from(fd),
        Err(Errno::NOENT) if create_parent => {
            match rustix::fs::mkdirat(&*cur_fd, seg, Mode::from_raw_mode(0o755)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(err) => {
                    return Err(std::io::Error::from(err))
                        .with_context(|| format!("create dir {}", cur_canon.join(seg).display()));
                }
            }
            let fd = rustix::fs::openat(&*cur_fd, seg, dir_flags, Mode::empty())
                .map_err(std::io::Error::from)
                .with_context(|| format!("open created dir {}", cur_canon.join(seg).display()))?;
            fs::File::from(fd)
        }
        Err(Errno::NOENT) => {
            return Err(anyhow!(
                "parent directory does not exist for {}",
                cur_canon.join(seg).display()
            ));
        }
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return step_symlink_dir_component(cur_canon, cur_fd, seg, symlinks_followed);
        }
        Err(err) => {
            return Err(std::io::Error::from(err))
                .with_context(|| format!("open component {}", cur_canon.join(seg).display()));
        }
    };
    if matches_existing_reserved_dir(&*cur_fd, &next_fd)? {
        return Err(anyhow!(
            "target canonical parent cannot reside inside reserved lock/tx directory: {}",
            cur_canon.join(seg).display()
        ));
    }
    cur_canon.push(seg);
    *cur_fd = next_fd;
    Ok(())
}

#[cfg(unix)]
fn walk_components(
    cur_canon: &mut std::path::PathBuf,
    cur_fd: &mut fs::File,
    path: &std::path::Path,
    create_parent: bool,
    symlinks_followed: &mut u32,
) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    use std::path::Component;

    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                let fd = rustix::fs::openat(
                    &*cur_fd,
                    "..",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(std::io::Error::from)
                .with_context(|| format!("step to parent of {}", cur_canon.display()))?;
                if !cur_canon.pop() || cur_canon.as_os_str().is_empty() {
                    *cur_canon = std::path::PathBuf::from("/");
                }
                if has_reserved_internal_dir(cur_canon) {
                    return Err(anyhow!(
                        "target canonical parent cannot reside inside reserved lock/tx directory: {}",
                        cur_canon.display()
                    ));
                }
                *cur_fd = fs::File::from(fd);
            }
            Component::Normal(seg) => {
                step_normal_dir_component(
                    cur_canon,
                    cur_fd,
                    seg,
                    create_parent,
                    symlinks_followed,
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn resolve_or_create_parent_fd(
    parent: &std::path::Path,
    create_parent: bool,
) -> Result<(std::path::PathBuf, fs::File)> {
    let mut cur_canon = std::path::PathBuf::from("/");
    let mut cur_fd = open_dir_nofollow(std::path::Path::new("/"))?;
    let abs = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current directory")?
            .join(parent)
    };
    let mut symlinks_followed = 0u32;
    walk_components(
        &mut cur_canon,
        &mut cur_fd,
        &abs,
        create_parent,
        &mut symlinks_followed,
    )?;
    Ok((cur_canon, cur_fd))
}

#[cfg(unix)]
fn open_lock_sentinel(
    dir_fd: &fs::File,
    canon_parent: &std::path::Path,
    file_name: &std::ffi::OsStr,
) -> Result<(fs::File, fs::File, i128, u64)> {
    use rustix::fs::{Mode, OFlags};

    let locks_fd = open_verified_subdir(dir_fd, canon_parent, ".sigil-locks")?;
    let locks_display = canon_parent.join(".sigil-locks");
    let lock_names_fd = open_verified_subdir(&locks_fd, &locks_display, "names")?;
    let lock_fd = rustix::fs::openat(
        &lock_names_fd,
        file_name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|err| anyhow!("open lock sentinel {:?}: {err}", file_name))?;
    let lock_file = fs::File::from(lock_fd);
    let st = rustix::fs::fstat(&lock_file)
        .map_err(std::io::Error::from)
        .with_context(|| format!("fstat lock sentinel {:?}", file_name))?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(anyhow!(
            "lock sentinel {:?} is not a regular file",
            file_name
        ));
    }
    lock_names_fd
        .sync_all()
        .context("sync .sigil-locks/names")?;
    locks_fd.sync_all().context("sync .sigil-locks")?;
    dir_fd
        .sync_all()
        .with_context(|| format!("sync parent dir {}", canon_parent.display()))?;
    Ok((lock_names_fd, lock_file, i128::from(st.st_dev), st.st_ino))
}

#[cfg(unix)]
pub(crate) fn resolve_dest(target: &std::path::Path, create_parent: bool) -> Result<ResolvedDest> {
    if has_reserved_internal_dir(target) {
        return Err(anyhow!(
            "target path cannot reside inside reserved lock/tx directory: {}",
            target.display()
        ));
    }
    let file_name = target
        .file_name()
        .ok_or_else(|| anyhow!("target must include a file name: {}", target.display()))?
        .to_os_string();
    if is_reserved_dir_name(&file_name.to_string_lossy()) {
        return Err(anyhow!(
            "target filename collides with reserved directory: {}",
            target.display()
        ));
    }
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let (canon_parent, dir_fd) = resolve_or_create_parent_fd(parent, create_parent)?;
    let (lock_names_fd, lock_file, lock_dev, lock_ino) =
        open_lock_sentinel(&dir_fd, &canon_parent, &file_name)?;
    Ok(ResolvedDest {
        canon_parent,
        file_name,
        dest_id: String::new(),
        lock_dev,
        lock_ino,
        dir_fd,
        lock_names_fd,
        lock_file,
    })
}

#[cfg(not(unix))]
pub(crate) fn resolve_dest(
    _target: &std::path::Path,
    _create_parent: bool,
) -> Result<ResolvedDest> {
    Err(anyhow!(
        "descriptor-confined operations require a Unix host"
    ))
}
