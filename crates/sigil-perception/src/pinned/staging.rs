//! Verified private binary staging for `PinnedTool`.

use super::PinnedTool;
use crate::hex_digest;
use sha2::{Digest, Sha384};
use sigil_multimodal::PerceptionError;
#[cfg(unix)]
use std::io::Write;
use std::io::{self, Read};
use std::path::PathBuf;

/// Upper bound for staging a pinned executable into a private directory (256 MiB).
const MAX_STAGED_BINARY_BYTES: u64 = 256 * 1024 * 1024;

pub(super) struct StagedBinary {
    #[cfg(unix)]
    _dir: tempfile::TempDir,
    pub(super) path: PathBuf,
}

impl PinnedTool {
    #[cfg(not(unix))]
    pub(super) fn stage_verified_binary(&self) -> Result<StagedBinary, PerceptionError> {
        let _ = &self.binary;
        Err(self.failure("verified immutable execution requires Unix".to_string()))
    }

    #[cfg(unix)]
    fn open_binary_nofollow(&self) -> Result<std::fs::File, PerceptionError> {
        use rustix::fs::{Mode, OFlags};
        use rustix::io::Errno;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        if !self.binary.is_absolute() {
            return Err(self.failure("binary path must be absolute".to_string()));
        }
        let fd = rustix::fs::open(
            &self.binary,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(|err| {
            if err == Errno::LOOP {
                self.failure("binary path must not be a symlink".to_string())
            } else {
                self.failure(format!("could not read binary before spawn: {err}"))
            }
        })?;
        let file = std::fs::File::from(fd);
        let meta = file
            .metadata()
            .map_err(|err| self.failure(format!("could not stat open binary: {err}")))?;
        if !meta.is_file() {
            return Err(self.failure("binary path must be a regular file".to_string()));
        }
        let mode = meta.permissions().mode();
        if mode & 0o002 != 0 {
            return Err(self.failure("binary must not be world-writable".to_string()));
        }
        if mode & 0o020 != 0 && meta.uid() != 0 && meta.uid() != rustix::process::geteuid().as_raw()
        {
            return Err(
                self.failure("binary must not be group-writable by another owner".to_string())
            );
        }
        if meta.len() > MAX_STAGED_BINARY_BYTES {
            return Err(self.failure("binary exceeds staged size limit".to_string()));
        }
        Ok(file)
    }

    #[cfg(unix)]
    fn prepare_stage_dir(&self) -> Result<tempfile::TempDir, PerceptionError> {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let dir = tempfile::Builder::new()
            .prefix(".sigil-pinned-")
            .tempdir()
            .map_err(|err| self.failure(format!("could not create staging dir: {err}")))?;
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700))
            .map_err(|err| self.failure(format!("could not restrict staging dir: {err}")))?;
        let lmeta = std::fs::symlink_metadata(dir.path())
            .map_err(|err| self.failure(format!("could not stat staging dir: {err}")))?;
        if lmeta.file_type().is_symlink() || !lmeta.is_dir() {
            return Err(self.failure("staging dir must be a real directory".to_string()));
        }
        if lmeta.uid() != rustix::process::geteuid().as_raw()
            || lmeta.permissions().mode() & 0o077 != 0
        {
            return Err(self.failure("staging dir permissions are unsafe".to_string()));
        }
        Ok(dir)
    }

    #[cfg(unix)]
    fn copy_and_verify_binary(
        &self,
        src: &mut std::fs::File,
        stage_dir: &std::path::Path,
    ) -> Result<PathBuf, PerceptionError> {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let staged_path = stage_dir.join("bin");
        let mut dst = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o700)
            .open(&staged_path)
            .map_err(|err| self.failure(format!("could not stage binary: {err}")))?;
        let mut hasher = Sha384::new();
        let mut buf = [0u8; 16 * 1024];
        let mut total = 0u64;
        loop {
            let n = src.read(&mut buf).map_err(|err| {
                self.failure(format!("could not read binary before spawn: {err}"))
            })?;
            if n == 0 {
                break;
            }
            total = total
                .checked_add(n as u64)
                .filter(|&sum| sum <= MAX_STAGED_BINARY_BYTES)
                .ok_or_else(|| self.failure("binary exceeds staged size limit".to_string()))?;
            hasher.update(&buf[..n]);
            dst.write_all(&buf[..n])
                .map_err(|err| self.failure(format!("could not stage binary: {err}")))?;
        }
        if hex_digest(&hasher.finalize()) != self.binary_digest {
            return Err(self.failure("binary digest changed since pinning".to_string()));
        }
        dst.set_permissions(std::fs::Permissions::from_mode(0o500))
            .map_err(|err| self.failure(format!("could not seal staged binary: {err}")))?;
        dst.sync_all()
            .map_err(|err| self.failure(format!("could not flush staged binary: {err}")))?;
        Ok(staged_path)
    }

    #[cfg(unix)]
    pub(super) fn stage_verified_binary(&self) -> Result<StagedBinary, PerceptionError> {
        let mut src = self.open_binary_nofollow()?;
        let dir = self.prepare_stage_dir()?;
        let path = self.copy_and_verify_binary(&mut src, dir.path())?;
        Ok(StagedBinary { _dir: dir, path })
    }
}

pub(super) fn read_regular_binary(path: &std::path::Path) -> io::Result<Vec<u8>> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        let fd = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .map_err(io::Error::from)?;
        std::fs::File::from(fd)
    };
    #[cfg(not(unix))]
    let file = std::fs::File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "binary path must be a regular file",
        ));
    }
    if meta.len() > MAX_STAGED_BINARY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "binary exceeds staged size limit",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_STAGED_BINARY_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_STAGED_BINARY_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "binary exceeds staged size limit",
        ));
    }
    Ok(bytes)
}
