//! One primitive for every pinned external tool (OCR, ASR, renderers, ffmpeg).
//!
//! A [`PinnedTool`] is a binary pinned by SHA-384 at construction plus a fixed
//! argument vector. Execution is bounded and fail-closed:
//! - artifact bytes travel on stdin, never in an argument;
//! - a wall-clock timeout and a stdout cap bound every run; exceeding either is
//!   a named [`PerceptionError::ExtractorFailed`], never a partial result;
//! - a non-zero exit is an error carrying a bounded stderr tail;
//! - a tool that exits cleanly while part of its input was never delivered
//!   yields output with [`ToolOutput::input_unread`] = true, which callers
//!   surface as a truncated channel. This is observed only when the tool
//!   closes stdin before the write finishes (always the case for inputs
//!   larger than the OS pipe buffer). Input that fits the pipe buffer is
//!   accepted by the OS whether or not the tool reads it, so
//!   `input_unread = false` means "no unread input observed", never "the
//!   tool read everything".
//!
//! A stdout or stderr handle inherited by a grandchild can outlive the killed
//! child; the reader thread then ends when that grandchild exits. The run
//! itself still returns at the deadline.

use sha2::{Digest, Sha384};
use sigil_multimodal::{ExtractorIdentity, PerceptionError};
use std::io::{self, Read, Write};
use std::path::PathBuf;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

use crate::hex_digest;

/// Extractor-identity name for OCR text channels.
pub const OCR_EXTRACTOR: &str = "external-ocr";
/// Extractor-identity name for ASR transcript channels.
pub const TRANSCRIPT_EXTRACTOR: &str = "external-transcript";

/// Upper bound for staging a pinned executable into a private directory (256 MiB).
const MAX_STAGED_BINARY_BYTES: u64 = 256 * 1024 * 1024;
/// Bytes of stderr kept for error messages (the tail, where tools report).
const STDERR_TAIL_BYTES: usize = 2048;
/// Spawn retries on `ETXTBSY`, with a linearly growing pause (at most
/// 20 + 40 + 60 + 80 + 100 ms in all).
const BUSY_RETRIES: u32 = 5;
const BUSY_BACKOFF: Duration = Duration::from_millis(20);
/// Granularity of the post-EOF exit wait. Only reached after the tool has
/// closed stdout, so the loop runs a handful of times at most.
const EXIT_POLL: Duration = Duration::from_millis(5);

/// Resource bounds for one tool run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecLimits {
    /// Wall-clock bound from spawn to exit.
    pub timeout: Duration,
    /// Largest stdout accepted. One byte more is an error, not a truncation.
    pub max_stdout_bytes: usize,
}

impl ExecLimits {
    /// 120 s. OCR or ASR over one admitted artifact takes seconds on CPU; the
    /// bound exists to stop a wedged tool, not to race a slow one.
    pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
    /// 256 MiB. The largest legitimate stdout is the video frame pipe (a
    /// capped run of PNG frames); text tools stay far below it.
    pub const DEFAULT_MAX_STDOUT_BYTES: usize = 256 * 1024 * 1024;
}

impl Default for ExecLimits {
    fn default() -> Self {
        Self {
            timeout: Self::DEFAULT_TIMEOUT,
            max_stdout_bytes: Self::DEFAULT_MAX_STDOUT_BYTES,
        }
    }
}

/// A successful run's output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ToolOutput<T> {
    /// What the tool wrote to stdout.
    pub output: T,
    /// True when the tool exited while part of its input was observed
    /// undelivered. False is the absence of that observation, not proof that
    /// the tool consumed every byte (see the module docs).
    pub input_unread: bool,
}

/// A digest-pinned external binary with fixed arguments.
#[derive(Clone, Debug)]
pub struct PinnedTool {
    /// Path to the binary. Pinned by digest at construction.
    pub binary: PathBuf,
    /// Arguments passed to the binary.
    pub args: Vec<String>,
    /// Human-readable version label recorded in extractor identity.
    pub version: String,
    /// SHA-384 over the binary, computed at pin time.
    pub binary_digest: String,
    /// SHA-384 (hex) of each declared model artifact (weights, tokenizer,
    /// language data) that decides this tool's output, in declaration order.
    pub model_digests: Vec<String>,
    /// Execution bounds.
    pub limits: ExecLimits,
}

impl PinnedTool {
    /// Pins a binary: reads it and records its SHA-384 digest.
    ///
    /// # Errors
    ///
    /// The I/O error from reading the binary (missing, unreadable).
    pub fn pin(binary: PathBuf, args: Vec<String>, version: String) -> io::Result<Self> {
        let binary = std::fs::canonicalize(&binary)?;
        let bytes = read_regular_binary(&binary)?;
        let binary_digest = hex_digest(&Sha384::digest(&bytes));
        Ok(Self {
            binary,
            args,
            version,
            binary_digest,
            model_digests: Vec::new(),
            limits: ExecLimits::default(),
        })
    }

    /// Declares the model artifacts this tool loads, pinning each by SHA-384.
    /// They are bound into the extractor identity (RIC-R-4).
    ///
    /// # Errors
    ///
    /// The I/O error for the first artifact that cannot be read: a declared
    /// model that is missing is a configuration error.
    pub fn with_models(mut self, models: &[PathBuf]) -> io::Result<Self> {
        for model in models {
            let bytes = std::fs::read(model).map_err(|err| {
                io::Error::new(
                    err.kind(),
                    format!("model artifact {}: {err}", model.display()),
                )
            })?;
            self.model_digests.push(hex_digest(&Sha384::digest(&bytes)));
        }
        Ok(self)
    }

    /// Replaces the execution bounds.
    #[must_use]
    pub fn with_limits(mut self, limits: ExecLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The v2 extractor identity recorded on channels this tool produced:
    /// binary digest, pinned arguments and declared model digests.
    #[must_use]
    pub fn identity(&self, name: &str) -> ExtractorIdentity {
        ExtractorIdentity::bound(
            name.to_string(),
            self.version.clone(),
            self.binary_digest.clone(),
            self.args.clone(),
            self.model_digests.clone(),
        )
    }

    /// Runs the tool and decodes stdout as UTF-8 text.
    ///
    /// # Errors
    ///
    /// Everything [`PinnedTool::run_with`] reports, plus non-UTF-8 output.
    pub fn extract(&self, bytes: &[u8]) -> Result<ToolOutput<String>, PerceptionError> {
        let run = self.run(bytes)?;
        let text = String::from_utf8(run.output)
            .map_err(|_| self.failure("wrote non-UTF-8 output".to_string()))?;
        Ok(ToolOutput {
            output: text,
            input_unread: run.input_unread,
        })
    }

    /// Runs the tool with its pinned arguments.
    ///
    /// # Errors
    ///
    /// See [`PinnedTool::run_with`].
    pub fn run(&self, bytes: &[u8]) -> Result<ToolOutput<Vec<u8>>, PerceptionError> {
        self.run_with(bytes, &[])
    }

    /// Runs the tool with per-invocation arguments appended after the pinned
    /// set (e.g. `-f N -l N` to select one page). Callers record appended
    /// arguments as evidence.
    ///
    /// # Errors
    ///
    /// [`PerceptionError::ExtractorFailed`] naming the cause: spawn failure,
    /// timeout, stdout over the cap, or a non-zero exit (with a stderr tail).
    pub fn run_with(
        &self,
        bytes: &[u8],
        extra_args: &[String],
    ) -> Result<ToolOutput<Vec<u8>>, PerceptionError> {
        let deadline = Instant::now() + self.limits.timeout;
        let (mut child, _staged) = self.spawn_child(extra_args)?;
        let pipes = self.take_pipes(&mut child)?;
        let writer = self.spawn_io(&mut child, "stdin", write_all(pipes.0, bytes.to_vec()))?;
        let stdout = self.spawn_io(&mut child, "stdout", read_capped(pipes.1, self.limits))?;
        let stderr = self.spawn_io(&mut child, "stderr", read_tail(pipes.2))?;

        let output = self.await_stdout(&mut child, &stdout, deadline)?;
        let status = self.await_exit(&mut child, deadline)?;
        if !status.success() {
            let tail = stderr.recv_timeout(EXIT_POLL * 20).unwrap_or_default();
            return Err(self.failure(format!("exited with {status}{}", stderr_suffix(&tail))));
        }
        // A write that failed, or that had not finished after the tool exited,
        // left input undelivered.
        let input_unread = !matches!(writer.recv_timeout(EXIT_POLL * 20), Ok(Ok(())));
        Ok(ToolOutput {
            output,
            input_unread,
        })
    }

    fn failure(&self, what: String) -> PerceptionError {
        let name = self.binary.file_name().map_or_else(
            || self.binary.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        PerceptionError::ExtractorFailed(format!("pinned tool {name} ({}) {what}", self.version))
    }

    fn take_pipes(
        &self,
        child: &mut Child,
    ) -> Result<(ChildStdin, ChildStdout, ChildStderr), PerceptionError> {
        match (child.stdin.take(), child.stdout.take(), child.stderr.take()) {
            (Some(stdin), Some(stdout), Some(stderr)) => Ok((stdin, stdout, stderr)),
            _ => {
                kill(child);
                Err(self.failure("started without its stdio pipes".to_string()))
            }
        }
    }

    #[cfg(not(unix))]
    fn stage_verified_binary(&self) -> Result<StagedBinary, PerceptionError> {
        let _ = &self.binary;
        Err(self.failure("verified immutable execution requires Unix".to_string()))
    }

    #[cfg(unix)]
    fn open_binary_nofollow(&self) -> Result<std::fs::File, PerceptionError> {
        use rustix::fs::{Mode, OFlags};
        use rustix::io::Errno;
        use std::os::unix::fs::PermissionsExt;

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
        if meta.permissions().mode() & 0o002 != 0 {
            return Err(self.failure("binary must not be world-writable".to_string()));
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
    fn stage_verified_binary(&self) -> Result<StagedBinary, PerceptionError> {
        let mut src = self.open_binary_nofollow()?;
        let dir = self.prepare_stage_dir()?;
        let path = self.copy_and_verify_binary(&mut src, dir.path())?;
        Ok(StagedBinary { _dir: dir, path })
    }

    /// Spawns a private read-only copy verified from an open descriptor by
    /// SHA-384, stripping ambient environment variables down to an allowlisted
    /// runtime set. `ETXTBSY` ("text file busy") is retried a bounded number
    /// of times; every other spawn error fails at once.
    fn spawn_child(&self, extra_args: &[String]) -> Result<(Child, StagedBinary), PerceptionError> {
        const ALLOWED_ENV: &[&str] = &[
            "PATH",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TMPDIR",
            "HOME",
            "TESSDATA_PREFIX",
            "XDG_CACHE_HOME",
            "SystemRoot",
            "TEMP",
            "TMP",
        ];

        let staged = self.stage_verified_binary()?;
        let mut attempt = 0;
        loop {
            let mut cmd = Command::new(&staged.path);
            cmd.env_clear();
            for key in ALLOWED_ENV {
                if let Some(val) = std::env::var_os(key) {
                    cmd.env(key, val);
                }
            }
            let spawned = cmd
                .args(&self.args)
                .args(extra_args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn();
            match spawned {
                Ok(child) => return Ok((child, staged)),
                Err(err)
                    if err.kind() == std::io::ErrorKind::ExecutableFileBusy
                        && attempt < BUSY_RETRIES =>
                {
                    attempt += 1;
                    thread::sleep(BUSY_BACKOFF * attempt);
                }
                Err(err) => return Err(self.failure(format!("could not spawn: {err}"))),
            }
        }
    }

    fn spawn_io<T: Send + 'static>(
        &self,
        child: &mut Child,
        stream: &str,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<Receiver<T>, PerceptionError> {
        let (tx, rx) = mpsc::channel();
        thread::Builder::new()
            .name(format!("sigil-pinned-{stream}"))
            .spawn(move || {
                // The receiver may have given up (timeout); nothing to report.
                let _ = tx.send(work());
            })
            .map(|_| rx)
            .map_err(|err| {
                kill(child);
                self.failure(format!("could not start the {stream} thread: {err}"))
            })
    }

    fn await_stdout(
        &self,
        child: &mut Child,
        stdout: &Receiver<io::Result<Capped>>,
        deadline: Instant,
    ) -> Result<Vec<u8>, PerceptionError> {
        let received = stdout.recv_timeout(deadline.saturating_duration_since(Instant::now()));
        match received {
            Ok(Ok(Capped::Complete(bytes))) => Ok(bytes),
            Ok(Ok(Capped::Overflow)) => {
                kill(child);
                Err(self.failure(format!(
                    "wrote more than {} bytes to stdout",
                    self.limits.max_stdout_bytes
                )))
            }
            Ok(Err(err)) => {
                kill(child);
                Err(self.failure(format!("stdout read failed: {err}")))
            }
            Err(_) => {
                kill(child);
                Err(self.timed_out())
            }
        }
    }

    fn await_exit(
        &self,
        child: &mut Child,
        deadline: Instant,
    ) -> Result<ExitStatus, PerceptionError> {
        loop {
            match child.try_wait() {
                Ok(Some(status)) => return Ok(status),
                Ok(None) if Instant::now() < deadline => thread::sleep(EXIT_POLL),
                Ok(None) => {
                    kill(child);
                    return Err(self.timed_out());
                }
                Err(err) => {
                    kill(child);
                    return Err(self.failure(format!("wait failed: {err}")));
                }
            }
        }
    }

    fn timed_out(&self) -> PerceptionError {
        self.failure(format!("timed out after {:?}", self.limits.timeout))
    }
}

enum Capped {
    Complete(Vec<u8>),
    Overflow,
}

fn kill(child: &mut Child) {
    // Best effort: the child may already have exited.
    let _ = child.kill();
    let _ = child.wait();
}

fn write_all(mut stdin: ChildStdin, payload: Vec<u8>) -> impl FnOnce() -> io::Result<()> {
    move || {
        stdin.write_all(&payload)?;
        stdin.flush()
    }
}

fn read_capped(stdout: ChildStdout, limits: ExecLimits) -> impl FnOnce() -> io::Result<Capped> {
    move || {
        let cap = limits.max_stdout_bytes;
        let mut buffer = Vec::new();
        let limit = u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1);
        stdout.take(limit).read_to_end(&mut buffer)?;
        Ok(if buffer.len() > cap {
            Capped::Overflow
        } else {
            Capped::Complete(buffer)
        })
    }
}

fn read_tail(mut stderr: ChildStderr) -> impl FnOnce() -> String {
    move || {
        let mut tail: Vec<u8> = Vec::new();
        let mut chunk = [0u8; 4096];
        while let Ok(read) = stderr.read(&mut chunk) {
            if read == 0 {
                break;
            }
            tail.extend_from_slice(&chunk[..read]);
            if tail.len() > STDERR_TAIL_BYTES {
                tail.drain(..tail.len() - STDERR_TAIL_BYTES);
            }
        }
        String::from_utf8_lossy(&tail).trim().to_string()
    }
}

fn stderr_suffix(tail: &str) -> String {
    if tail.is_empty() {
        String::new()
    } else {
        format!("; stderr: {tail}")
    }
}

fn read_regular_binary(path: &std::path::Path) -> io::Result<Vec<u8>> {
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

struct StagedBinary {
    #[cfg(unix)]
    _dir: tempfile::TempDir,
    path: PathBuf,
}

#[cfg(test)]
mod tests;
