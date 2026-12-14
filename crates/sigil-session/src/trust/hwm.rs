use super::types::TrustError;
use serde::{Deserialize, Serialize};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

static HWM_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const HWM_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const HWM_LOCK_POLL: Duration = Duration::from_millis(5);
const HWM_LOCK_STALE_AGE: Duration = Duration::from_secs(30);

/// Persistent monotonic high-water mark store for [`super::TrustSnapshot::version`].
pub trait HighWaterMarkStore: Send + Sync {
    /// Return the currently persisted version, if any.
    ///
    /// # Errors
    /// Returns [`TrustError::HighWaterMarkIo`] if persisted state is unreadable.
    fn current(&self) -> Result<Option<u64>, TrustError>;

    /// Reject `version < current` with [`TrustError::RollbackDetected`];
    /// otherwise atomically advance the persisted version to `version`.
    ///
    /// # Errors
    /// Returns [`TrustError::RollbackDetected`] or [`TrustError::HighWaterMarkIo`].
    fn check_and_advance(&self, version: u64) -> Result<(), TrustError>;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HwmRecord {
    version: u64,
}

/// Atomic file-backed [`HighWaterMarkStore`].
#[derive(Debug)]
pub struct FileHighWaterMarkStore {
    path: PathBuf,
    guard: Mutex<()>,
}

impl FileHighWaterMarkStore {
    /// Store the high-water mark at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            guard: Mutex::new(()),
        }
    }

    /// Path to the persisted high-water mark file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn parent_dir(&self) -> &Path {
        self.path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }

    fn read_unlocked(&self) -> Result<Option<u64>, TrustError> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                let record: HwmRecord = serde_json::from_slice(&bytes)
                    .map_err(|e| TrustError::HighWaterMarkIo(format!("corrupt hwm file: {e}")))?;
                Ok(Some(record.version))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(TrustError::HighWaterMarkIo(err.to_string())),
        }
    }

    fn write_atomic_unlocked(&self, version: u64) -> Result<(), TrustError> {
        let parent = self.parent_dir();
        fs::create_dir_all(parent).map_err(|e| TrustError::HighWaterMarkIo(e.to_string()))?;
        let seq = HWM_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".hwm.{}.{seq}.tmp", std::process::id()));
        let bytes = serde_json::to_vec(&HwmRecord { version })
            .map_err(|e| TrustError::HighWaterMarkIo(e.to_string()))?;
        let write_result = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&tmp_path, &self.path)?;
            sync_dir_unix(parent)
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(TrustError::HighWaterMarkIo(err.to_string()));
        }
        Ok(())
    }
}

struct HwmFileLock {
    lock_path: PathBuf,
}

impl HwmFileLock {
    fn acquire(hwm_path: &Path, parent: &Path) -> Result<Self, TrustError> {
        fs::create_dir_all(parent).map_err(|e| TrustError::HighWaterMarkIo(e.to_string()))?;
        let lock_path = lock_file_path(hwm_path);
        let deadline = Instant::now() + HWM_LOCK_TIMEOUT;
        loop {
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&lock_path)
            {
                Ok(_) => return Ok(Self { lock_path }),
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {
                    try_clear_stale_lock(&lock_path);
                    if Instant::now() >= deadline {
                        return Err(TrustError::HighWaterMarkIo(format!(
                            "timed out waiting for hwm lock {}",
                            lock_path.display()
                        )));
                    }
                    std::thread::sleep(HWM_LOCK_POLL);
                }
                Err(err) => return Err(TrustError::HighWaterMarkIo(err.to_string())),
            }
        }
    }
}

impl Drop for HwmFileLock {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn lock_file_path(hwm_path: &Path) -> PathBuf {
    let mut os = hwm_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn try_clear_stale_lock(lock_path: &Path) {
    let Ok(meta) = fs::metadata(lock_path) else {
        return;
    };
    let Ok(modified) = meta.modified() else {
        return;
    };
    if let Ok(age) = SystemTime::now().duration_since(modified)
        && age > HWM_LOCK_STALE_AGE
    {
        let _ = fs::remove_file(lock_path);
    }
}

#[cfg(unix)]
fn sync_dir_unix(dir: &Path) -> std::io::Result<()> {
    let handle = File::open(dir)?;
    match handle.sync_all() {
        Ok(()) => Ok(()),
        Err(err) if matches!(err.kind(), ErrorKind::InvalidInput | ErrorKind::Unsupported) => {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(unix))]
fn sync_dir_unix(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

impl HighWaterMarkStore for FileHighWaterMarkStore {
    fn current(&self) -> Result<Option<u64>, TrustError> {
        let _lock = self
            .guard
            .lock()
            .map_err(|_| TrustError::HighWaterMarkIo("hwm mutex poisoned".into()))?;
        self.read_unlocked()
    }

    fn check_and_advance(&self, version: u64) -> Result<(), TrustError> {
        let _lock = self
            .guard
            .lock()
            .map_err(|_| TrustError::HighWaterMarkIo("hwm mutex poisoned".into()))?;
        let _file_lock = HwmFileLock::acquire(&self.path, self.parent_dir())?;
        if let Some(current) = self.read_unlocked()? {
            if version < current {
                return Err(TrustError::RollbackDetected {
                    current,
                    candidate: version,
                });
            }
            if version == current {
                return Ok(());
            }
        }
        self.write_atomic_unlocked(version)
    }
}
