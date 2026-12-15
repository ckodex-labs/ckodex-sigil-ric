use super::types::TrustError;
use serde::{Deserialize, Serialize};
use sigil_core::signing::sha384_hex;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

static HWM_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
const HWM_LOCK_TIMEOUT: Duration = Duration::from_secs(5);
const HWM_LOCK_POLL: Duration = Duration::from_millis(5);
const HWM_LOCK_STALE_AGE: Duration = Duration::from_secs(30);

/// Cryptographic commitment binding a monotonic snapshot version to its content digests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotCommitment {
    pub version: u64,
    pub snapshot_sha384: String,
    pub root_policy_sha384: String,
}

/// Optional external witness consulted before committing a new high-water mark.
pub trait MonotonicWitness: Send + Sync {
    /// Verify and atomically commit `commitment` before local HWM advancement.
    ///
    /// # Errors
    /// Returns [`TrustError`] if the witness refuses or cannot persist the commitment.
    fn verify_and_commit(&self, commitment: &SnapshotCommitment) -> Result<(), TrustError>;
}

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

    /// Reject rollback or same-version content equivocation, consult any witness,
    /// and atomically persist `commitment`.
    ///
    /// # Errors
    /// Returns [`TrustError`] on rollback, equivocation, missing state, or witness/IO failure.
    fn check_and_advance_committed(
        &self,
        commitment: &SnapshotCommitment,
    ) -> Result<(), TrustError> {
        self.check_and_advance(commitment.version)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HwmRecord {
    version: u64,
    #[serde(default)]
    snapshot_sha384: Option<String>,
    #[serde(default)]
    root_policy_sha384: Option<String>,
    #[serde(default)]
    prev_commit_sha384: Option<String>,
}

/// Atomic file-backed [`HighWaterMarkStore`].
pub struct FileHighWaterMarkStore {
    path: PathBuf,
    guard: Mutex<()>,
    require_established: bool,
    witness: Option<Arc<dyn MonotonicWitness>>,
}

impl fmt::Debug for FileHighWaterMarkStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileHighWaterMarkStore")
            .field("path", &self.path)
            .field("require_established", &self.require_established)
            .field("has_witness", &self.witness.is_some())
            .finish()
    }
}

impl FileHighWaterMarkStore {
    /// Store the high-water mark at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            guard: Mutex::new(()),
            require_established: false,
            witness: None,
        }
    }

    /// Require an existing established HWM file on disk before allowing updates.
    #[must_use]
    pub fn with_require_established(mut self, required: bool) -> Self {
        self.require_established = required;
        self
    }

    /// Attach an external [`MonotonicWitness`] consulted before persisting state.
    #[must_use]
    pub fn with_witness(mut self, witness: Arc<dyn MonotonicWitness>) -> Self {
        self.witness = Some(witness);
        self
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

    fn read_record_unlocked(&self) -> Result<Option<(HwmRecord, String)>, TrustError> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                let record: HwmRecord = serde_json::from_slice(&bytes)
                    .map_err(|e| TrustError::HighWaterMarkIo(format!("corrupt hwm file: {e}")))?;
                Ok(Some((record, sha384_hex(&bytes))))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(TrustError::HighWaterMarkIo(err.to_string())),
        }
    }

    fn write_record_atomic_unlocked(&self, record: &HwmRecord) -> Result<(), TrustError> {
        let parent = self.parent_dir();
        fs::create_dir_all(parent).map_err(|e| TrustError::HighWaterMarkIo(e.to_string()))?;
        let seq = HWM_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".hwm.{}.{seq}.tmp", std::process::id()));
        let bytes =
            serde_json::to_vec(record).map_err(|e| TrustError::HighWaterMarkIo(e.to_string()))?;
        let write_result = write_private_file_and_rename(&tmp_path, &self.path, parent, &bytes);
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(TrustError::HighWaterMarkIo(err.to_string()));
        }
        Ok(())
    }
}

fn write_private_file_and_rename(
    tmp_path: &Path,
    dest_path: &Path,
    parent: &Path,
    bytes: &[u8],
) -> std::io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    let mut file = opts.open(tmp_path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    fs::rename(tmp_path, dest_path)?;
    sync_dir_unix(parent)
}

fn check_same_version_equivocation(
    existing: &HwmRecord,
    commitment: &SnapshotCommitment,
) -> Result<(), TrustError> {
    if let Some(prev_snap) = &existing.snapshot_sha384
        && prev_snap != &commitment.snapshot_sha384
    {
        return Err(TrustError::EquivocationDetected {
            version: commitment.version,
            expected_digest: prev_snap.clone(),
            actual_digest: commitment.snapshot_sha384.clone(),
        });
    }
    if let Some(prev_policy) = &existing.root_policy_sha384
        && prev_policy != &commitment.root_policy_sha384
    {
        return Err(TrustError::EquivocationDetected {
            version: commitment.version,
            expected_digest: prev_policy.clone(),
            actual_digest: commitment.root_policy_sha384.clone(),
        });
    }
    Ok(())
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
        Ok(self.read_record_unlocked()?.map(|(r, _)| r.version))
    }

    fn check_and_advance(&self, version: u64) -> Result<(), TrustError> {
        let _lock = self
            .guard
            .lock()
            .map_err(|_| TrustError::HighWaterMarkIo("hwm mutex poisoned".into()))?;
        let _file_lock = HwmFileLock::acquire(&self.path, self.parent_dir())?;
        let prev = self.read_record_unlocked()?;
        if prev.is_none() && self.require_established {
            return Err(TrustError::MissingEstablishedState(
                self.path.display().to_string(),
            ));
        }
        let prev_hash = match prev {
            Some((rec, _)) if version < rec.version => {
                return Err(TrustError::RollbackDetected {
                    current: rec.version,
                    candidate: version,
                });
            }
            Some((rec, _)) if version == rec.version => return Ok(()),
            Some((_, hash)) => Some(hash),
            None => None,
        };
        self.write_record_atomic_unlocked(&HwmRecord {
            version,
            snapshot_sha384: None,
            root_policy_sha384: None,
            prev_commit_sha384: prev_hash,
        })
    }

    fn check_and_advance_committed(
        &self,
        commitment: &SnapshotCommitment,
    ) -> Result<(), TrustError> {
        let _lock = self
            .guard
            .lock()
            .map_err(|_| TrustError::HighWaterMarkIo("hwm mutex poisoned".into()))?;
        let _file_lock = HwmFileLock::acquire(&self.path, self.parent_dir())?;
        let prev = self.read_record_unlocked()?;
        if prev.is_none() && self.require_established {
            return Err(TrustError::MissingEstablishedState(
                self.path.display().to_string(),
            ));
        }
        let prev_hash = match &prev {
            Some((rec, _)) if commitment.version < rec.version => {
                return Err(TrustError::RollbackDetected {
                    current: rec.version,
                    candidate: commitment.version,
                });
            }
            Some((rec, _)) if commitment.version == rec.version => {
                check_same_version_equivocation(rec, commitment)?;
                return Ok(());
            }
            Some((_, hash)) => Some(hash.clone()),
            None => None,
        };
        if let Some(witness) = &self.witness {
            witness.verify_and_commit(commitment)?;
        }
        self.write_record_atomic_unlocked(&HwmRecord {
            version: commitment.version,
            snapshot_sha384: Some(commitment.snapshot_sha384.clone()),
            root_policy_sha384: Some(commitment.root_policy_sha384.clone()),
            prev_commit_sha384: prev_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};

    struct StubWitness(AtomicBool);
    impl MonotonicWitness for StubWitness {
        fn verify_and_commit(&self, _c: &SnapshotCommitment) -> Result<(), TrustError> {
            if self.0.load(AtomicOrdering::Relaxed) {
                Ok(())
            } else {
                Err(TrustError::HighWaterMarkIo("witness unavailable".into()))
            }
        }
    }

    struct TestDir(PathBuf);
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_dir() -> TestDir {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sigil-hwm-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("dir");
        TestDir(dir)
    }

    fn c(version: u64, s: &str, r: &str) -> SnapshotCommitment {
        SnapshotCommitment {
            version,
            snapshot_sha384: s.into(),
            root_policy_sha384: r.into(),
        }
    }

    #[test]
    fn committed_hwm_blocks_equivocation_missing_state_and_witness_failure() {
        let dir = temp_dir();
        let path = dir.0.join("hwm.json");
        let strict = FileHighWaterMarkStore::new(&path).with_require_established(true);
        assert!(matches!(
            strict.check_and_advance_committed(&c(1, "s1", "r1")),
            Err(TrustError::MissingEstablishedState(_))
        ));
        let failing_w = Arc::new(StubWitness(AtomicBool::new(false)));
        let with_w = FileHighWaterMarkStore::new(&path).with_witness(failing_w.clone());
        assert!(
            with_w
                .check_and_advance_committed(&c(1, "s1", "r1"))
                .is_err()
        );
        assert!(!path.exists());
        failing_w.0.store(true, AtomicOrdering::Relaxed);
        with_w
            .check_and_advance_committed(&c(1, "s1", "r1"))
            .expect("v1");
        with_w
            .check_and_advance_committed(&c(1, "s1", "r1"))
            .expect("idempotent v1");
        assert!(matches!(
            with_w.check_and_advance_committed(&c(1, "s2", "r1")),
            Err(TrustError::EquivocationDetected { version: 1, .. })
        ));
        assert!(matches!(
            with_w.check_and_advance_committed(&c(1, "s1", "r2")),
            Err(TrustError::EquivocationDetected { version: 1, .. })
        ));
        assert!(matches!(
            with_w.check_and_advance_committed(&c(0, "s0", "r1")),
            Err(TrustError::RollbackDetected {
                current: 1,
                candidate: 0
            })
        ));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&path).expect("meta").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[test]
    fn legacy_hwm_record_loads_and_chains_on_advance() {
        let dir = temp_dir();
        let path = dir.0.join("legacy.json");
        fs::write(&path, br#"{"version":4}"#).expect("legacy");
        let store = FileHighWaterMarkStore::new(&path).with_require_established(true);
        assert_eq!(store.current().expect("current"), Some(4));
        store
            .check_and_advance_committed(&c(5, "s5", "r5"))
            .expect("advance");
        let persisted: HwmRecord =
            serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
        assert_eq!(persisted.version, 5);
        assert!(persisted.prev_commit_sha384.is_some());
    }
}
