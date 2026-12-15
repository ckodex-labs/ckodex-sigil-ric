//! Group-commit asynchronous persistence adapter for [`crate::sink::EvidenceSink`].
//!
//! Batches writes onto a single dedicated background writer thread while
//! preserving `LIVE-003` / `LIVE-006` fail-closed durability: callers block on a
//! per-record acknowledgement until their batch has been written and flushed
//! (never returning before persistence is confirmed). For strict `fsync`
//! durability on OS files, wrap the file in a [`Write`] adapter whose
//! [`Write::flush`] calls `sync_data()`.

use crate::error::{Result, SigilError};
use crate::sink::EvidenceSink;
use serde::Serialize;
use std::io::{self, BufWriter, ErrorKind, Write};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

/// Default bounded capacity of the group-commit submission channel.
pub const DEFAULT_EVIDENCE_QUEUE_CAPACITY: usize = 256;
/// Hard upper bound for [`AsyncEvidenceConfig::queue_capacity`].
pub const MAX_EVIDENCE_QUEUE_CAPACITY: usize = 65_536;
/// Default maximum records coalesced per background `flush()`.
pub const DEFAULT_EVIDENCE_MAX_BATCH_SIZE: usize = 64;
/// Hard upper bound for [`AsyncEvidenceConfig::max_batch_size`].
pub const MAX_EVIDENCE_MAX_BATCH_SIZE: usize = 4_096;

/// Policy applied when the bounded submission channel is full.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum EvidenceBackpressure {
    /// Block the caller until queue capacity frees up.
    #[default]
    Block,
    /// Fail closed immediately with [`ErrorKind::WouldBlock`].
    FailClosed,
}

/// Tuning parameters for [`AsyncEvidenceSink`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AsyncEvidenceConfig {
    pub queue_capacity: usize,
    pub max_batch_size: usize,
    pub linger: Duration,
    pub backpressure: EvidenceBackpressure,
}

impl Default for AsyncEvidenceConfig {
    fn default() -> Self {
        Self {
            queue_capacity: DEFAULT_EVIDENCE_QUEUE_CAPACITY,
            max_batch_size: DEFAULT_EVIDENCE_MAX_BATCH_SIZE,
            linger: Duration::ZERO,
            backpressure: EvidenceBackpressure::Block,
        }
    }
}

/// Cumulative group-commit counters exposed by [`AsyncEvidenceSink::stats`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AsyncEvidenceStats {
    pub records_persisted: u64,
    pub batches_flushed: u64,
    pub write_errors: u64,
    pub queue_rejected: u64,
}

#[derive(Default)]
struct StatsCounters {
    records_persisted: AtomicU64,
    batches_flushed: AtomicU64,
    write_errors: AtomicU64,
    queue_rejected: AtomicU64,
}

impl StatsCounters {
    fn snapshot(&self) -> AsyncEvidenceStats {
        AsyncEvidenceStats {
            records_persisted: self.records_persisted.load(Ordering::Relaxed),
            batches_flushed: self.batches_flushed.load(Ordering::Relaxed),
            write_errors: self.write_errors.load(Ordering::Relaxed),
            queue_rejected: self.queue_rejected.load(Ordering::Relaxed),
        }
    }
}

type AckResult = std::result::Result<(), (ErrorKind, String)>;

struct QueuedRecord {
    payload: Vec<u8>,
    ack: mpsc::SyncSender<AckResult>,
}

enum WriteCommand {
    Record(QueuedRecord),
    Shutdown(mpsc::SyncSender<()>),
}

struct WriterLifecycle {
    stats: Arc<StatsCounters>,
    closed: Arc<AtomicBool>,
    backpressure: EvidenceBackpressure,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for WriterLifecycle {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut guard) = self.join.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

/// Thread-safe [`EvidenceSink`] backed by a dedicated group-commit writer thread.
///
/// Field declaration order guarantees `tx` drops before `lifecycle`, so
/// dropping the final clone closes the channel cleanly before joining the worker.
#[derive(Clone)]
pub struct AsyncEvidenceSink {
    tx: mpsc::SyncSender<WriteCommand>,
    lifecycle: Arc<WriterLifecycle>,
}

impl std::fmt::Debug for AsyncEvidenceSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncEvidenceSink")
            .field("closed", &self.lifecycle.closed.load(Ordering::Relaxed))
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl AsyncEvidenceSink {
    /// Wrap `inner` with [`AsyncEvidenceConfig::default`] group-commit settings.
    pub fn new(inner: impl Write + Send + 'static) -> Result<Self> {
        Self::with_config(inner, AsyncEvidenceConfig::default())
    }

    /// Wrap `inner` using validated group-commit settings.
    pub fn with_config(
        inner: impl Write + Send + 'static,
        config: AsyncEvidenceConfig,
    ) -> Result<Self> {
        validate_config(&config)?;
        let (tx, rx) = mpsc::sync_channel(config.queue_capacity);
        let stats = Arc::new(StatsCounters::default());
        let closed = Arc::new(AtomicBool::new(false));
        let worker_stats = Arc::clone(&stats);
        let worker_closed = Arc::clone(&closed);
        let backpressure = config.backpressure;
        let handle = std::thread::Builder::new()
            .name("sigil-evidence-writer".into())
            .spawn(move || {
                run_evidence_writer(inner, config, rx, worker_stats, worker_closed);
            })?;
        Ok(Self {
            tx,
            lifecycle: Arc::new(WriterLifecycle {
                stats,
                closed,
                backpressure,
                join: Mutex::new(Some(handle)),
            }),
        })
    }

    /// Snapshot cumulative group-commit counters.
    #[must_use]
    pub fn stats(&self) -> AsyncEvidenceStats {
        self.lifecycle.stats.snapshot()
    }

    /// Flush all queued records, reject further writes, and join the writer thread.
    pub fn shutdown(&self) -> Result<()> {
        self.lifecycle.closed.store(true, Ordering::Release);
        let handle = {
            let mut guard = self.lifecycle.join.lock().map_err(|_| {
                SigilError::Io(io::Error::other("evidence lifecycle lock poisoned"))
            })?;
            guard.take()
        };
        let Some(handle) = handle else {
            return Ok(());
        };
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if self.tx.send(WriteCommand::Shutdown(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
        let _ = handle.join();
        Ok(())
    }

    /// Persist one serializable evidence record via shared reference `&self` and
    /// block until its group-commit batch has been written and flushed.
    pub fn record_shared<R: Serialize + ?Sized>(&self, record: &R) -> Result<()> {
        if self.lifecycle.closed.load(Ordering::Acquire) {
            return Err(SigilError::Io(io::Error::new(
                ErrorKind::BrokenPipe,
                "async evidence sink is shut down",
            )));
        }
        let mut payload = serde_json::to_vec(record)?;
        payload.push(b'\n');
        let (ack_tx, ack_rx) = mpsc::sync_channel(1);
        let cmd = WriteCommand::Record(QueuedRecord {
            payload,
            ack: ack_tx,
        });
        match self.enqueue_command(cmd) {
            Ok(()) => await_ack(&ack_rx),
            Err(err) => Err(err),
        }
    }

    fn enqueue_command(&self, cmd: WriteCommand) -> Result<()> {
        match self.tx.try_send(cmd) {
            Ok(()) => Ok(()),
            Err(mpsc::TrySendError::Disconnected(_)) => {
                Err(broken_pipe("async evidence writer exited"))
            }
            Err(mpsc::TrySendError::Full(cmd)) => match self.lifecycle.backpressure {
                EvidenceBackpressure::FailClosed => {
                    self.lifecycle
                        .stats
                        .queue_rejected
                        .fetch_add(1, Ordering::Relaxed);
                    Err(SigilError::Io(io::Error::new(
                        ErrorKind::WouldBlock,
                        "async evidence queue is full",
                    )))
                }
                EvidenceBackpressure::Block => self
                    .tx
                    .send(cmd)
                    .map_err(|_| broken_pipe("async evidence writer exited")),
            },
        }
    }
}

impl<R: Serialize + ?Sized> EvidenceSink<R> for AsyncEvidenceSink {
    fn record(&mut self, record: &R) -> Result<()> {
        self.record_shared(record)
    }
}

fn broken_pipe(msg: &str) -> SigilError {
    SigilError::Io(io::Error::new(ErrorKind::BrokenPipe, msg))
}

fn validate_config(config: &AsyncEvidenceConfig) -> Result<()> {
    if config.queue_capacity == 0 || config.queue_capacity > MAX_EVIDENCE_QUEUE_CAPACITY {
        return Err(SigilError::Schema(format!(
            "evidence queue capacity {} must be in 1..={MAX_EVIDENCE_QUEUE_CAPACITY}",
            config.queue_capacity
        )));
    }
    if config.max_batch_size == 0 || config.max_batch_size > MAX_EVIDENCE_MAX_BATCH_SIZE {
        return Err(SigilError::Schema(format!(
            "evidence max batch size {} must be in 1..={MAX_EVIDENCE_MAX_BATCH_SIZE}",
            config.max_batch_size
        )));
    }
    Ok(())
}

fn await_ack(ack_rx: &mpsc::Receiver<AckResult>) -> Result<()> {
    match ack_rx.recv() {
        Ok(Ok(())) => Ok(()),
        Ok(Err((kind, msg))) => Err(SigilError::Io(io::Error::new(kind, msg))),
        Err(_) => Err(broken_pipe("async evidence writer dropped acknowledgement")),
    }
}

fn run_evidence_writer(
    inner: impl Write + Send + 'static,
    config: AsyncEvidenceConfig,
    rx: mpsc::Receiver<WriteCommand>,
    stats: Arc<StatsCounters>,
    closed: Arc<AtomicBool>,
) {
    let mut writer = BufWriter::new(inner);
    let mut batch = Vec::with_capacity(config.max_batch_size);
    while let Ok(cmd) = rx.recv() {
        match cmd {
            WriteCommand::Shutdown(done) => {
                let _ = writer.flush();
                closed.store(true, Ordering::Release);
                let _ = done.send(());
                return;
            }
            WriteCommand::Record(first) => {
                batch.push(first);
                let (done, disconnected) = coalesce_batch(&rx, &config, &mut batch);
                flush_batch(&mut writer, &mut batch, &stats);
                if let Some(done_tx) = done {
                    closed.store(true, Ordering::Release);
                    let _ = done_tx.send(());
                    return;
                }
                if disconnected {
                    closed.store(true, Ordering::Release);
                    return;
                }
            }
        }
    }
    closed.store(true, Ordering::Release);
}

fn coalesce_batch(
    rx: &mpsc::Receiver<WriteCommand>,
    config: &AsyncEvidenceConfig,
    batch: &mut Vec<QueuedRecord>,
) -> (Option<mpsc::SyncSender<()>>, bool) {
    let deadline = (!config.linger.is_zero()).then(|| Instant::now() + config.linger);
    while batch.len() < config.max_batch_size {
        match rx.try_recv() {
            Ok(WriteCommand::Record(rec)) => batch.push(rec),
            Ok(WriteCommand::Shutdown(done)) => return (Some(done), false),
            Err(mpsc::TryRecvError::Disconnected) => return (None, true),
            Err(mpsc::TryRecvError::Empty) => {
                let Some(end) = deadline else { break };
                let Some(rem) = end.checked_duration_since(Instant::now()) else {
                    break;
                };
                match rx.recv_timeout(rem) {
                    Ok(WriteCommand::Record(rec)) => batch.push(rec),
                    Ok(WriteCommand::Shutdown(done)) => return (Some(done), false),
                    Err(mpsc::RecvTimeoutError::Timeout) => break,
                    Err(mpsc::RecvTimeoutError::Disconnected) => return (None, true),
                }
            }
        }
    }
    (None, false)
}

fn flush_batch<W: Write>(
    writer: &mut BufWriter<W>,
    batch: &mut Vec<QueuedRecord>,
    stats: &StatsCounters,
) {
    let count = u64::try_from(batch.len()).unwrap_or(u64::MAX);
    let mut err_info: Option<(ErrorKind, String)> = None;
    for rec in batch.iter() {
        if let Err(err) = writer.write_all(&rec.payload) {
            err_info = Some((err.kind(), err.to_string()));
            break;
        }
    }
    if err_info.is_none()
        && let Err(err) = writer.flush()
    {
        err_info = Some((err.kind(), err.to_string()));
    }
    match err_info {
        None => {
            stats.records_persisted.fetch_add(count, Ordering::Relaxed);
            stats.batches_flushed.fetch_add(1, Ordering::Relaxed);
            for rec in batch.drain(..) {
                let _ = rec.ack.send(Ok(()));
            }
        }
        Some(err_pair) => {
            stats.write_errors.fetch_add(count, Ordering::Relaxed);
            for rec in batch.drain(..) {
                let _ = rec.ack.send(Err(err_pair.clone()));
            }
        }
    }
}

#[cfg(test)]
mod tests;
