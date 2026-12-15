//! Isolated bounded asynchronous telemetry sidecar worker.
//!
//! Moves JSONL serialization, buffered I/O, optional UDS peer-verified
//! forwarding (`SO_PEERCRED`), and periodic Prometheus snapshot writes off the
//! gRPC request path onto a dedicated worker thread.

use crate::server::write_prometheus_text;
use crate::telemetry::{
    EventSink, TelemetryConfig, TelemetryEvent, TelemetryMetrics, TelemetryRecorder,
};
use std::io::{self, BufWriter, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, watch};

/// Default bounded capacity of the non-blocking telemetry event channel.
pub const DEFAULT_TELEMETRY_QUEUE_CAPACITY: usize = 1024;
/// Hard upper bound for `--telemetry-queue-capacity`.
pub const MAX_TELEMETRY_QUEUE_CAPACITY: usize = 65_536;

const TELEMETRY_BATCH_SIZE: usize = 64;
#[cfg(unix)]
const UDS_IO_TIMEOUT: Duration = Duration::from_millis(250);
#[cfg(unix)]
const UDS_MIN_BACKOFF: Duration = Duration::from_millis(100);
#[cfg(unix)]
const UDS_MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Destination for serialized JSONL telemetry emitted by the sidecar worker.
#[derive(Clone, Default)]
pub enum SidecarTarget {
    /// Buffered writes to standard error.
    #[default]
    Stderr,
    /// Custom synchronous [`EventSink`] invoked strictly on the worker thread.
    EventSink(Arc<dyn EventSink>),
    /// Local Unix Domain Socket stream verified via `SO_PEERCRED` peer UID.
    #[cfg(unix)]
    UnixSocket {
        path: PathBuf,
        expected_peer_uid: Option<u32>,
    },
}

impl std::fmt::Debug for SidecarTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Stderr => f.write_str("Stderr"),
            Self::EventSink(_) => f.write_str("EventSink(..)"),
            #[cfg(unix)]
            Self::UnixSocket {
                path,
                expected_peer_uid,
            } => f
                .debug_struct("UnixSocket")
                .field("path", path)
                .field("expected_peer_uid", expected_peer_uid)
                .finish(),
        }
    }
}

/// Configuration for the off-path telemetry sidecar worker.
#[derive(Clone, Debug)]
pub struct AsyncTelemetryConfig {
    pub queue_capacity: usize,
    pub target: SidecarTarget,
    pub metrics_snapshot_path: Option<PathBuf>,
    pub metrics_snapshot_interval: Option<Duration>,
}

impl Default for AsyncTelemetryConfig {
    fn default() -> Self {
        Self {
            queue_capacity: DEFAULT_TELEMETRY_QUEUE_CAPACITY,
            target: SidecarTarget::Stderr,
            metrics_snapshot_path: None,
            metrics_snapshot_interval: None,
        }
    }
}

#[derive(Clone)]
pub(crate) struct AsyncEventQueue {
    tx: mpsc::Sender<TelemetryEvent>,
    closed: Arc<AtomicBool>,
}

impl AsyncEventQueue {
    pub(crate) fn try_enqueue(&self, event: TelemetryEvent) -> bool {
        !self.closed.load(Ordering::Acquire) && self.tx.try_send(event).is_ok()
    }
}

/// Lifecycle handle for the background telemetry worker. Shuts down and drains
/// remaining buffered events on drop or explicit [`Self::shutdown`].
pub struct AsyncTelemetryHandle {
    stop_tx: Option<watch::Sender<bool>>,
    join: Option<std::thread::JoinHandle<()>>,
    closed: Arc<AtomicBool>,
}

impl std::fmt::Debug for AsyncTelemetryHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncTelemetryHandle")
            .field("active", &self.join.is_some())
            .finish_non_exhaustive()
    }
}

impl AsyncTelemetryHandle {
    /// Signal the sidecar worker to drain queued events and wait for thread exit.
    pub fn shutdown(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for AsyncTelemetryHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Spawn the isolated telemetry sidecar worker and return its [`TelemetryRecorder`]
/// alongside a lifecycle handle.
///
/// # Errors
/// Returns [`io::Error`] if `async_cfg.queue_capacity` is outside
/// `1..=MAX_TELEMETRY_QUEUE_CAPACITY` or the worker thread/runtime fails to start.
pub fn spawn_telemetry_sidecar(
    config: TelemetryConfig,
    async_cfg: AsyncTelemetryConfig,
) -> io::Result<(TelemetryRecorder, AsyncTelemetryHandle)> {
    if async_cfg.queue_capacity == 0 || async_cfg.queue_capacity > MAX_TELEMETRY_QUEUE_CAPACITY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "telemetry queue capacity {} must be in 1..={MAX_TELEMETRY_QUEUE_CAPACITY}",
                async_cfg.queue_capacity
            ),
        ));
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?;
    let (tx, rx) = mpsc::channel(async_cfg.queue_capacity);
    let (stop_tx, stop_rx) = watch::channel(false);
    let closed = Arc::new(AtomicBool::new(false));
    let metrics = Arc::new(TelemetryMetrics::default());
    let recorder = TelemetryRecorder::from_async_queue(
        config,
        AsyncEventQueue {
            tx,
            closed: Arc::clone(&closed),
        },
        Arc::clone(&metrics),
    );
    let worker_metrics = Arc::clone(&metrics);
    let join = std::thread::Builder::new()
        .name("sigil-telemetry-sidecar".into())
        .spawn(move || {
            runtime.block_on(run_worker(config, async_cfg, worker_metrics, rx, stop_rx));
        })?;
    Ok((
        recorder,
        AsyncTelemetryHandle {
            stop_tx: Some(stop_tx),
            join: Some(join),
            closed,
        },
    ))
}

async fn run_worker(
    config: TelemetryConfig,
    async_cfg: AsyncTelemetryConfig,
    metrics: Arc<TelemetryMetrics>,
    mut rx: mpsc::Receiver<TelemetryEvent>,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut writer = TargetWriter::new(async_cfg.target);
    let snapshot_path = async_cfg.metrics_snapshot_path;
    let mut ticker = build_snapshot_ticker(
        config.metrics_enabled,
        snapshot_path.as_deref(),
        async_cfg.metrics_snapshot_interval,
    );
    let mut batch = Vec::with_capacity(TELEMETRY_BATCH_SIZE);

    loop {
        tokio::select! {
            maybe_ev = rx.recv() => match maybe_ev {
                Some(first) => {
                    collect_batch(first, &mut rx, &mut batch);
                    flush_serialized_batch(&mut writer, &batch, &metrics).await;
                    batch.clear();
                }
                None => break,
            },
            _ = next_tick(&mut ticker) => {
                flush_metrics_snapshot(config.metrics_enabled, snapshot_path.as_deref(), &metrics);
            }
            _ = stop_rx.changed() => break,
        }
    }

    rx.close();
    drain_remaining(&mut rx, &mut writer, &mut batch, &metrics).await;
    flush_metrics_snapshot(config.metrics_enabled, snapshot_path.as_deref(), &metrics);
}

fn build_snapshot_ticker(
    metrics_enabled: bool,
    path: Option<&Path>,
    interval: Option<Duration>,
) -> Option<tokio::time::Interval> {
    if !metrics_enabled || path.is_none() {
        return None;
    }
    let period = interval.filter(|d| !d.is_zero())?;
    let mut ticker = tokio::time::interval(period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    Some(ticker)
}

async fn next_tick(ticker: &mut Option<tokio::time::Interval>) {
    match ticker.as_mut() {
        Some(t) => {
            t.tick().await;
        }
        None => std::future::pending::<()>().await,
    }
}

fn collect_batch(
    first: TelemetryEvent,
    rx: &mut mpsc::Receiver<TelemetryEvent>,
    batch: &mut Vec<TelemetryEvent>,
) {
    batch.push(first);
    while batch.len() < TELEMETRY_BATCH_SIZE {
        match rx.try_recv() {
            Ok(ev) => batch.push(ev),
            Err(_) => break,
        }
    }
}

async fn drain_remaining(
    rx: &mut mpsc::Receiver<TelemetryEvent>,
    writer: &mut TargetWriter,
    batch: &mut Vec<TelemetryEvent>,
    metrics: &TelemetryMetrics,
) {
    while let Ok(first) = rx.try_recv() {
        collect_batch(first, rx, batch);
        flush_serialized_batch(writer, batch, metrics).await;
        batch.clear();
    }
}

async fn flush_serialized_batch(
    writer: &mut TargetWriter,
    batch: &[TelemetryEvent],
    metrics: &TelemetryMetrics,
) {
    if batch.is_empty() {
        return;
    }
    let mut lines = Vec::with_capacity(batch.len());
    for ev in batch {
        if let Ok(line) = serde_json::to_string(ev) {
            lines.push(line);
        } else {
            metrics.record_telemetry_dropped();
        }
    }
    if !lines.is_empty() {
        writer.write_batch(&lines, metrics).await;
    }
}

fn flush_metrics_snapshot(metrics_enabled: bool, path: Option<&Path>, metrics: &TelemetryMetrics) {
    if metrics_enabled
        && let Some(target) = path
        && write_prometheus_text(target, &metrics.snapshot().render_prometheus()).is_err()
    {
        metrics.record_telemetry_dropped();
    }
}

enum TargetWriter {
    Stderr(BufWriter<io::Stderr>),
    Sink(Arc<dyn EventSink>),
    #[cfg(unix)]
    Unix(UdsWriter),
}

impl TargetWriter {
    fn new(target: SidecarTarget) -> Self {
        match target {
            SidecarTarget::Stderr => Self::Stderr(BufWriter::new(io::stderr())),
            SidecarTarget::EventSink(sink) => Self::Sink(sink),
            #[cfg(unix)]
            SidecarTarget::UnixSocket {
                path,
                expected_peer_uid,
            } => Self::Unix(UdsWriter::new(path, expected_peer_uid)),
        }
    }

    async fn write_batch(&mut self, lines: &[String], metrics: &TelemetryMetrics) {
        match self {
            Self::Stderr(buf) => write_stderr_batch(buf, lines, metrics),
            Self::Sink(sink) => {
                for line in lines {
                    sink.emit(line);
                }
            }
            #[cfg(unix)]
            Self::Unix(uds) => uds.write_batch(lines, metrics).await,
        }
    }
}

fn write_stderr_batch(
    buf: &mut BufWriter<io::Stderr>,
    lines: &[String],
    metrics: &TelemetryMetrics,
) {
    for (wrote, line) in lines.iter().enumerate() {
        if writeln!(buf, "{line}").is_err() {
            let dropped = u64::try_from(lines.len().saturating_sub(wrote)).unwrap_or(u64::MAX);
            metrics.record_telemetry_dropped_n(dropped);
            return;
        }
    }
    if buf.flush().is_err() {
        metrics.record_telemetry_dropped_n(u64::try_from(lines.len()).unwrap_or(u64::MAX));
    }
}

#[cfg(unix)]
struct UdsWriter {
    path: PathBuf,
    expected_uid: u32,
    stream: Option<tokio::net::UnixStream>,
    backoff: Duration,
    next_retry_at: Option<Instant>,
}

#[cfg(unix)]
impl UdsWriter {
    fn new(path: PathBuf, expected_peer_uid: Option<u32>) -> Self {
        let expected_uid = expected_peer_uid.unwrap_or_else(|| rustix::process::geteuid().as_raw());
        Self {
            path,
            expected_uid,
            stream: None,
            backoff: UDS_MIN_BACKOFF,
            next_retry_at: None,
        }
    }

    async fn write_batch(&mut self, lines: &[String], metrics: &TelemetryMetrics) {
        if self.stream.is_none() && !self.try_connect().await {
            metrics.record_telemetry_dropped_n(u64::try_from(lines.len()).unwrap_or(u64::MAX));
            return;
        }
        let payload = format_jsonl_payload(lines);
        if let Some(stream) = self.stream.as_mut()
            && write_uds_payload(stream, &payload).await.is_ok()
        {
            self.backoff = UDS_MIN_BACKOFF;
            self.next_retry_at = None;
            return;
        }
        self.record_failure();
        metrics.record_telemetry_dropped_n(u64::try_from(lines.len()).unwrap_or(u64::MAX));
    }

    async fn try_connect(&mut self) -> bool {
        if let Some(deadline) = self.next_retry_at
            && Instant::now() < deadline
        {
            return false;
        }
        match connect_verified_uds(&self.path, self.expected_uid).await {
            Ok(stream) => {
                self.stream = Some(stream);
                true
            }
            Err(_) => {
                self.record_failure();
                false
            }
        }
    }

    fn record_failure(&mut self) {
        self.stream = None;
        self.next_retry_at = Some(Instant::now() + self.backoff);
        self.backoff = (self.backoff.saturating_mul(2)).min(UDS_MAX_BACKOFF);
    }
}

#[cfg(unix)]
async fn connect_verified_uds(
    path: &Path,
    expected_uid: u32,
) -> io::Result<tokio::net::UnixStream> {
    let stream = tokio::time::timeout(UDS_IO_TIMEOUT, tokio::net::UnixStream::connect(path))
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "unix socket connect timed out"))??;
    let cred = stream.peer_cred()?;
    if cred.uid() != expected_uid {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!(
                "unix socket peer uid {} rejected (expected {expected_uid})",
                cred.uid()
            ),
        ));
    }
    Ok(stream)
}

#[cfg(unix)]
async fn write_uds_payload(stream: &mut tokio::net::UnixStream, payload: &[u8]) -> io::Result<()> {
    use tokio::io::AsyncWriteExt as _;

    tokio::time::timeout(UDS_IO_TIMEOUT, async {
        stream.write_all(payload).await?;
        stream.flush().await
    })
    .await
    .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "unix socket write timed out"))?
}

#[cfg(unix)]
fn format_jsonl_payload(lines: &[String]) -> Vec<u8> {
    let total = lines.iter().map(|l| l.len() + 1).sum();
    let mut out = Vec::with_capacity(total);
    for line in lines {
        out.extend_from_slice(line.as_bytes());
        out.push(b'\n');
    }
    out
}
