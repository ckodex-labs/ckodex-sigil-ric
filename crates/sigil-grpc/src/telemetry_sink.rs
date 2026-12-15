//! Non-blocking bounded asynchronous adapter for [`crate::telemetry::EventSink`].

use crate::telemetry::{EventSink, StderrJsonSink};
use crate::telemetry_async::MAX_TELEMETRY_QUEUE_CAPACITY;
use std::io;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::JoinHandle;

const EVENT_SINK_BATCH_SIZE: usize = 64;

enum SinkMsg {
    Line(String),
    Shutdown,
}

struct SinkLifecycle {
    closed: Arc<AtomicBool>,
    dropped: Arc<AtomicU64>,
    join: Mutex<Option<JoinHandle<()>>>,
}

impl Drop for SinkLifecycle {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(mut guard) = self.join.lock()
            && let Some(handle) = guard.take()
        {
            let _ = handle.join();
        }
    }
}

/// Bounded non-blocking [`EventSink`] wrapper offloading serialization delivery
/// to a dedicated background thread.
///
/// Field declaration order ensures `tx` drops before `lifecycle`, so dropping
/// the final clone closes the channel cleanly before joining the worker.
#[derive(Clone)]
pub struct AsyncEventSink {
    tx: mpsc::SyncSender<SinkMsg>,
    lifecycle: Arc<SinkLifecycle>,
}

impl std::fmt::Debug for AsyncEventSink {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AsyncEventSink")
            .field("closed", &self.lifecycle.closed.load(Ordering::Relaxed))
            .field("dropped_count", &self.dropped_count())
            .finish_non_exhaustive()
    }
}

impl AsyncEventSink {
    /// Wrap `inner` with a bounded background queue of `queue_capacity` events.
    ///
    /// # Errors
    /// Returns [`io::ErrorKind::InvalidInput`] if `queue_capacity` is `0` or
    /// exceeds [`MAX_TELEMETRY_QUEUE_CAPACITY`], or if the worker thread fails to start.
    pub fn new(inner: Arc<dyn EventSink>, queue_capacity: usize) -> io::Result<Self> {
        if queue_capacity == 0 || queue_capacity > MAX_TELEMETRY_QUEUE_CAPACITY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "async event sink queue capacity {queue_capacity} must be in 1..={MAX_TELEMETRY_QUEUE_CAPACITY}"
                ),
            ));
        }
        let (tx, rx) = mpsc::sync_channel(queue_capacity);
        let closed = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicU64::new(0));
        let worker_closed = Arc::clone(&closed);
        let handle = std::thread::Builder::new()
            .name("sigil-event-sink".into())
            .spawn(move || run_sink_worker(inner.as_ref(), &rx, &worker_closed))?;
        Ok(Self {
            tx,
            lifecycle: Arc::new(SinkLifecycle {
                closed,
                dropped,
                join: Mutex::new(Some(handle)),
            }),
        })
    }

    /// Create an [`AsyncEventSink`] writing JSONL events to `stderr`.
    ///
    /// # Errors
    /// Propagates validation or thread-creation errors from [`Self::new`].
    pub fn stderr(queue_capacity: usize) -> io::Result<Self> {
        Self::new(Arc::new(StderrJsonSink), queue_capacity)
    }

    /// Total events dropped due to queue saturation or post-shutdown emission.
    #[must_use]
    pub fn dropped_count(&self) -> u64 {
        self.lifecycle.dropped.load(Ordering::Relaxed)
    }

    /// Flush all queued lines, reject further events, and join the worker thread.
    pub fn shutdown(&self) {
        self.lifecycle.closed.store(true, Ordering::Release);
        let handle = self.lifecycle.join.lock().ok().and_then(|mut g| g.take());
        let Some(handle) = handle else {
            return;
        };
        let _ = self.tx.send(SinkMsg::Shutdown);
        let _ = handle.join();
    }
}

impl EventSink for AsyncEventSink {
    fn emit(&self, json_line: &str) {
        if self.lifecycle.closed.load(Ordering::Acquire) {
            self.lifecycle.dropped.fetch_add(1, Ordering::Relaxed);
            return;
        }
        if self
            .tx
            .try_send(SinkMsg::Line(json_line.to_string()))
            .is_err()
        {
            self.lifecycle.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }
}

fn run_sink_worker(inner: &dyn EventSink, rx: &mpsc::Receiver<SinkMsg>, closed: &AtomicBool) {
    let mut batch = Vec::with_capacity(EVENT_SINK_BATCH_SIZE);
    while let Ok(msg) = rx.recv() {
        let stop = match msg {
            SinkMsg::Line(line) => {
                batch.push(line);
                collect_batch(rx, &mut batch)
            }
            SinkMsg::Shutdown => true,
        };
        for line in batch.drain(..) {
            inner.emit(&line);
        }
        if stop {
            break;
        }
    }
    closed.store(true, Ordering::Release);
}

fn collect_batch(rx: &mpsc::Receiver<SinkMsg>, batch: &mut Vec<String>) -> bool {
    while batch.len() < EVENT_SINK_BATCH_SIZE {
        match rx.try_recv() {
            Ok(SinkMsg::Line(line)) => batch.push(line),
            Ok(SinkMsg::Shutdown) => {
                while let Ok(SinkMsg::Line(rest)) = rx.try_recv() {
                    batch.push(rest);
                }
                return true;
            }
            Err(_) => break,
        }
    }
    false
}
