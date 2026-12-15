//! Integration tests for the bounded non-blocking telemetry sidecar worker
//! and Unix Domain Socket (`SO_PEERCRED`) sidecar target.

use sigil_grpc::{
    AsyncEventSink, AsyncTelemetryConfig, EventSink, MemoryEventSink, SidecarTarget,
    TelemetryConfig, TelemetryEvent, TelemetryRecorder, spawn_telemetry_sidecar,
};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct GatedSink {
    entered: (Mutex<bool>, Condvar),
    gate: (Mutex<bool>, Condvar),
    emitted: Mutex<Vec<String>>,
}

impl GatedSink {
    fn new() -> Self {
        Self {
            entered: (Mutex::new(false), Condvar::new()),
            gate: (Mutex::new(false), Condvar::new()),
            emitted: Mutex::new(Vec::new()),
        }
    }

    fn wait_entered(&self) {
        let mut g = self.entered.0.lock().expect("entered lock");
        while !*g {
            g = self.entered.1.wait(g).expect("entered wait");
        }
    }

    fn release(&self) {
        let mut g = self.gate.0.lock().expect("gate lock");
        *g = true;
        self.gate.1.notify_all();
    }

    fn count(&self) -> usize {
        self.emitted.lock().expect("emitted lock").len()
    }
}

impl EventSink for GatedSink {
    fn emit(&self, json_line: &str) {
        {
            let mut e = self.entered.0.lock().expect("entered lock");
            *e = true;
            self.entered.1.notify_all();
        }
        {
            let mut g = self.gate.0.lock().expect("gate lock");
            while !*g {
                g = self.gate.1.wait(g).expect("gate wait");
            }
        }
        self.emitted
            .lock()
            .expect("emitted lock")
            .push(json_line.to_string());
    }
}

fn sample_event(ts_unix: u64) -> TelemetryEvent {
    TelemetryEvent {
        ts_unix,
        event: "rpc_completed",
        rpc: Some("issue_session_receipt"),
        status_code: Some("OK"),
        latency_us: Some(42),
        ..TelemetryEvent::default()
    }
}

#[test]
fn nonblocking_hot_path_and_overflow_records_drops() {
    let sink = Arc::new(GatedSink::new());
    let cfg = TelemetryConfig {
        json_logs: true,
        metrics_enabled: true,
    };
    let acfg = AsyncTelemetryConfig {
        queue_capacity: 4,
        target: SidecarTarget::EventSink(sink.clone()),
        ..AsyncTelemetryConfig::default()
    };
    let (rec, mut handle) = spawn_telemetry_sidecar(cfg, acfg).expect("spawn sidecar");
    rec.record_event(&sample_event(1));
    sink.wait_entered();

    let started = Instant::now();
    for i in 2..=21 {
        rec.record_event(&sample_event(i));
    }
    assert!(started.elapsed() < Duration::from_millis(200));

    sink.release();
    handle.shutdown();

    let snap = rec.metrics_snapshot().expect("metrics enabled");
    let prom = rec.render_prometheus().expect("prom");
    assert!(snap.telemetry_dropped_total > 0);
    assert_eq!(snap.telemetry_dropped_total + sink.count() as u64, 21);
    assert!(prom.contains("sigil_grpc_telemetry_dropped_total"));
}

#[test]
fn graceful_shutdown_drains_all_buffered_events_in_order() {
    let sink = Arc::new(MemoryEventSink::new());
    let cfg = TelemetryConfig {
        json_logs: true,
        metrics_enabled: true,
    };
    let acfg = AsyncTelemetryConfig {
        queue_capacity: 64,
        target: SidecarTarget::EventSink(sink.clone()),
        ..AsyncTelemetryConfig::default()
    };
    let (rec, mut handle) = spawn_telemetry_sidecar(cfg, acfg).expect("spawn sidecar");
    for ts in 1_000..1_032 {
        rec.record_event(&sample_event(ts));
    }
    handle.shutdown();

    let lines = sink.lines();
    assert_eq!(lines.len(), 32);
    for (idx, line) in lines.iter().enumerate() {
        let v: serde_json::Value = serde_json::from_str(line).expect("valid json line");
        assert_eq!(v["ts_unix"], 1_000 + idx as u64);
    }
    assert_eq!(rec.metrics_snapshot().unwrap().telemetry_dropped_total, 0);
}

#[test]
fn periodic_prometheus_snapshot_flushes_updated_counters() {
    let dir = TempDirGuard::new("sgprom");
    let prom_path = dir.0.join("metrics.prom");
    let cfg = TelemetryConfig {
        json_logs: true,
        metrics_enabled: true,
    };
    let acfg = AsyncTelemetryConfig {
        queue_capacity: 16,
        target: SidecarTarget::EventSink(Arc::new(MemoryEventSink::new())),
        metrics_snapshot_path: Some(prom_path.clone()),
        metrics_snapshot_interval: Some(Duration::from_millis(20)),
    };
    let (rec, mut handle) = spawn_telemetry_sidecar(cfg, acfg).expect("spawn");
    rec.record_issue_ok(1_500, 120, "k1", false, false);

    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        let text = std::fs::read_to_string(&prom_path).unwrap_or_default();
        if text.contains("sigil_grpc_issue_requests_total{outcome=\"ok\"} 1") {
            break;
        }
        assert!(Instant::now() < deadline, "periodic snapshot not flushed");
        std::thread::sleep(Duration::from_millis(15));
    }
    handle.shutdown();
}

#[cfg(unix)]
#[tokio::test]
async fn uds_sidecar_delivers_jsonl_with_peer_cred_verification() {
    use tokio::io::AsyncReadExt as _;
    let dir = TempDirGuard::new("sgok");
    let sock = dir.0.join("t.sock");
    let listener = tokio::net::UnixListener::bind(&sock).expect("bind uds");
    let reader = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await;
        String::from_utf8(buf).expect("utf8")
    });

    let cfg = TelemetryConfig {
        json_logs: true,
        metrics_enabled: true,
    };
    let acfg = AsyncTelemetryConfig {
        queue_capacity: 32,
        target: SidecarTarget::UnixSocket {
            path: sock,
            expected_peer_uid: None,
        },
        ..AsyncTelemetryConfig::default()
    };
    let (rec, mut handle) = spawn_telemetry_sidecar(cfg, acfg).expect("spawn uds");
    for i in 0..10 {
        rec.record_event(&sample_event(2_000 + i));
    }
    tokio::task::spawn_blocking(move || handle.shutdown())
        .await
        .expect("join");

    let text = reader.await.expect("reader");
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 10);
    for (idx, line) in lines.iter().enumerate() {
        let v: serde_json::Value = serde_json::from_str(line).expect("json");
        assert_eq!(v["ts_unix"], 2_000 + idx as u64);
    }
    assert_eq!(rec.metrics_snapshot().unwrap().telemetry_dropped_total, 0);
}

#[cfg(unix)]
#[tokio::test]
async fn uds_sidecar_rejects_mismatched_peer_uid_fail_closed() {
    use tokio::io::AsyncReadExt as _;
    let dir = TempDirGuard::new("sgbaduid");
    let sock = dir.0.join("t.sock");
    let listener = tokio::net::UnixListener::bind(&sock).expect("bind uds");
    let reader = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept");
        let mut buf = Vec::new();
        let _ = stream.read_to_end(&mut buf).await;
        buf.len()
    });

    let cfg = TelemetryConfig {
        json_logs: true,
        metrics_enabled: true,
    };
    let acfg = AsyncTelemetryConfig {
        queue_capacity: 16,
        target: SidecarTarget::UnixSocket {
            path: sock,
            expected_peer_uid: Some(u32::MAX - 1),
        },
        ..AsyncTelemetryConfig::default()
    };
    let (rec, mut handle) = spawn_telemetry_sidecar(cfg, acfg).expect("spawn uds");
    for i in 0..5 {
        rec.record_event(&sample_event(3_000 + i));
    }
    tokio::task::spawn_blocking(move || handle.shutdown())
        .await
        .expect("join");

    assert_eq!(reader.await.expect("reader"), 0);
    assert_eq!(rec.metrics_snapshot().unwrap().telemetry_dropped_total, 5);
}

#[cfg(unix)]
#[test]
fn uds_unavailable_drops_with_backoff_and_shuts_down_promptly() {
    let dir = TempDirGuard::new("sgmiss");
    let cfg = TelemetryConfig {
        json_logs: true,
        metrics_enabled: true,
    };
    let acfg = AsyncTelemetryConfig {
        queue_capacity: 32,
        target: SidecarTarget::UnixSocket {
            path: dir.0.join("missing.sock"),
            expected_peer_uid: None,
        },
        ..AsyncTelemetryConfig::default()
    };
    let (rec, mut handle) = spawn_telemetry_sidecar(cfg, acfg).expect("spawn uds");
    for i in 0..16 {
        rec.record_event(&sample_event(4_000 + i));
    }
    let started = Instant::now();
    handle.shutdown();
    assert!(started.elapsed() < Duration::from_secs(1));
    assert_eq!(rec.metrics_snapshot().unwrap().telemetry_dropped_total, 16);
}

#[test]
fn async_event_sink_drops_nonblocking_on_slow_target() {
    let gated = Arc::new(GatedSink::new());
    let sink = AsyncEventSink::new(gated.clone(), 4).expect("async event sink");
    let rec = TelemetryRecorder::new(
        TelemetryConfig {
            json_logs: true,
            metrics_enabled: false,
        },
        Arc::new(sink.clone()),
    );
    rec.record_event(&sample_event(1));
    gated.wait_entered();

    let started = Instant::now();
    for i in 2..=18 {
        rec.record_event(&sample_event(i));
    }
    assert!(started.elapsed() < Duration::from_millis(200));

    gated.release();
    sink.shutdown();
    assert!(sink.dropped_count() > 0);
    assert_eq!(sink.dropped_count() + gated.count() as u64, 18);
}

#[test]
fn async_event_sink_drains_on_shutdown_and_drop() {
    assert!(AsyncEventSink::new(Arc::new(MemoryEventSink::new()), 0).is_err());
    let mem = Arc::new(MemoryEventSink::new());
    {
        let sink = AsyncEventSink::new(mem.clone(), 32).expect("async event sink");
        let rec = TelemetryRecorder::new(
            TelemetryConfig {
                json_logs: true,
                metrics_enabled: false,
            },
            Arc::new(sink.clone()),
        );
        for i in 10..20 {
            rec.record_event(&sample_event(i));
        }
        assert_eq!(sink.dropped_count(), 0);
    }
    assert_eq!(mem.lines().len(), 10);

    let mem2 = Arc::new(MemoryEventSink::new());
    let sink2 = AsyncEventSink::new(mem2.clone(), 8).expect("sink2");
    sink2.emit("{\"ev\":1}");
    sink2.shutdown();
    sink2.emit("{\"ev\":2}");
    assert_eq!(mem2.lines(), vec!["{\"ev\":1}"]);
    assert_eq!(sink2.dropped_count(), 1);
}
