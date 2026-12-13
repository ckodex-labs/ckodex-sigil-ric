//! Allowlisted structured telemetry and lock-free Prometheus metrics.
//!
//! Both JSON logging and metrics recording default to OFF for air-gap
//! compatibility. Only strictly allowlisted metadata fields are permitted;
//! tenant, session, turn, attempt, caller identity, artifact bytes, receipt
//! JSON, and key/certificate material are never emitted.

use serde::Serialize;
use sigil_session::{Disposition, TrustSnapshot, VerificationReport};
use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tonic::Code;

/// Fixed latency histogram upper bounds in microseconds:
/// 500 us, 2 ms, 10 ms, 50 ms, 250 ms (+Inf is the 6th bucket).
pub const LATENCY_BUCKET_BOUNDS_US: [u64; 5] = [500, 2_000, 10_000, 50_000, 250_000];
const PROM_BUCKET_LABELS: [&str; 6] = ["0.0005", "0.002", "0.01", "0.05", "0.25", "+Inf"];

const IDX_ISSUE_OK: usize = 0;
const IDX_ISSUE_IDEMPOTENT: usize = 1;
const IDX_ISSUE_ERR: usize = 2;
const IDX_VERIFY_ACCEPT: usize = 3;
const IDX_VERIFY_REJECT: usize = 4;
const IDX_VERIFY_ERR: usize = 5;
const IDX_AUTHZ_DENIED: usize = 6;
const IDX_RELOAD_OK: usize = 7;
const IDX_RELOAD_ERR: usize = 8;

/// Runtime telemetry toggles. Default disables all logging and metrics.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TelemetryConfig {
    pub json_logs: bool,
    pub metrics_enabled: bool,
}

/// Strictly allowlisted structured telemetry event.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
pub struct TelemetryEvent {
    pub ts_unix: u64,
    pub event: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rpc: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_code: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disposition: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejection_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_us: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub idempotency_hit: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mtls_enabled: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_kind: Option<&'static str>,
}

/// Pluggable sink for serialized JSONL telemetry events.
pub trait EventSink: Send + Sync {
    /// Emit one single-line JSON telemetry record.
    fn emit(&self, json_line: &str);
}

/// JSONL sink writing each event as a line to `stderr`.
#[derive(Debug, Default)]
pub struct StderrJsonSink;

impl EventSink for StderrJsonSink {
    fn emit(&self, json_line: &str) {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{json_line}");
    }
}

/// In-memory `Vec<String>` sink for deterministic testing.
#[derive(Debug, Default)]
pub struct MemoryEventSink {
    lines: Mutex<Vec<String>>,
}

impl MemoryEventSink {
    /// Create an empty in-memory event sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Snapshot all recorded JSON lines in emission order.
    #[must_use]
    pub fn lines(&self) -> Vec<String> {
        self.lines
            .lock()
            .map_or_else(|p| p.into_inner().clone(), |g| g.clone())
    }
}

impl EventSink for MemoryEventSink {
    fn emit(&self, json_line: &str) {
        if let Ok(mut guard) = self.lines.lock() {
            guard.push(json_line.to_string());
        }
    }
}

/// Point-in-time snapshot of [`TelemetryMetrics`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MetricsSnapshot {
    pub issue_ok_total: u64,
    pub issue_idempotent_hits_total: u64,
    pub issue_error_total: u64,
    pub verify_accept_total: u64,
    pub verify_reject_total: u64,
    pub verify_error_total: u64,
    pub authz_denied_total: u64,
    pub trust_reload_ok_total: u64,
    pub trust_reload_error_total: u64,
    /// Cumulative histogram bucket counts aligned with `[500us, 2ms, 10ms, 50ms, 250ms, +Inf]`.
    pub latency_buckets: [u64; 6],
    pub latency_us_sum: u64,
    pub latency_count: u64,
}

const METRIC_LABELS: [&str; 9] = [
    "sigil_grpc_issue_requests_total{outcome=\"ok\"}",
    "sigil_grpc_issue_idempotent_hits_total",
    "sigil_grpc_issue_requests_total{outcome=\"error\"}",
    "sigil_grpc_verify_requests_total{disposition=\"accept\"}",
    "sigil_grpc_verify_requests_total{disposition=\"reject\"}",
    "sigil_grpc_verify_requests_total{disposition=\"error\"}",
    "sigil_grpc_authz_denied_total",
    "sigil_grpc_trust_reload_total{outcome=\"ok\"}",
    "sigil_grpc_trust_reload_total{outcome=\"error\"}",
];

impl MetricsSnapshot {
    /// Render metrics in Prometheus 0.0.4 text exposition format.
    #[must_use]
    pub fn render_prometheus(&self) -> String {
        let mut out = String::with_capacity(1024);
        let vals = [
            self.issue_ok_total,
            self.issue_idempotent_hits_total,
            self.issue_error_total,
            self.verify_accept_total,
            self.verify_reject_total,
            self.verify_error_total,
            self.authz_denied_total,
            self.trust_reload_ok_total,
            self.trust_reload_error_total,
        ];
        for (name, val) in METRIC_LABELS.iter().zip(vals) {
            let _ = writeln!(out, "{name} {val}");
        }
        let _ = writeln!(out, "# TYPE sigil_grpc_rpc_duration_seconds histogram");
        for (label, count) in PROM_BUCKET_LABELS.iter().zip(self.latency_buckets) {
            let _ = writeln!(
                out,
                "sigil_grpc_rpc_duration_seconds_bucket{{le=\"{label}\"}} {count}"
            );
        }
        let _ = writeln!(
            out,
            "sigil_grpc_rpc_duration_seconds_sum {}.{:06}\nsigil_grpc_rpc_duration_seconds_count {}",
            self.latency_us_sum / 1_000_000,
            self.latency_us_sum % 1_000_000,
            self.latency_count
        );
        out
    }
}

/// Lock-free counters and latency histogram for `sigil-grpc`.
#[derive(Debug, Default)]
pub struct TelemetryMetrics {
    counters: [AtomicU64; 9],
    latency_bucket_slots: [AtomicU64; 6],
    latency_us_sum: AtomicU64,
    latency_count: AtomicU64,
}

impl TelemetryMetrics {
    fn record_metric(&self, idx: usize, latency_us: Option<u64>) {
        self.counters[idx].fetch_add(1, Ordering::Relaxed);
        if let Some(us) = latency_us {
            let slot = LATENCY_BUCKET_BOUNDS_US
                .iter()
                .position(|bound| us <= *bound)
                .unwrap_or(LATENCY_BUCKET_BOUNDS_US.len());
            self.latency_bucket_slots[slot].fetch_add(1, Ordering::Relaxed);
            self.latency_us_sum.fetch_add(us, Ordering::Relaxed);
            self.latency_count.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Snapshot all counters and cumulative histogram buckets.
    #[must_use]
    pub fn snapshot(&self) -> MetricsSnapshot {
        let mut latency_buckets = [0u64; 6];
        let mut running = 0u64;
        for (dst, slot) in latency_buckets.iter_mut().zip(&self.latency_bucket_slots) {
            running = running.saturating_add(slot.load(Ordering::Relaxed));
            *dst = running;
        }
        let c = |idx: usize| self.counters[idx].load(Ordering::Relaxed);
        MetricsSnapshot {
            issue_ok_total: c(IDX_ISSUE_OK),
            issue_idempotent_hits_total: c(IDX_ISSUE_IDEMPOTENT),
            issue_error_total: c(IDX_ISSUE_ERR),
            verify_accept_total: c(IDX_VERIFY_ACCEPT),
            verify_reject_total: c(IDX_VERIFY_REJECT),
            verify_error_total: c(IDX_VERIFY_ERR),
            authz_denied_total: c(IDX_AUTHZ_DENIED),
            trust_reload_ok_total: c(IDX_RELOAD_OK),
            trust_reload_error_total: c(IDX_RELOAD_ERR),
            latency_buckets,
            latency_us_sum: self.latency_us_sum.load(Ordering::Relaxed),
            latency_count: self.latency_count.load(Ordering::Relaxed),
        }
    }
}

/// Parameters for [`TelemetryRecorder::record_rpc_error`].
pub struct RpcErrorMetrics {
    pub ts_unix: u64,
    pub rpc: &'static str,
    pub is_issue: bool,
    pub latency_us: u64,
    pub status_code: &'static str,
    pub error_kind: &'static str,
    pub authz_denied: bool,
    pub mtls_enabled: bool,
}

/// Coordinator for allowlisted JSONL logging and Prometheus metrics.
#[derive(Clone, Default)]
pub struct TelemetryRecorder {
    config: TelemetryConfig,
    sink: Option<Arc<dyn EventSink>>,
    metrics: Arc<TelemetryMetrics>,
}

impl std::fmt::Debug for TelemetryRecorder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TelemetryRecorder")
            .field("config", &self.config)
            .finish_non_exhaustive()
    }
}

impl TelemetryRecorder {
    /// Disabled recorder emitting zero logs and recording zero metrics.
    #[must_use]
    pub fn disabled() -> Self {
        Self::default()
    }

    /// Create a recorder backed by `sink`.
    #[must_use]
    pub fn new(config: TelemetryConfig, sink: Arc<dyn EventSink>) -> Self {
        Self {
            config,
            sink: Some(sink),
            metrics: Arc::new(TelemetryMetrics::default()),
        }
    }

    /// Create a recorder writing JSONL logs to `stderr`.
    #[must_use]
    pub fn with_stderr(config: TelemetryConfig) -> Self {
        Self::new(config, Arc::new(StderrJsonSink))
    }

    /// Active telemetry configuration.
    #[must_use]
    pub const fn config(&self) -> TelemetryConfig {
        self.config
    }

    /// Emit one allowlisted event when `json_logs` is enabled.
    pub fn record_event(&self, event: &TelemetryEvent) {
        if self.config.json_logs
            && let Some(sink) = &self.sink
            && let Ok(line) = serde_json::to_string(event)
        {
            sink.emit(&line);
        }
    }

    /// Snapshot metrics when `metrics_enabled` is true.
    #[must_use]
    pub fn metrics_snapshot(&self) -> Option<MetricsSnapshot> {
        self.config.metrics_enabled.then(|| self.metrics.snapshot())
    }

    /// Render Prometheus exposition text when `metrics_enabled` is true.
    #[must_use]
    pub fn render_prometheus(&self) -> Option<String> {
        self.metrics_snapshot().map(|s| s.render_prometheus())
    }

    /// Record a successful `IssueSessionReceipt` RPC.
    pub fn record_issue_ok(
        &self,
        ts_unix: u64,
        latency_us: u64,
        key_id: &str,
        idempotency_hit: bool,
        mtls_enabled: bool,
    ) {
        if self.config.metrics_enabled {
            self.metrics.record_metric(IDX_ISSUE_OK, Some(latency_us));
            if idempotency_hit {
                self.metrics.record_metric(IDX_ISSUE_IDEMPOTENT, None);
            }
        }
        self.record_event(&TelemetryEvent {
            ts_unix,
            event: "rpc_completed",
            rpc: Some("issue_session_receipt"),
            status_code: Some("OK"),
            latency_us: Some(latency_us),
            key_id: Some(key_id.to_string()),
            idempotency_hit: Some(idempotency_hit),
            mtls_enabled: Some(mtls_enabled),
            ..TelemetryEvent::default()
        });
    }

    /// Record a failed `IssueSessionReceipt` or `VerifySessionReceipt` RPC.
    pub fn record_rpc_error(&self, rec: &RpcErrorMetrics) {
        if self.config.metrics_enabled {
            let idx = if rec.is_issue {
                IDX_ISSUE_ERR
            } else {
                IDX_VERIFY_ERR
            };
            self.metrics.record_metric(idx, Some(rec.latency_us));
            if rec.authz_denied {
                self.metrics.record_metric(IDX_AUTHZ_DENIED, None);
            }
        }
        self.record_event(&TelemetryEvent {
            ts_unix: rec.ts_unix,
            event: if rec.authz_denied {
                "authz_denied"
            } else {
                "rpc_failed"
            },
            rpc: Some(rec.rpc),
            status_code: Some(rec.status_code),
            latency_us: Some(rec.latency_us),
            mtls_enabled: Some(rec.mtls_enabled),
            error_kind: Some(rec.error_kind),
            ..TelemetryEvent::default()
        });
    }

    /// Record a completed `VerifySessionReceipt` RPC from a verification report.
    pub fn record_verify_report(
        &self,
        ts_unix: u64,
        latency_us: u64,
        report: &VerificationReport,
        trust: &TrustSnapshot,
        mtls_enabled: bool,
    ) {
        let accept = report.disposition == Disposition::Accept;
        if self.config.metrics_enabled {
            let idx = if accept {
                IDX_VERIFY_ACCEPT
            } else {
                IDX_VERIFY_REJECT
            };
            self.metrics.record_metric(idx, Some(latency_us));
        }
        let rejection_code = (!report.reasons.is_empty()).then(|| {
            report
                .reasons
                .iter()
                .map(|r| r.code())
                .collect::<Vec<_>>()
                .join(",")
        });
        self.record_event(&TelemetryEvent {
            ts_unix,
            event: "rpc_completed",
            rpc: Some("verify_session_receipt"),
            status_code: Some("OK"),
            disposition: Some(if accept { "accept" } else { "reject" }),
            rejection_code,
            latency_us: Some(latency_us),
            key_id: trust.key(&report.key_id).map(|k| k.key_id.clone()),
            snapshot_version: Some(report.trust_snapshot_version),
            mtls_enabled: Some(mtls_enabled),
            ..TelemetryEvent::default()
        });
    }

    /// Record a trust snapshot reload attempt (success or failure).
    pub fn record_trust_reload(
        &self,
        ts_unix: u64,
        latency_us: u64,
        key_id: &str,
        outcome: Result<u64, &'static str>,
    ) {
        if self.config.metrics_enabled {
            let idx = if outcome.is_ok() {
                IDX_RELOAD_OK
            } else {
                IDX_RELOAD_ERR
            };
            self.metrics.record_metric(idx, None);
        }
        let (status_code, snapshot_version, error_kind) = match outcome {
            Ok(version) => ("OK", Some(version), None),
            Err(kind) => ("ERROR", None, Some(kind)),
        };
        self.record_event(&TelemetryEvent {
            ts_unix,
            event: "trust_reload",
            status_code: Some(status_code),
            latency_us: Some(latency_us),
            key_id: Some(key_id.to_string()),
            snapshot_version,
            error_kind,
            ..TelemetryEvent::default()
        });
    }

    /// Record a `tonic-health` serving state transition.
    pub fn record_health_change(&self, ts_unix: u64, serving: bool, mtls_enabled: bool) {
        self.record_event(&TelemetryEvent {
            ts_unix,
            event: "health_status_changed",
            status_code: Some(if serving { "SERVING" } else { "NOT_SERVING" }),
            mtls_enabled: Some(mtls_enabled),
            ..TelemetryEvent::default()
        });
    }
}

/// Map a tonic [`Code`] to a static uppercase identifier.
#[must_use]
pub const fn status_code_name(code: Code) -> &'static str {
    use Code as C;
    match code {
        C::Ok => "OK",
        C::Cancelled => "CANCELLED",
        C::Unknown => "UNKNOWN",
        C::InvalidArgument => "INVALID_ARGUMENT",
        C::DeadlineExceeded => "DEADLINE_EXCEEDED",
        C::NotFound => "NOT_FOUND",
        C::AlreadyExists => "ALREADY_EXISTS",
        C::PermissionDenied => "PERMISSION_DENIED",
        C::ResourceExhausted => "RESOURCE_EXHAUSTED",
        C::FailedPrecondition => "FAILED_PRECONDITION",
        C::Aborted => "ABORTED",
        C::OutOfRange => "OUT_OF_RANGE",
        C::Unimplemented => "UNIMPLEMENTED",
        C::Internal => "INTERNAL",
        C::Unavailable => "UNAVAILABLE",
        C::DataLoss => "DATA_LOSS",
        C::Unauthenticated => "UNAUTHENTICATED",
    }
}
