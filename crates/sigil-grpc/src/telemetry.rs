//! Allowlisted structured telemetry and lock-free Prometheus metrics.
//!
//! Both JSON logging and metrics recording default to OFF for air-gap
//! compatibility. Only strictly allowlisted metadata fields are permitted;
//! tenant, session, turn, attempt, caller identity, artifact bytes, receipt
//! JSON, and key/certificate material are never emitted.

use crate::telemetry_async::{
    AsyncEventQueue, AsyncTelemetryConfig, AsyncTelemetryHandle, spawn_telemetry_sidecar,
};
pub use crate::telemetry_prom::{LATENCY_BUCKET_BOUNDS_US, MetricsSnapshot, TelemetryMetrics};
use serde::Serialize;
use sigil_session::{Disposition, TrustSnapshot, VerificationReport};
use std::io::Write as _;
use std::sync::{Arc, Mutex};
use tonic::Code;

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

#[derive(Clone, Default)]
enum EventTransport {
    #[default]
    Disabled,
    Sync(Arc<dyn EventSink>),
    Async(AsyncEventQueue),
}

/// Coordinator for allowlisted JSONL logging and Prometheus metrics.
#[derive(Clone, Default)]
pub struct TelemetryRecorder {
    config: TelemetryConfig,
    transport: EventTransport,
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
            transport: EventTransport::Sync(sink),
            metrics: Arc::new(TelemetryMetrics::default()),
        }
    }

    /// Create a recorder writing JSONL logs to `stderr`.
    #[must_use]
    pub fn with_stderr(config: TelemetryConfig) -> Self {
        Self::new(config, Arc::new(StderrJsonSink))
    }

    /// Create a non-blocking recorder backed by a bounded off-path sidecar worker.
    ///
    /// # Errors
    /// Returns [`std::io::Error`] if `async_cfg.queue_capacity` is invalid or the
    /// worker thread/runtime fails to start.
    pub fn with_async_sidecar(
        config: TelemetryConfig,
        async_cfg: AsyncTelemetryConfig,
    ) -> std::io::Result<(Self, AsyncTelemetryHandle)> {
        spawn_telemetry_sidecar(config, async_cfg)
    }

    pub(crate) fn from_async_queue(
        config: TelemetryConfig,
        queue: AsyncEventQueue,
        metrics: Arc<TelemetryMetrics>,
    ) -> Self {
        Self {
            config,
            transport: EventTransport::Async(queue),
            metrics,
        }
    }

    /// Active telemetry configuration.
    #[must_use]
    pub const fn config(&self) -> TelemetryConfig {
        self.config
    }

    /// Emit one allowlisted event when `json_logs` is enabled.
    pub fn record_event(&self, event: &TelemetryEvent) {
        if self.config.json_logs {
            self.emit_event(event.clone());
        }
    }

    fn emit_event(&self, event: TelemetryEvent) {
        if !self.config.json_logs {
            return;
        }
        match &self.transport {
            EventTransport::Disabled => {}
            EventTransport::Async(queue) => {
                if !queue.try_enqueue(event) {
                    self.metrics.record_telemetry_dropped();
                }
            }
            EventTransport::Sync(sink) => {
                if let Ok(line) = serde_json::to_string(&event) {
                    sink.emit(&line);
                }
            }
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
            self.metrics.record_issue(latency_us, idempotency_hit);
        }
        self.emit_event(TelemetryEvent {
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
            self.metrics
                .record_error(rec.is_issue, rec.latency_us, rec.authz_denied);
        }
        self.emit_event(TelemetryEvent {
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
            self.metrics.record_verify(accept, latency_us);
        }
        let rejection_code = (!report.reasons.is_empty()).then(|| {
            report
                .reasons
                .iter()
                .map(|r| r.code())
                .collect::<Vec<_>>()
                .join(",")
        });
        self.emit_event(TelemetryEvent {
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
            self.metrics.record_reload(outcome.is_ok());
        }
        let (status_code, snapshot_version, error_kind) = match outcome {
            Ok(version) => ("OK", Some(version), None),
            Err(kind) => ("ERROR", None, Some(kind)),
        };
        self.emit_event(TelemetryEvent {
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
        self.emit_event(TelemetryEvent {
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
