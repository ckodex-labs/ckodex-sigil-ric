//! Lock-free Prometheus metrics counters, histogram buckets, and text exposition.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU64, Ordering};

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
const IDX_TELEMETRY_DROPPED: usize = 9;

const METRIC_LABELS: [&str; 10] = [
    "sigil_grpc_issue_requests_total{outcome=\"ok\"}",
    "sigil_grpc_issue_idempotent_hits_total",
    "sigil_grpc_issue_requests_total{outcome=\"error\"}",
    "sigil_grpc_verify_requests_total{disposition=\"accept\"}",
    "sigil_grpc_verify_requests_total{disposition=\"reject\"}",
    "sigil_grpc_verify_requests_total{disposition=\"error\"}",
    "sigil_grpc_authz_denied_total",
    "sigil_grpc_trust_reload_total{outcome=\"ok\"}",
    "sigil_grpc_trust_reload_total{outcome=\"error\"}",
    "sigil_grpc_telemetry_dropped_total",
];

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
    pub telemetry_dropped_total: u64,
    /// Cumulative histogram bucket counts aligned with `[500us, 2ms, 10ms, 50ms, 250ms, +Inf]`.
    pub latency_buckets: [u64; 6],
    pub latency_us_sum: u64,
    pub latency_count: u64,
}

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
            self.telemetry_dropped_total,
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
    counters: [AtomicU64; 10],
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

    pub(crate) fn record_issue(&self, latency_us: u64, idempotency_hit: bool) {
        self.record_metric(IDX_ISSUE_OK, Some(latency_us));
        if idempotency_hit {
            self.record_metric(IDX_ISSUE_IDEMPOTENT, None);
        }
    }

    pub(crate) fn record_error(&self, is_issue: bool, latency_us: u64, authz_denied: bool) {
        let idx = if is_issue {
            IDX_ISSUE_ERR
        } else {
            IDX_VERIFY_ERR
        };
        self.record_metric(idx, Some(latency_us));
        if authz_denied {
            self.record_metric(IDX_AUTHZ_DENIED, None);
        }
    }

    pub(crate) fn record_verify(&self, accept: bool, latency_us: u64) {
        let idx = if accept {
            IDX_VERIFY_ACCEPT
        } else {
            IDX_VERIFY_REJECT
        };
        self.record_metric(idx, Some(latency_us));
    }

    pub(crate) fn record_reload(&self, ok: bool) {
        let idx = if ok { IDX_RELOAD_OK } else { IDX_RELOAD_ERR };
        self.record_metric(idx, None);
    }

    pub(crate) fn record_telemetry_dropped(&self) {
        self.record_telemetry_dropped_n(1);
    }

    pub(crate) fn record_telemetry_dropped_n(&self, n: u64) {
        if n > 0 {
            self.counters[IDX_TELEMETRY_DROPPED].fetch_add(n, Ordering::Relaxed);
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
            telemetry_dropped_total: c(IDX_TELEMETRY_DROPPED),
            latency_buckets,
            latency_us_sum: self.latency_us_sum.load(Ordering::Relaxed),
            latency_count: self.latency_count.load(Ordering::Relaxed),
        }
    }
}
