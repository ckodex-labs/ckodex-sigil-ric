//! gRPC transport for SIGIL session evidence.
//!
//! Presentation only: this crate maps protobuf messages to `sigil-session`
//! types and back, and maps domain errors to gRPC status codes. Validation,
//! signing and verification live in `sigil-session`.
//!
//! The service validates callers via [`ListenPolicy::MutualTls`] and
//! [`PeerAuthzPolicy`] when bound beyond loopback, and refuses non-loopback
//! plaintext binds by default.

pub mod authz;
mod authz_cert;
pub mod convert;
mod idempotency;
pub mod mem_hardening;
pub mod server;
mod server_ops;
pub mod service;
mod service_rpc;
pub mod telemetry;
pub mod telemetry_async;
mod telemetry_prom;
mod telemetry_sink;
pub mod tls;

/// Generated protobuf and tonic code for `sigil.session.v1`.
pub mod proto {
    #![allow(clippy::all, clippy::pedantic, clippy::too_many_lines, missing_docs)]
    tonic::include_proto!("sigil.session.v1");
}

pub use authz::{
    AuthzError, PeerAuthzPolicy, PeerIdentity, PeerPermissions, RpcOperation,
    peer_identity_from_request,
};
#[cfg(unix)]
pub use server::serve_unix_with_config;
pub use server::{
    DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION, DEFAULT_MAX_CONCURRENT_STREAMS,
    DEFAULT_REQUEST_TIMEOUT, ListenPolicy, MAX_MESSAGE_BYTES, MtlsConfig, ServeError, ServerConfig,
    ensure_loopback, serve, serve_with_config, serve_with_shutdown, validate_listen_policy,
    validate_startup_trust, validate_startup_trust_signer, write_prometheus_snapshot,
};
pub use service::{Clock, DEFAULT_IDEMPOTENCY_CAPACITY, SessionEvidence};
pub use telemetry::{
    EventSink, LATENCY_BUCKET_BOUNDS_US, MemoryEventSink, MetricsSnapshot, RpcErrorMetrics,
    StderrJsonSink, TelemetryConfig, TelemetryEvent, TelemetryMetrics, TelemetryRecorder,
    status_code_name,
};
pub use telemetry_async::{
    AsyncTelemetryConfig, AsyncTelemetryHandle, DEFAULT_TELEMETRY_QUEUE_CAPACITY,
    MAX_TELEMETRY_QUEUE_CAPACITY, SidecarTarget, spawn_telemetry_sidecar,
};
pub use telemetry_sink::AsyncEventSink;
pub use tls::{
    build_commercial_pqc_client_config, build_commercial_pqc_server_config,
    build_sovereign_client_config, build_sovereign_server_config, commercial_pqc_crypto_provider,
    connect_sovereign_channel, sovereign_crypto_provider,
};
