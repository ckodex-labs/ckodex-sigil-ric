//! Listener setup, Day-2 transport hardening, health reporting, and graceful
//! shutdown. Loopback only until callers are authenticated.

use crate::proto::session_evidence_service_server::SessionEvidenceServiceServer;
pub(crate) use crate::server_ops::write_prometheus_text;
use crate::server_ops::{set_health_status, start_health_monitor};
pub use crate::server_ops::{
    validate_startup_trust, validate_startup_trust_signer, write_prometheus_snapshot,
};
use crate::service::SessionEvidence;
use crate::tls::{SovereignTlsStream, build_sovereign_server_config};
use std::future::Future;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, watch};
use tokio_rustls::TlsAcceptor;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::{ReceiverStream, TcpListenerStream};
use tonic::transport::Server;
use tonic_health::server::HealthReporter;
use tower::limit::ConcurrencyLimitLayer;
use zeroize::Zeroizing;

/// Upper bound for one request or response, artifact bytes included.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
/// Default per-request RPC timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default inbound request concurrency per HTTP/2 connection.
pub const DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION: usize = 8;
/// Default HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` per connection.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 64;
const DEFAULT_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_TLS_HANDSHAKES: usize = 64;

/// Static-CA mutual TLS material for non-loopback or authenticated binds.
#[derive(Clone, PartialEq, Eq)]
pub struct MtlsConfig {
    pub server_cert_pem: Vec<u8>,
    pub server_key_pem: Zeroizing<Vec<u8>>,
    pub client_ca_pem: Vec<u8>,
}

impl MtlsConfig {
    /// Construct an [`MtlsConfig`] with zeroized private-key buffer custody.
    #[must_use]
    pub fn new(server_cert_pem: Vec<u8>, server_key_pem: Vec<u8>, client_ca_pem: Vec<u8>) -> Self {
        Self {
            server_cert_pem,
            server_key_pem: Zeroizing::new(server_key_pem),
            client_ca_pem,
        }
    }
}

impl std::fmt::Debug for MtlsConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MtlsConfig")
            .field("server_cert_len", &self.server_cert_pem.len())
            .field("server_key_pem", &"[REDACTED]")
            .field("client_ca_len", &self.client_ca_pem.len())
            .finish()
    }
}

/// Listener security policy. Non-loopback binds MUST fail closed unless
/// [`ListenPolicy::MutualTls`] is configured.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum ListenPolicy {
    #[default]
    LoopbackPlaintext,
    MutualTls(MtlsConfig),
    /// Authenticated Unix Domain Socket using kernel `SO_PEERCRED` peer checks.
    #[cfg(unix)]
    UnixPeerCred,
}

/// Day-2 transport and concurrency limits for [`serve_with_config`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub request_timeout: Duration,
    pub concurrency_limit_per_connection: usize,
    pub max_concurrent_streams: u32,
    pub global_concurrency_limit: usize,
    pub nodelay: bool,
    pub health_poll_interval: Duration,
    pub listen_policy: ListenPolicy,
}

impl Default for ServerConfig {
    fn default() -> Self {
        let cores = std::thread::available_parallelism().map_or(4, NonZeroUsize::get);
        Self {
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            concurrency_limit_per_connection: DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION,
            max_concurrent_streams: DEFAULT_MAX_CONCURRENT_STREAMS,
            global_concurrency_limit: cores.max(4),
            nodelay: true,
            health_poll_interval: Duration::from_secs(1),
            listen_policy: ListenPolicy::LoopbackPlaintext,
        }
    }
}

/// Why the server did not start or stopped.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("refusing to listen on {0}: non-loopback binds require ListenPolicy::MutualTls")]
    NotLoopback(SocketAddr),
    #[error("invalid mTLS configuration: {0}")]
    InvalidTlsConfig(&'static str),
    #[error("listener: {0}")]
    Io(#[from] std::io::Error),
    #[error("transport: {0}")]
    Transport(#[from] tonic::transport::Error),
}

/// Refuse any address that is not loopback.
///
/// # Errors
/// Returns [`ServeError::NotLoopback`] for non-loopback addresses.
pub fn ensure_loopback(address: SocketAddr) -> Result<(), ServeError> {
    if address.ip().is_loopback() {
        Ok(())
    } else {
        Err(ServeError::NotLoopback(address))
    }
}

/// Validate `address` against `policy` (fail closed for non-loopback
/// plaintext or incomplete mTLS configuration).
///
/// # Errors
/// Returns [`ServeError::NotLoopback`] or [`ServeError::InvalidTlsConfig`].
pub fn validate_listen_policy(
    address: SocketAddr,
    policy: &ListenPolicy,
) -> Result<(), ServeError> {
    match policy {
        ListenPolicy::LoopbackPlaintext => ensure_loopback(address),
        ListenPolicy::MutualTls(mtls) => validate_mtls(mtls),
        #[cfg(unix)]
        ListenPolicy::UnixPeerCred => Ok(()),
    }
}

fn validate_mtls(mtls: &MtlsConfig) -> Result<(), ServeError> {
    if mtls.server_cert_pem.is_empty() {
        return Err(ServeError::InvalidTlsConfig("server_cert_pem is empty"));
    }
    if mtls.server_key_pem.is_empty() {
        return Err(ServeError::InvalidTlsConfig("server_key_pem is empty"));
    }
    if mtls.client_ca_pem.is_empty() {
        return Err(ServeError::InvalidTlsConfig("client_ca_pem is empty"));
    }
    Ok(())
}

/// Serve `service` on an already bound `listener` until the transport stops.
///
/// # Errors
/// Returns [`ServeError`] if the listener is not loopback or the transport fails.
pub async fn serve(listener: TcpListener, service: SessionEvidence) -> Result<(), ServeError> {
    serve_with_config(
        listener,
        service,
        ServerConfig::default(),
        std::future::pending(),
    )
    .await
}

/// Serve `service` until `shutdown` resolves, draining active requests cleanly.
///
/// # Errors
/// Returns [`ServeError`] if the listener is not loopback or the transport fails.
pub async fn serve_with_shutdown<F>(
    listener: TcpListener,
    service: SessionEvidence,
    shutdown: F,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send,
{
    serve_with_config(listener, service, ServerConfig::default(), shutdown).await
}

/// Serve `service` with explicit [`ServerConfig`] and graceful `shutdown`.
///
/// # Errors
/// Returns [`ServeError`] if the listen policy is violated or the transport fails.
pub async fn serve_with_config<F>(
    listener: TcpListener,
    service: SessionEvidence,
    config: ServerConfig,
    shutdown: F,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send,
{
    validate_listen_policy(listener.local_addr()?, &config.listen_policy)?;
    let (health_reporter, health_service, monitor, stop_tx) =
        start_health_monitor(&service, &config).await;
    let endpoint = make_endpoint(service);
    let shutdown_fut = make_shutdown(shutdown, health_reporter, stop_tx);
    let builder = configure_server_builder(&config);
    let result = match &config.listen_policy {
        ListenPolicy::LoopbackPlaintext => {
            let incoming = incoming_stream(listener, config.nodelay);
            builder
                .layer(ConcurrencyLimitLayer::new(config.global_concurrency_limit))
                .add_service(health_service)
                .add_service(endpoint)
                .serve_with_incoming_shutdown(incoming, shutdown_fut)
                .await
        }
        ListenPolicy::MutualTls(mtls) => {
            let tls_cfg = build_sovereign_server_config(mtls)?;
            let (incoming, acceptor_task) = spawn_tls_acceptor(listener, tls_cfg, config.nodelay);
            let res = builder
                .layer(ConcurrencyLimitLayer::new(config.global_concurrency_limit))
                .add_service(health_service)
                .add_service(endpoint)
                .serve_with_incoming_shutdown(incoming, shutdown_fut)
                .await;
            acceptor_task.abort();
            res
        }
        #[cfg(unix)]
        ListenPolicy::UnixPeerCred => {
            monitor.abort();
            return Err(ServeError::InvalidTlsConfig(
                "UnixPeerCred requires serve_unix_with_config",
            ));
        }
    };
    monitor.abort();
    result?;
    Ok(())
}

/// Serve `service` over a Unix Domain Socket using `SO_PEERCRED` caller authentication.
///
/// # Errors
/// Returns [`ServeError`] if transport startup or execution fails.
#[cfg(unix)]
pub async fn serve_unix_with_config<F>(
    listener: tokio::net::UnixListener,
    service: SessionEvidence,
    config: ServerConfig,
    shutdown: F,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send,
{
    let (health_reporter, health_service, monitor, stop_tx) =
        start_health_monitor(&service, &config).await;
    let incoming = tokio_stream::wrappers::UnixListenerStream::new(listener);
    let endpoint = make_endpoint(service);
    let shutdown_fut = make_shutdown(shutdown, health_reporter, stop_tx);
    let result = configure_server_builder(&config)
        .layer(ConcurrencyLimitLayer::new(config.global_concurrency_limit))
        .add_service(health_service)
        .add_service(endpoint)
        .serve_with_incoming_shutdown(incoming, shutdown_fut)
        .await;
    monitor.abort();
    result?;
    Ok(())
}

fn make_endpoint(service: SessionEvidence) -> SessionEvidenceServiceServer<SessionEvidence> {
    SessionEvidenceServiceServer::new(service)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES)
}

async fn make_shutdown<F>(
    shutdown: F,
    health_reporter: HealthReporter,
    stop_tx: watch::Sender<bool>,
) where
    F: Future<Output = ()> + Send,
{
    shutdown.await;
    set_health_status(&health_reporter, false).await;
    let _ = stop_tx.send(true);
}

fn spawn_tls_acceptor(
    listener: TcpListener,
    tls_cfg: Arc<rustls::ServerConfig>,
    nodelay: bool,
) -> (
    ReceiverStream<std::io::Result<SovereignTlsStream>>,
    tokio::task::JoinHandle<()>,
) {
    let acceptor = TlsAcceptor::from(tls_cfg);
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_TLS_HANDSHAKES));
    let (tx, rx) = mpsc::channel(MAX_CONCURRENT_TLS_HANDSHAKES);
    let task = tokio::spawn(async move {
        while let Ok((stream, _peer)) = listener.accept().await {
            if nodelay {
                let _ = stream.set_nodelay(true);
            }
            let Ok(permit) = Arc::clone(&permits).acquire_owned().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let tx = tx.clone();
            tokio::spawn(async move {
                let _permit = permit;
                if let Ok(Ok(tls_stream)) =
                    tokio::time::timeout(DEFAULT_TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream))
                        .await
                {
                    let _ = tx.send(Ok(SovereignTlsStream(tls_stream))).await;
                }
            });
        }
    });
    (ReceiverStream::new(rx), task)
}

fn incoming_stream(
    listener: TcpListener,
    nodelay: bool,
) -> impl tokio_stream::Stream<Item = std::io::Result<TcpStream>> {
    TcpListenerStream::new(listener).map(move |res| {
        res.inspect(|stream| {
            if nodelay {
                let _ = stream.set_nodelay(true);
            }
        })
    })
}

fn configure_server_builder(config: &ServerConfig) -> Server {
    Server::builder()
        .tcp_nodelay(config.nodelay)
        .concurrency_limit_per_connection(config.concurrency_limit_per_connection)
        .load_shed(true)
        .timeout(config.request_timeout)
        .max_concurrent_streams(Some(config.max_concurrent_streams))
}
