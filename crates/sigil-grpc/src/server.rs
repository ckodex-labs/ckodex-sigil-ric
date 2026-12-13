//! Listener setup, Day-2 transport hardening, health reporting, and graceful
//! shutdown. Loopback only until callers are authenticated.

use crate::proto::session_evidence_service_server::SessionEvidenceServiceServer;
use crate::service::SessionEvidence;
use std::future::Future;
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio_stream::StreamExt as _;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;
use tonic_health::ServingStatus;
use tonic_health::server::HealthReporter;
use tower::limit::ConcurrencyLimitLayer;

/// Upper bound for one request or response, artifact bytes included.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;
/// Default per-request RPC timeout.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Default inbound request concurrency per HTTP/2 connection.
pub const DEFAULT_CONCURRENCY_LIMIT_PER_CONNECTION: usize = 8;
/// Default HTTP/2 `SETTINGS_MAX_CONCURRENT_STREAMS` per connection.
pub const DEFAULT_MAX_CONCURRENT_STREAMS: u32 = 64;

/// Day-2 transport and concurrency limits for [`serve_with_config`].
#[derive(Clone, Debug)]
pub struct ServerConfig {
    pub request_timeout: Duration,
    pub concurrency_limit_per_connection: usize,
    pub max_concurrent_streams: u32,
    pub global_concurrency_limit: usize,
    pub nodelay: bool,
    pub health_poll_interval: Duration,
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
        }
    }
}

/// Why the server did not start or stopped.
#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error(
        "refusing to listen on {0}: the service signs on request and has no caller \
         authentication yet, so it binds to loopback only"
    )]
    NotLoopback(SocketAddr),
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
/// Returns [`ServeError`] if the listener is not loopback or the transport fails.
pub async fn serve_with_config<F>(
    listener: TcpListener,
    service: SessionEvidence,
    config: ServerConfig,
    shutdown: F,
) -> Result<(), ServeError>
where
    F: Future<Output = ()> + Send,
{
    ensure_loopback(listener.local_addr()?)?;
    let (health_reporter, health_service) = tonic_health::server::health_reporter();
    let initial_healthy = service.is_healthy_at(service.now_unix());
    set_health_status(&health_reporter, initial_healthy).await;
    let (stop_tx, stop_rx) = watch::channel(false);
    let monitor = tokio::spawn(monitor_health(
        health_reporter.clone(),
        service.clone(),
        config.health_poll_interval,
        stop_rx,
    ));
    let nodelay = config.nodelay;
    let incoming = TcpListenerStream::new(listener).map(move |res| {
        res.inspect(|stream| {
            if nodelay {
                let _ = stream.set_nodelay(true);
            }
        })
    });
    let endpoint = SessionEvidenceServiceServer::new(service)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    let shutdown_fut = async move {
        shutdown.await;
        set_health_status(&health_reporter, false).await;
        let _ = stop_tx.send(true);
    };
    let result = Server::builder()
        .tcp_nodelay(config.nodelay)
        .concurrency_limit_per_connection(config.concurrency_limit_per_connection)
        .load_shed(true)
        .timeout(config.request_timeout)
        .max_concurrent_streams(Some(config.max_concurrent_streams))
        .layer(ConcurrencyLimitLayer::new(config.global_concurrency_limit))
        .add_service(health_service)
        .add_service(endpoint)
        .serve_with_incoming_shutdown(incoming, shutdown_fut)
        .await;
    monitor.abort();
    result?;
    Ok(())
}

async fn set_health_status(reporter: &HealthReporter, serving: bool) {
    let status = if serving {
        reporter
            .set_serving::<SessionEvidenceServiceServer<SessionEvidence>>()
            .await;
        ServingStatus::Serving
    } else {
        reporter
            .set_not_serving::<SessionEvidenceServiceServer<SessionEvidence>>()
            .await;
        ServingStatus::NotServing
    };
    reporter.set_service_status("", status).await;
}

async fn monitor_health(
    reporter: HealthReporter,
    service: SessionEvidence,
    poll_interval: Duration,
    mut stop_rx: watch::Receiver<bool>,
) {
    let mut currently_serving = service.is_healthy_at(service.now_unix());
    loop {
        if !currently_serving {
            return;
        }
        let sleep_dur = next_sleep_duration(&service, poll_interval);
        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {},
            _ = stop_rx.changed() => return,
        }
        if !service.is_healthy_at(service.now_unix()) {
            set_health_status(&reporter, false).await;
            currently_serving = false;
        }
    }
}

fn next_sleep_duration(service: &SessionEvidence, poll_interval: Duration) -> Duration {
    let now = service.now_unix();
    let Some(deadline) = service.next_unhealthy_unix() else {
        return poll_interval;
    };
    let secs = deadline.saturating_sub(now);
    Duration::from_secs(secs)
        .min(poll_interval)
        .max(Duration::from_millis(10))
}
