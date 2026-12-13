//! Listener setup. Loopback only until callers are authenticated.

use crate::proto::session_evidence_service_server::SessionEvidenceServiceServer;
use crate::service::SessionEvidence;
use std::net::SocketAddr;
use tokio::net::TcpListener;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::transport::Server;

/// Upper bound for one request or response, artifact bytes included.
pub const MAX_MESSAGE_BYTES: usize = 8 * 1024 * 1024;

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
    ensure_loopback(listener.local_addr()?)?;
    let endpoint = SessionEvidenceServiceServer::new(service)
        .max_decoding_message_size(MAX_MESSAGE_BYTES)
        .max_encoding_message_size(MAX_MESSAGE_BYTES);
    Server::builder()
        .add_service(endpoint)
        .serve_with_incoming(TcpListenerStream::new(listener))
        .await?;
    Ok(())
}
