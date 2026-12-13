//! gRPC transport for SIGIL session evidence.
//!
//! Presentation only: this crate maps protobuf messages to `sigil-session`
//! types and back, and maps domain errors to gRPC status codes. Validation,
//! signing and verification live in `sigil-session`.
//!
//! The service is a signing endpoint with no caller authentication yet, so
//! the server refuses to listen on anything but a loopback address.

pub mod convert;
pub mod server;
pub mod service;

/// Generated protobuf and tonic code for `sigil.session.v1`.
pub mod proto {
    #![allow(clippy::all, clippy::pedantic, clippy::too_many_lines, missing_docs)]
    tonic::include_proto!("sigil.session.v1");
}

pub use server::{MAX_MESSAGE_BYTES, ServeError, ensure_loopback, serve};
pub use service::SessionEvidence;
