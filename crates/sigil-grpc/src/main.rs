//! `sigil-session-server`: serve session evidence on loopback.
//!
//! The signing key is an unencrypted PKCS#8 P-384 PEM file held by this
//! process, outside the model process. The trust snapshot is provisioned
//! separately and is the only source of verification keys.

use anyhow::Context as _;
use clap::Parser;
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner as _};
use sigil_grpc::{SessionEvidence, ensure_loopback, serve};
use sigil_session::TrustSnapshot;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(about = "Issue and verify SIGIL session receipts over gRPC (loopback only)")]
struct Args {
    /// Loopback address to listen on.
    #[arg(long, default_value = "127.0.0.1:50061")]
    listen: SocketAddr,
    /// PKCS#8 PEM file with the P-384 service signing key.
    #[arg(long)]
    signing_key: PathBuf,
    /// Trust snapshot JSON (keys, revocation status, issue time, max age).
    #[arg(long)]
    trust_snapshot: PathBuf,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    ensure_loopback(args.listen)?;
    let pem = std::fs::read_to_string(&args.signing_key).context("reading signing key")?;
    let signer = EcdsaP384Signer::from_pkcs8_pem(&pem)
        .context("signing key is not an unencrypted PKCS#8 P-384 key")?;
    let snapshot_bytes = std::fs::read(&args.trust_snapshot).context("reading trust snapshot")?;
    let trust = TrustSnapshot::from_json(&snapshot_bytes).context("checking trust snapshot")?;
    if trust.key(&signer.key_id()).is_none() {
        eprintln!(
            "warning: signing key {} is not in trust snapshot {}; its receipts will not verify",
            signer.key_id(),
            trust.snapshot_id
        );
    }
    let listener = TcpListener::bind(args.listen)
        .await
        .context("binding listener")?;
    eprintln!(
        "sigil-session-server listening on {} (key_id {}, trust snapshot {})",
        listener.local_addr()?,
        signer.key_id(),
        trust.snapshot_id
    );
    serve(
        listener,
        SessionEvidence::new(Arc::new(signer), Arc::new(trust)),
    )
    .await?;
    Ok(())
}
