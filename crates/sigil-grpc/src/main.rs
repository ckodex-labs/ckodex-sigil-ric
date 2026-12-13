//! `sigil-session-server`: serve session evidence on loopback.
//!
//! The signing key is an unencrypted PKCS#8 P-384 PEM file held by this
//! process, outside the model process. The trust snapshot is a DSSE-signed,
//! versioned, expiring bundle verified against `--trust-root` with a rollback
//! high-water mark persisted in `--state-dir`.

use anyhow::{Context as _, bail};
use clap::Parser;
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner as _};
use sigil_grpc::{SessionEvidence, ensure_loopback, serve_with_shutdown};
use sigil_session::{
    FileHighWaterMarkStore, Freshness, KeyValidity, RevocationStatus, SignedTrustSnapshot,
    TrustRootPolicy, TrustSnapshot, spki_key_id_for_signer,
};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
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
    /// Signed trust snapshot JSON envelope (`SignedTrustSnapshot`).
    #[arg(long)]
    trust_snapshot: PathBuf,
    /// Trust root policy JSON (`TrustRootPolicy` with threshold + root keys).
    #[arg(long)]
    trust_root: PathBuf,
    /// Durable state directory for rollback high-water mark persistence.
    #[arg(long)]
    state_dir: PathBuf,
}

struct StartupState {
    service: SessionEvidence,
    signer_key_id: String,
    snapshot_id: String,
    snapshot_version: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    ensure_loopback(args.listen)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let startup = load_startup_state(
        &args.signing_key,
        &args.trust_snapshot,
        &args.trust_root,
        &args.state_dir,
        now_unix,
    )?;
    let listener = TcpListener::bind(args.listen)
        .await
        .context("binding listener")?;
    eprintln!(
        "sigil-session-server listening on {} (key_id {}, trust snapshot {} v{})",
        listener.local_addr()?,
        startup.signer_key_id,
        startup.snapshot_id,
        startup.snapshot_version,
    );
    serve_with_shutdown(listener, startup.service, shutdown_signal()).await?;
    Ok(())
}

fn load_startup_state(
    signing_key_path: &Path,
    trust_snapshot_path: &Path,
    trust_root_path: &Path,
    state_dir: &Path,
    now_unix: u64,
) -> anyhow::Result<StartupState> {
    let pem = std::fs::read_to_string(signing_key_path).context("reading signing key")?;
    let signer = EcdsaP384Signer::from_pkcs8_pem(&pem)
        .context("signing key is not an unencrypted PKCS#8 P-384 key")?;
    let root_bytes = std::fs::read(trust_root_path).context("reading trust root policy")?;
    let policy = TrustRootPolicy::from_json(&root_bytes).context("checking trust root policy")?;
    let snap_bytes = std::fs::read(trust_snapshot_path).context("reading signed trust snapshot")?;
    let signed_snap =
        SignedTrustSnapshot::from_json(&snap_bytes).context("parsing signed trust snapshot")?;
    let hwm = FileHighWaterMarkStore::new(state_dir.join("trust_snapshot_hwm.json"));
    let trust = signed_snap
        .verify_with_hwm(&policy, &hwm)
        .context("verifying signed trust snapshot")?;
    validate_startup_trust(&signer, &trust, now_unix)?;
    let signer_key_id = signer.key_id();
    let snapshot_id = trust.snapshot_id.clone();
    let snapshot_version = trust.version;
    let service = SessionEvidence::from_p384(Arc::new(signer), Arc::new(trust))
        .context("deriving signing key SPKI id")?;
    Ok(StartupState {
        service,
        signer_key_id,
        snapshot_id,
        snapshot_version,
    })
}

fn validate_startup_trust(
    signer: &EcdsaP384Signer,
    trust: &TrustSnapshot,
    now_unix: u64,
) -> anyhow::Result<()> {
    match trust.freshness(now_unix) {
        Freshness::Current => {}
        Freshness::Expired => bail!("trust snapshot {} is expired", trust.snapshot_id),
        Freshness::NotYetValid => {
            bail!("trust snapshot {} is not yet valid", trust.snapshot_id)
        }
        Freshness::Stale => bail!("trust snapshot {} is stale", trust.snapshot_id),
    }
    let key_id = signer.key_id();
    let trusted = trust.key(&key_id).with_context(|| {
        format!(
            "signing key {key_id} is absent from trust snapshot {}",
            trust.snapshot_id
        )
    })?;
    if trusted.revocation != RevocationStatus::Good {
        bail!(
            "signing key {key_id} has revocation status {:?}, expected Good",
            trusted.revocation
        );
    }
    match trusted.validity_at(now_unix) {
        KeyValidity::Valid => {}
        KeyValidity::NotYetValid => bail!("signing key {key_id} is not yet valid"),
        KeyValidity::Expired => bail!("signing key {key_id} is expired"),
    }
    let spki = spki_key_id_for_signer(signer).context("computing signer spki_key_id")?;
    if trusted.spki_key_id != spki || trusted.algorithm != signer.algorithm() {
        bail!("signing key {key_id} metadata mismatches trust snapshot entry");
    }
    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = terminate => {},
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_session::TrustedKey;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "sigil-grpc-main-test-{}-{}",
                std::process::id(),
                SEQ.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir_all(&dir).expect("create test dir");
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn signer(seed: u8) -> EcdsaP384Signer {
        EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("valid scalar")
    }

    fn policy_for(root: &EcdsaP384Signer) -> TrustRootPolicy {
        TrustRootPolicy {
            threshold: 1,
            root_keys: vec![sigil_session::RootTrustKey {
                key_id: root.key_id(),
                algorithm: root.algorithm(),
                public_key: root.public_key_pem().expect("pem"),
            }],
        }
    }

    fn write_fixture(
        dir: &Path,
        signing_key: &EcdsaP384Signer,
        root_key: &EcdsaP384Signer,
        snapshot: &TrustSnapshot,
    ) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let key_path = dir.join("signing.pem");
        let root_path = dir.join("trust_root.json");
        let snap_path = dir.join("trust_snapshot.signed.json");
        let state_dir = dir.join("state");
        std::fs::write(&key_path, signing_key.to_pkcs8_pem().expect("pem")).expect("write key");
        std::fs::write(
            &root_path,
            serde_json::to_vec(&policy_for(root_key)).expect("policy json"),
        )
        .expect("write root");
        let signed = SignedTrustSnapshot::sign(snapshot, &[root_key]).expect("sign snapshot");
        std::fs::write(&snap_path, signed.to_json().expect("json")).expect("write snap");
        (key_path, snap_path, root_path, state_dir)
    }

    fn make_snapshot(
        key: &EcdsaP384Signer,
        version: u64,
        revocation: RevocationStatus,
    ) -> TrustSnapshot {
        TrustSnapshot {
            snapshot_id: "snap-main".into(),
            version,
            issued_at_unix: 1_000,
            expires_unix: 5_000,
            max_age_secs: 3_600,
            keys: vec![TrustedKey {
                key_id: key.key_id(),
                spki_key_id: spki_key_id_for_signer(key).expect("spki"),
                algorithm: key.algorithm(),
                public_key: key.public_key_pem().expect("pem"),
                revocation,
                valid_from_unix: 900,
                valid_until_unix: Some(5_000),
                revoked_at_unix: None,
            }],
        }
    }

    #[test]
    fn startup_succeeds_for_valid_signed_snapshot_and_good_signer() {
        let dir = TestDir::new();
        let key = signer(7);
        let root = signer(99);
        let snap = make_snapshot(&key, 1, RevocationStatus::Good);
        let (k, s, r, st) = write_fixture(dir.path(), &key, &root, &snap);
        let ok = load_startup_state(&k, &s, &r, &st, 1_500);
        assert!(ok.is_ok(), "startup must succeed: {:?}", ok.err());
    }

    #[test]
    fn startup_refuses_expired_not_yet_valid_missing_revoked_and_rollback() {
        let dir = TestDir::new();
        let key = signer(7);
        let other = signer(8);
        let root = signer(99);
        let snap_v2 = make_snapshot(&key, 2, RevocationStatus::Good);
        let (k, s, r, st) = write_fixture(dir.path(), &key, &root, &snap_v2);
        assert!(load_startup_state(&k, &s, &r, &st, 5_001).is_err()); // expired
        assert!(load_startup_state(&k, &s, &r, &st, 999).is_err()); // not yet valid
        assert!(load_startup_state(&k, &s, &r, &st, 1_500).is_ok()); // advances HWM to 2
        let snap_v1 = make_snapshot(&key, 1, RevocationStatus::Good);
        let (_, s1, _, _) = write_fixture(dir.path(), &key, &root, &snap_v1);
        assert!(load_startup_state(&k, &s1, &r, &st, 1_500).is_err()); // rollback
        let snap_revoked = make_snapshot(&key, 3, RevocationStatus::Revoked);
        let (_, sr, _, _) = write_fixture(dir.path(), &key, &root, &snap_revoked);
        assert!(load_startup_state(&k, &sr, &r, &st, 1_500).is_err()); // revoked signer
        let snap_missing = make_snapshot(&other, 3, RevocationStatus::Good);
        let (_, sm, _, _) = write_fixture(dir.path(), &key, &root, &snap_missing);
        assert!(load_startup_state(&k, &sm, &r, &st, 1_500).is_err()); // absent signer
    }
}
