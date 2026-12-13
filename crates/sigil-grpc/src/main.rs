//! `sigil-session-server`: serve session evidence on loopback or mTLS.
//!
//! The signing key is an unencrypted PKCS#8 P-384 PEM file held by this
//! process, outside the model process. The trust snapshot is a DSSE-signed,
//! versioned, expiring bundle verified against `--trust-root` with a rollback
//! high-water mark persisted in `--state-dir`.

use anyhow::{Context as _, bail};
use clap::Parser;
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner as _};
use sigil_grpc::{
    ListenPolicy, MtlsConfig, PeerAuthzPolicy, ServerConfig, SessionEvidence, TelemetryConfig,
    TelemetryRecorder, serve_with_config, validate_listen_policy, validate_startup_trust,
    write_prometheus_snapshot,
};
use sigil_session::{FileHighWaterMarkStore, SignedTrustSnapshot, TrustRootPolicy};
use std::fs;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Parser)]
#[command(about = "Issue and verify SIGIL session receipts over gRPC (loopback only)")]
struct Args {
    #[arg(long, default_value = "127.0.0.1:50061")]
    listen: SocketAddr,
    #[arg(long)]
    signing_key: PathBuf,
    #[arg(long)]
    trust_snapshot: PathBuf,
    #[arg(long)]
    trust_root: PathBuf,
    #[arg(long)]
    state_dir: PathBuf,
    #[arg(long)]
    tls_cert: Option<PathBuf>,
    #[arg(long)]
    tls_key: Option<PathBuf>,
    #[arg(long)]
    tls_client_ca: Option<PathBuf>,
    #[arg(long)]
    authz_policy: Option<PathBuf>,
    #[arg(long)]
    log_json: bool,
    #[arg(long)]
    metrics: bool,
    #[arg(long)]
    metrics_snapshot_path: Option<PathBuf>,
    #[arg(long, default_value_t = 0)]
    trust_reload_interval_secs: u64,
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
    let (listen_policy, authz_policy) = load_security_config(&args)?;
    let (telemetry_cfg, metrics_path) = load_telemetry_config(&args)?;
    validate_listen_policy(args.listen, &listen_policy)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut startup = load_startup_state(
        &args.signing_key,
        &args.trust_snapshot,
        &args.trust_root,
        &args.state_dir,
        now_unix,
    )?;
    if let Some(policy) = authz_policy {
        startup.service = startup.service.with_authz_policy(policy);
    }
    startup.service = startup
        .service
        .with_telemetry(Arc::new(TelemetryRecorder::with_stderr(telemetry_cfg)));
    if let Some(p) = metrics_path.as_deref() {
        write_prometheus_snapshot(p, &startup.service).context("writing metrics snapshot")?;
    }
    run_server(&args, listen_policy, metrics_path, startup).await
}

struct ReloadTarget {
    service: SessionEvidence,
    signer_key_id: String,
    trust_snapshot: PathBuf,
    trust_root: PathBuf,
    state_dir: PathBuf,
    metrics_path: Option<PathBuf>,
}

async fn run_server(
    args: &Args,
    listen_policy: ListenPolicy,
    metrics_path: Option<PathBuf>,
    startup: StartupState,
) -> anyhow::Result<()> {
    let listener = TcpListener::bind(args.listen)
        .await
        .context("binding listener")?;
    eprintln!(
        "sigil-session-server listening on {} (key_id {}, trust snapshot {} v{}, mtls={})",
        listener.local_addr()?,
        startup.signer_key_id,
        startup.snapshot_id,
        startup.snapshot_version,
        matches!(listen_policy, ListenPolicy::MutualTls(_)),
    );
    let (stop_tx, stop_rx) = watch::channel(false);
    let target = ReloadTarget {
        service: startup.service.clone(),
        signer_key_id: startup.signer_key_id,
        trust_snapshot: args.trust_snapshot.clone(),
        trust_root: args.trust_root.clone(),
        state_dir: args.state_dir.clone(),
        metrics_path: metrics_path.clone(),
    };
    let reload_handle = tokio::spawn(reload_loop(
        target,
        args.trust_reload_interval_secs,
        stop_rx,
    ));
    let server_config = ServerConfig {
        listen_policy,
        ..ServerConfig::default()
    };
    let result = serve_with_config(
        listener,
        startup.service.clone(),
        server_config,
        shutdown_signal(),
    )
    .await;
    let _ = stop_tx.send(true);
    let _ = reload_handle.await;
    if let Some(p) = metrics_path.as_deref() {
        write_prometheus_snapshot(p, &startup.service).context("writing metrics snapshot")?;
    }
    result?;
    Ok(())
}

fn load_telemetry_config(args: &Args) -> anyhow::Result<(TelemetryConfig, Option<PathBuf>)> {
    if args.metrics_snapshot_path.is_some() && !args.metrics {
        bail!("--metrics-snapshot-path requires --metrics");
    }
    Ok((
        TelemetryConfig {
            json_logs: args.log_json,
            metrics_enabled: args.metrics,
        },
        args.metrics_snapshot_path.clone(),
    ))
}

fn load_security_config(args: &Args) -> anyhow::Result<(ListenPolicy, Option<PeerAuthzPolicy>)> {
    match (&args.tls_cert, &args.tls_key, &args.tls_client_ca) {
        (None, None, None) => {
            if args.authz_policy.is_some() {
                bail!("--authz-policy requires --tls-cert, --tls-key, and --tls-client-ca");
            }
            Ok((ListenPolicy::LoopbackPlaintext, None))
        }
        (Some(cert), Some(key), Some(ca)) => {
            let authz_path = args.authz_policy.as_ref().context(
                "--authz-policy is required when mTLS (--tls-cert/--tls-key/--tls-client-ca) is enabled",
            )?;
            let mtls = MtlsConfig {
                server_cert_pem: fs::read(cert).context("reading --tls-cert")?,
                server_key_pem: fs::read(key).context("reading --tls-key")?,
                client_ca_pem: fs::read(ca).context("reading --tls-client-ca")?,
            };
            let authz_bytes = fs::read(authz_path).context("reading --authz-policy")?;
            let authz =
                PeerAuthzPolicy::from_json(&authz_bytes).context("parsing --authz-policy")?;
            Ok((ListenPolicy::MutualTls(mtls), Some(authz)))
        }
        _ => bail!("--tls-cert, --tls-key, and --tls-client-ca must all be provided together"),
    }
}

fn load_startup_state(
    signing_key_path: &Path,
    trust_snapshot_path: &Path,
    trust_root_path: &Path,
    state_dir: &Path,
    now_unix: u64,
) -> anyhow::Result<StartupState> {
    let pem = fs::read_to_string(signing_key_path).context("reading signing key")?;
    let signer = EcdsaP384Signer::from_pkcs8_pem(&pem)
        .context("signing key is not an unencrypted PKCS#8 P-384 key")?;
    let policy = TrustRootPolicy::from_json(
        &fs::read(trust_root_path).context("reading trust root policy")?,
    )
    .context("checking trust root policy")?;
    let signed_snap = SignedTrustSnapshot::from_json(
        &fs::read(trust_snapshot_path).context("reading signed trust snapshot")?,
    )
    .context("parsing signed trust snapshot")?;
    let hwm = FileHighWaterMarkStore::new(state_dir.join("trust_snapshot_hwm.json"));
    let trust = signed_snap
        .verify_with_hwm(&policy, &hwm)
        .context("verifying signed trust snapshot")?;
    validate_startup_trust(&signer, &trust, now_unix).map_err(|e| anyhow::anyhow!(e))?;
    let (signer_key_id, snapshot_id, snapshot_version) =
        (signer.key_id(), trust.snapshot_id.clone(), trust.version);
    let service = SessionEvidence::from_p384(Arc::new(signer), Arc::new(trust))
        .context("deriving signing key SPKI id")?;
    Ok(StartupState {
        service,
        signer_key_id,
        snapshot_id,
        snapshot_version,
    })
}

async fn reload_loop(target: ReloadTarget, interval_secs: u64, mut stop_rx: watch::Receiver<bool>) {
    #[cfg(unix)]
    let mut sighup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    let mut ticker = (interval_secs > 0).then(|| {
        let mut t = tokio::time::interval(Duration::from_secs(interval_secs));
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        t
    });
    if let Some(t) = ticker.as_mut() {
        t.tick().await;
    }
    loop {
        tokio::select! {
            _ = wait_sighup(&mut sighup) => {}
            _ = async { match ticker.as_mut() { Some(t) => { t.tick().await; }, None => std::future::pending::<()>().await } } => {}
            _ = stop_rx.changed() => return,
        }
        reload_trust_from_disk(&target);
    }
}

#[cfg(unix)]
async fn wait_sighup(sig: &mut Option<tokio::signal::unix::Signal>) {
    if let Some(s) = sig.as_mut()
        && s.recv().await.is_some()
    {
        return;
    }
    std::future::pending::<()>().await;
}

#[cfg(not(unix))]
async fn wait_sighup(_sig: &mut Option<()>) {
    std::future::pending::<()>().await;
}

fn reload_trust_from_disk(target: &ReloadTarget) {
    let (started, now_unix) = (Instant::now(), target.service.now_unix());
    let loaded = (|| -> Result<(SignedTrustSnapshot, TrustRootPolicy), &'static str> {
        let root_bytes = fs::read(&target.trust_root).map_err(|_| "root_io")?;
        let policy = TrustRootPolicy::from_json(&root_bytes).map_err(|_| "invalid_policy")?;
        let snap_bytes = fs::read(&target.trust_snapshot).map_err(|_| "snapshot_io")?;
        let signed = SignedTrustSnapshot::from_json(&snap_bytes).map_err(|_| "malformed")?;
        Ok((signed, policy))
    })();
    match loaded {
        Ok((signed, policy)) => {
            let mut hwm =
                FileHighWaterMarkStore::new(target.state_dir.join("trust_snapshot_hwm.json"));
            let _ = target
                .service
                .reload_trust_snapshot(&signed, &policy, &mut hwm, now_unix);
        }
        Err(kind) => {
            let elapsed = u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX);
            target.service.telemetry().record_trust_reload(
                now_unix,
                elapsed,
                &target.signer_key_id,
                Err(kind),
            );
        }
    }
    if let Some(p) = target.metrics_path.as_deref() {
        let _ = write_prometheus_snapshot(p, &target.service);
    }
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
    tokio::select! { () = ctrl_c => {}, () = terminate => {} }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sigil_grpc::MemoryEventSink;
    use sigil_session::{RevocationStatus, TrustSnapshot, TrustedKey, spki_key_id_for_signer};
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir(PathBuf);
    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn temp_dir() -> TestDir {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sigil-main-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("dir");
        TestDir(dir)
    }

    fn signer(seed: u8) -> EcdsaP384Signer {
        EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("scalar")
    }

    fn write_fixture(
        dir: &Path,
        signing: &EcdsaP384Signer,
        snap_key: &EcdsaP384Signer,
        root: &EcdsaP384Signer,
        version: u64,
        rev: RevocationStatus,
    ) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
        let (k, r, s, st) = (
            dir.join("signing.pem"),
            dir.join("trust_root.json"),
            dir.join("snap.json"),
            dir.join("state"),
        );
        fs::write(&k, signing.to_pkcs8_pem().expect("pem")).expect("key");
        let policy = TrustRootPolicy {
            threshold: 1,
            root_keys: vec![sigil_session::RootTrustKey {
                key_id: root.key_id(),
                algorithm: root.algorithm(),
                public_key: root.public_key_pem().expect("pem"),
            }],
        };
        fs::write(&r, serde_json::to_vec(&policy).expect("policy")).expect("root");
        let snap = TrustSnapshot {
            snapshot_id: "snap-main".into(),
            version,
            issued_at_unix: 1_000,
            expires_unix: 5_000,
            max_age_secs: 3_600,
            keys: vec![TrustedKey {
                key_id: snap_key.key_id(),
                spki_key_id: spki_key_id_for_signer(snap_key).expect("spki"),
                algorithm: snap_key.algorithm(),
                public_key: snap_key.public_key_pem().expect("pem"),
                revocation: rev,
                valid_from_unix: 900,
                valid_until_unix: Some(5_000),
                revoked_at_unix: None,
            }],
        };
        fs::write(
            &s,
            SignedTrustSnapshot::sign(&snap, &[root])
                .expect("sign")
                .to_json()
                .expect("json"),
        )
        .expect("snap");
        (k, s, r, st)
    }

    #[test]
    fn startup_succeeds_and_refuses_invalid_or_rollback() {
        let dir = temp_dir();
        let (key, other, root) = (signer(7), signer(8), signer(99));
        let (k, s2, r, st) = write_fixture(&dir.0, &key, &key, &root, 2, RevocationStatus::Good);
        assert!(load_startup_state(&k, &s2, &r, &st, 5_001).is_err());
        assert!(load_startup_state(&k, &s2, &r, &st, 999).is_err());
        assert!(load_startup_state(&k, &s2, &r, &st, 1_500).is_ok());
        for (snap_k, v, rev) in [
            (&key, 1, RevocationStatus::Good),
            (&key, 3, RevocationStatus::Revoked),
            (&other, 3, RevocationStatus::Good),
        ] {
            let (_, s, _, _) = write_fixture(&dir.0, &key, snap_k, &root, v, rev);
            assert!(load_startup_state(&k, &s, &r, &st, 1_500).is_err());
        }
    }

    #[test]
    fn security_and_telemetry_config_validation() {
        let dir = temp_dir();
        let mut args = Args {
            listen: "127.0.0.1:50061".parse().expect("addr"),
            signing_key: dir.0.join("k.pem"),
            trust_snapshot: dir.0.join("s.json"),
            trust_root: dir.0.join("r.json"),
            state_dir: dir.0.join("st"),
            tls_cert: None,
            tls_key: None,
            tls_client_ca: None,
            authz_policy: None,
            log_json: false,
            metrics: false,
            metrics_snapshot_path: None,
            trust_reload_interval_secs: 0,
        };
        assert!(matches!(
            load_security_config(&args).expect("loopback"),
            (ListenPolicy::LoopbackPlaintext, None)
        ));
        assert_eq!(
            load_telemetry_config(&args).expect("off"),
            (TelemetryConfig::default(), None)
        );
        args.metrics_snapshot_path = Some(dir.0.join("m.prom"));
        assert!(load_telemetry_config(&args).is_err());
        (args.metrics, args.log_json) = (true, true);
        assert!(load_telemetry_config(&args).is_ok());
        args.authz_policy = Some(dir.0.join("authz.json"));
        assert!(load_security_config(&args).is_err());
        (args.authz_policy, args.tls_cert) = (None, Some(dir.0.join("cert.pem")));
        assert!(load_security_config(&args).is_err());
        (args.tls_key, args.tls_client_ca) =
            (Some(dir.0.join("key.pem")), Some(dir.0.join("ca.pem")));
        assert!(load_security_config(&args).is_err());
        for f in ["cert.pem", "key.pem", "ca.pem"] {
            fs::write(dir.0.join(f), f.as_bytes()).expect("pem");
        }
        let authz_path = dir.0.join("authz.json");
        fs::write(&authz_path, br#"{"peers":{"spiffe://sigil.local/gw":{"can_issue":true,"can_verify":true,"tenants":["tenant-a"]}}}"#).expect("authz");
        args.authz_policy = Some(authz_path);
        let (policy, authz) = load_security_config(&args).expect("mtls");
        assert!(matches!(policy, ListenPolicy::MutualTls(_)) && authz.is_some());
        let non_loopback: SocketAddr = "0.0.0.0:50061".parse().expect("addr");
        assert!(
            validate_listen_policy(non_loopback, &policy).is_ok()
                && validate_listen_policy(non_loopback, &ListenPolicy::LoopbackPlaintext).is_err()
        );
    }

    #[test]
    fn cli_flags_parse() {
        let argv = "sigil-session-server --signing-key k.pem --trust-snapshot s.json --trust-root r.json --state-dir st --log-json --metrics --metrics-snapshot-path m.prom --trust-reload-interval-secs 30";
        let parsed = Args::try_parse_from(argv.split_whitespace()).expect("cli parse");
        assert_eq!(
            (
                parsed.trust_reload_interval_secs,
                parsed.log_json,
                parsed.metrics
            ),
            (30, true, true)
        );
        assert_eq!(parsed.metrics_snapshot_path, Some(PathBuf::from("m.prom")));
    }

    #[test]
    fn disk_reload_updates_snapshot_and_keeps_active_on_error() {
        let dir = temp_dir();
        let (key, root) = (signer(7), signer(99));
        let (k, s2, r, st) = write_fixture(&dir.0, &key, &key, &root, 2, RevocationStatus::Good);
        let startup = load_startup_state(&k, &s2, &r, &st, 1_500).expect("startup");
        let sink = Arc::new(MemoryEventSink::new());
        let cfg = TelemetryConfig {
            json_logs: true,
            metrics_enabled: true,
        };
        let service = startup
            .service
            .with_clock(Arc::new(|| 1_500))
            .with_telemetry(Arc::new(TelemetryRecorder::new(cfg, sink.clone())));
        let metrics_file = dir.0.join("prom/metrics.prom");
        let (_, s3, _, _) = write_fixture(&dir.0, &key, &key, &root, 3, RevocationStatus::Good);
        let mut target = ReloadTarget {
            service: service.clone(),
            signer_key_id: startup.signer_key_id,
            trust_snapshot: s3.clone(),
            trust_root: r,
            state_dir: st,
            metrics_path: Some(metrics_file.clone()),
        };
        reload_trust_from_disk(&target);
        assert_eq!(service.trust_snapshot().version, 3);
        assert!(
            fs::read_to_string(&metrics_file)
                .expect("prom")
                .contains("sigil_grpc_trust_reload_total{outcome=\"ok\"} 1")
        );
        fs::write(&s3, b"{not json").expect("corrupt");
        target.trust_snapshot = s3;
        reload_trust_from_disk(&target);
        assert_eq!(service.trust_snapshot().version, 3);
        let m = service.metrics_snapshot().expect("metrics");
        assert_eq!(
            (
                m.trust_reload_ok_total,
                m.trust_reload_error_total,
                sink.lines().len()
            ),
            (1, 1, 2)
        );
    }
}
