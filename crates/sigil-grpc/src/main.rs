//! `sigil-session-server`: serve session evidence on loopback or mTLS.
//!
//! The signing key is a PKCS#8 P-384 PEM file (plaintext or PBES2-encrypted
//! via `--signing-key-passphrase-file`) held by this process, outside the model
//! process. The trust snapshot is a DSSE-signed, versioned, expiring bundle
//! verified against `--trust-root` with a rollback high-water mark persisted
//! in `--state-dir`.

mod cli_config;

use anyhow::Context as _;
use clap::Parser as _;
use cli_config::{
    Args, CryptoBackend, load_security_config, load_telemetry_config, read_bounded_secret,
    read_passphrase_file,
};
use sigil_core::signing::{EcdsaP384Signer, MlDsa65Signer, MlDsa87Signer, ReceiptSigner};
use sigil_grpc::{
    AsyncTelemetryHandle, ListenPolicy, ServerConfig, SessionEvidence, TelemetryRecorder,
    serve_with_config, validate_listen_policy, validate_startup_trust_signer,
    write_prometheus_snapshot,
};
use sigil_session::{
    FileHighWaterMarkStore, HighWaterMarkStore as _, SignedTrustSnapshot, TrustRootPolicy,
    TrustSnapshot, spki_key_id_for_ml_dsa65_signer, spki_key_id_for_ml_dsa87_signer,
    spki_key_id_for_signer,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;

#[derive(Clone)]
struct StartupState {
    service: SessionEvidence,
    signer_key_id: String,
    snapshot_id: String,
    snapshot_version: u64,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    sigil_grpc::mem_hardening::harden_process_memory().map_err(|err| anyhow::anyhow!("{err}"))?;
    let args = Args::parse();
    let (listen_policy, authz_policy) = load_security_config(&args)?;
    let (telemetry_cfg, metrics_path, async_cfg) = load_telemetry_config(&args)?;
    validate_listen_policy(args.listen, &listen_policy)?;
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut startup = load_startup_state(
        &args.signing_key,
        args.signing_key_passphrase_file.as_deref(),
        args.crypto_backend,
        &args.trust_snapshot,
        &args.trust_root,
        &args.state_dir,
        now_unix,
    )?;
    if let Some(policy) = authz_policy {
        startup.service = startup.service.with_authz_policy(policy);
    }
    let (recorder, telemetry_handle) = match async_cfg {
        Some(acfg) => {
            let (rec, handle) = TelemetryRecorder::with_async_sidecar(telemetry_cfg, acfg)
                .context("spawning telemetry sidecar worker")?;
            (rec, Some(handle))
        }
        None => (TelemetryRecorder::with_stderr(telemetry_cfg), None),
    };
    startup.service = startup.service.with_telemetry(Arc::new(recorder));
    if let Some(p) = metrics_path.as_deref() {
        write_prometheus_snapshot(p, &startup.service).context("writing metrics snapshot")?;
    }
    run_server(
        &args,
        listen_policy,
        metrics_path,
        telemetry_handle,
        startup,
    )
    .await
}

#[derive(Clone)]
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
    telemetry_handle: Option<AsyncTelemetryHandle>,
    startup: StartupState,
) -> anyhow::Result<()> {
    let (stop_tx, stop_rx) = watch::channel(false);
    let reload_handle = spawn_reload_task(args, &startup, stop_rx);
    let server_config = ServerConfig {
        listen_policy: listen_policy.clone(),
        ..ServerConfig::default()
    };
    let result = serve_transport(args, &listen_policy, startup.clone(), server_config).await;
    let _ = stop_tx.send(true);
    let _ = reload_handle.await;
    if let Some(mut handle) = telemetry_handle {
        handle.shutdown();
    }
    if let Some(p) = metrics_path.as_deref() {
        write_prometheus_snapshot(p, &startup.service).context("writing metrics snapshot")?;
    }
    result
}

fn spawn_reload_task(
    args: &Args,
    startup: &StartupState,
    stop_rx: watch::Receiver<bool>,
) -> tokio::task::JoinHandle<()> {
    let target = ReloadTarget {
        service: startup.service.clone(),
        signer_key_id: startup.signer_key_id.clone(),
        trust_snapshot: args.trust_snapshot.clone(),
        trust_root: args.trust_root.clone(),
        state_dir: args.state_dir.clone(),
        metrics_path: args.metrics_snapshot_path.clone(),
    };
    tokio::spawn(reload_loop(
        target,
        args.trust_reload_interval_secs,
        stop_rx,
    ))
}

async fn serve_transport(
    args: &Args,
    listen_policy: &ListenPolicy,
    startup: StartupState,
    server_config: ServerConfig,
) -> anyhow::Result<()> {
    #[cfg(unix)]
    if let Some(unix_path) = args.listen_unix.as_deref() {
        use std::os::unix::fs::PermissionsExt as _;
        let _ = fs::remove_file(unix_path);
        let listener = tokio::net::UnixListener::bind(unix_path).context("binding unix socket")?;
        fs::set_permissions(unix_path, fs::Permissions::from_mode(0o600))
            .context("setting unix socket permissions")?;
        eprintln!(
            "sigil-session-server listening on unix:{} (key_id {}, trust snapshot {} v{})",
            unix_path.display(),
            startup.signer_key_id,
            startup.snapshot_id,
            startup.snapshot_version,
        );
        return Ok(sigil_grpc::serve_unix_with_config(
            listener,
            startup.service,
            server_config,
            shutdown_signal(),
        )
        .await?);
    }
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
    Ok(serve_with_config(listener, startup.service, server_config, shutdown_signal()).await?)
}

fn load_signer(
    signing_key_path: &Path,
    passphrase_file: Option<&Path>,
    backend: CryptoBackend,
) -> anyhow::Result<(Arc<dyn ReceiptSigner>, String)> {
    let pem = read_bounded_secret(
        signing_key_path,
        cli_config::MAX_KEY_PEM_BYTES,
        "signing key",
    )?;
    let pass = read_passphrase_file(passphrase_file)?;
    let pass_ref = pass.as_deref().map(String::as_str);
    match backend {
        CryptoBackend::PureRust => {
            let signer = EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&pem, pass_ref)
                .context("signing key failed PKCS#8 P-384 loading (check key format or --signing-key-passphrase-file)")?;
            let spki = spki_key_id_for_signer(&signer).context("deriving signing key SPKI id")?;
            Ok((Arc::new(signer), spki))
        }
        CryptoBackend::AwsLc => load_aws_lc_signer(&pem, pass_ref),
        CryptoBackend::MlDsa65 => {
            let signer = MlDsa65Signer::from_pkcs8_pem_with_passphrase(&pem, pass_ref)
                .context("signing key failed PKCS#8 ML-DSA-65 loading (check key format or --signing-key-passphrase-file)")?;
            let spki = spki_key_id_for_ml_dsa65_signer(&signer)
                .context("deriving ML-DSA-65 signing key SPKI id")?;
            Ok((Arc::new(signer), spki))
        }
        CryptoBackend::MlDsa87 => {
            let signer = MlDsa87Signer::from_pkcs8_pem_with_passphrase(&pem, pass_ref)
                .context("signing key failed PKCS#8 ML-DSA-87 loading (check key format or --signing-key-passphrase-file)")?;
            let spki = spki_key_id_for_ml_dsa87_signer(&signer)
                .context("deriving ML-DSA-87 signing key SPKI id")?;
            Ok((Arc::new(signer), spki))
        }
    }
}

#[cfg(feature = "aws-lc-p384")]
fn load_aws_lc_signer(
    pem: &str,
    pass: Option<&str>,
) -> anyhow::Result<(Arc<dyn ReceiptSigner>, String)> {
    let signer = sigil_core::AwsLcP384Signer::from_pkcs8_pem_with_passphrase(pem, pass)
        .context("signing key failed aws-lc PKCS#8 P-384 loading")?;
    let spki = sigil_session::spki_key_id_for_aws_lc_signer(&signer)
        .context("deriving aws-lc signing key SPKI id")?;
    Ok((Arc::new(signer), spki))
}

#[cfg(not(feature = "aws-lc-p384"))]
fn load_aws_lc_signer(
    _pem: &str,
    _pass: Option<&str>,
) -> anyhow::Result<(Arc<dyn ReceiptSigner>, String)> {
    anyhow::bail!(
        "--crypto-backend aws-lc requires building sigil-grpc with `--features aws-lc-p384`"
    )
}

fn load_startup_state(
    signing_key_path: &Path,
    passphrase_file: Option<&Path>,
    backend: CryptoBackend,
    trust_snapshot_path: &Path,
    trust_root_path: &Path,
    state_dir: &Path,
    now_unix: u64,
) -> anyhow::Result<StartupState> {
    let (signer, spki_key_id) = load_signer(signing_key_path, passphrase_file, backend)?;
    let policy = TrustRootPolicy::from_json(
        &fs::read(trust_root_path).context("reading trust root policy")?,
    )
    .context("checking trust root policy")?;
    let signed_snap = SignedTrustSnapshot::from_json(
        &fs::read(trust_snapshot_path).context("reading signed trust snapshot")?,
    )
    .context("parsing signed trust snapshot")?;
    let trust: TrustSnapshot = signed_snap
        .verify(&policy)
        .context("verifying signed trust snapshot")?;
    validate_startup_trust_signer(signer.as_ref(), &spki_key_id, &trust, now_unix)
        .map_err(|e| anyhow::anyhow!(e))?;
    let hwm = FileHighWaterMarkStore::new(state_dir.join("trust_snapshot_hwm.json"));
    let commitment = signed_snap
        .commitment(&policy, &trust)
        .context("computing trust snapshot commitment")?;
    hwm.check_and_advance_committed(&commitment)
        .context("advancing trust snapshot high-water mark")?;
    let (signer_key_id, snapshot_id, snapshot_version) =
        (signer.key_id(), trust.snapshot_id.clone(), trust.version);
    let service = SessionEvidence::new(signer, spki_key_id, Arc::new(trust));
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
        let cloned = target.clone();
        let _ = tokio::task::spawn_blocking(move || reload_trust_from_disk(&cloned)).await;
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
mod main_tests;
