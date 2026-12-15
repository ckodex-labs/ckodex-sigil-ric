//! `sigil-session-server`: serve session evidence on loopback or mTLS.
//!
//! The signing key is a PKCS#8 P-384 PEM file (plaintext or PBES2-encrypted
//! via `--signing-key-passphrase-file`) held by this process, outside the model
//! process. The trust snapshot is a DSSE-signed, versioned, expiring bundle
//! verified against `--trust-root` with a rollback high-water mark persisted
//! in `--state-dir`.

use anyhow::{Context as _, bail};
use clap::{Parser, ValueEnum};
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner};
use sigil_grpc::{
    ListenPolicy, MtlsConfig, PeerAuthzPolicy, ServerConfig, SessionEvidence, TelemetryConfig,
    TelemetryRecorder, serve_with_config, validate_listen_policy, validate_startup_trust_signer,
    write_prometheus_snapshot,
};
use sigil_session::{
    FileHighWaterMarkStore, HighWaterMarkStore as _, SignedTrustSnapshot, TrustRootPolicy,
    TrustSnapshot, spki_key_id_for_signer,
};
use std::fs::{self, File};
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::watch;
use zeroize::Zeroizing;

const MAX_KEY_PEM_BYTES: u64 = 256 * 1024;
const MAX_PASSPHRASE_BYTES: u64 = 4096;

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
enum CryptoBackend {
    PureRust,
    AwsLc,
}

#[derive(Parser)]
#[command(
    about = "Issue and verify SIGIL session receipts over gRPC (loopback plaintext or non-loopback mTLS + peer authz)"
)]
struct Args {
    #[arg(long, default_value = "127.0.0.1:50061")]
    listen: SocketAddr,
    #[arg(long)]
    signing_key: PathBuf,
    /// Optional passphrase file for an encrypted PKCS#8 PEM `--signing-key`.
    #[arg(long)]
    signing_key_passphrase_file: Option<PathBuf>,
    /// P-384 cryptographic backend (`pure-rust` default, or `aws-lc` when built with `aws-lc-p384`).
    #[arg(long, value_enum, default_value_t = CryptoBackend::PureRust)]
    crypto_backend: CryptoBackend,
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
    startup.service = startup
        .service
        .with_telemetry(Arc::new(TelemetryRecorder::with_stderr(telemetry_cfg)));
    if let Some(p) = metrics_path.as_deref() {
        write_prometheus_snapshot(p, &startup.service).context("writing metrics snapshot")?;
    }
    run_server(&args, listen_policy, metrics_path, startup).await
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

fn read_bounded_secret(
    path: &Path,
    max_bytes: u64,
    label: &str,
) -> anyhow::Result<Zeroizing<String>> {
    let file = File::open(path).with_context(|| format!("opening {label} {}", path.display()))?;
    let meta = file.metadata().with_context(|| format!("stat {label}"))?;
    if !meta.is_file() || meta.len() > max_bytes {
        bail!(
            "{label} {} must be a regular file <= {max_bytes} bytes",
            path.display()
        );
    }
    let mut buf = Zeroizing::new(Vec::new());
    file.take(max_bytes + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("reading {label}"))?;
    if buf.len() > usize::try_from(max_bytes).unwrap_or(usize::MAX) {
        bail!("{label} {} exceeds {max_bytes} bytes", path.display());
    }
    String::from_utf8(std::mem::take(&mut *buf))
        .map(Zeroizing::new)
        .with_context(|| format!("{label} {} is not valid UTF-8", path.display()))
}

fn read_passphrase_file(path: Option<&Path>) -> anyhow::Result<Option<Zeroizing<String>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let mut raw = read_bounded_secret(path, MAX_PASSPHRASE_BYTES, "passphrase file")?;
    while raw.ends_with(['\r', '\n']) {
        raw.pop();
    }
    if raw.is_empty() {
        bail!("passphrase file {} is empty", path.display());
    }
    Ok(Some(raw))
}

fn load_signer(
    signing_key_path: &Path,
    passphrase_file: Option<&Path>,
    backend: CryptoBackend,
) -> anyhow::Result<(Arc<dyn ReceiptSigner>, String)> {
    let pem = read_bounded_secret(signing_key_path, MAX_KEY_PEM_BYTES, "signing key")?;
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
    bail!("--crypto-backend aws-lc requires building sigil-grpc with `--features aws-lc-p384`")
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
    hwm.check_and_advance(trust.version)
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
