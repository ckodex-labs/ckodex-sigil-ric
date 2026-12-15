//! CLI argument parsing, security/telemetry config loading, and bounded secret file IO.

use anyhow::{Context as _, bail};
use clap::{Parser, ValueEnum};
use sigil_grpc::{
    AsyncTelemetryConfig, DEFAULT_TELEMETRY_QUEUE_CAPACITY, ListenPolicy,
    MAX_TELEMETRY_QUEUE_CAPACITY, MtlsConfig, PeerAuthzPolicy, SidecarTarget, TelemetryConfig,
};
use std::fs::{self, File};
use std::io::Read as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;
use zeroize::Zeroizing;

pub(crate) const MAX_KEY_PEM_BYTES: u64 = 256 * 1024;
pub(crate) const MAX_PASSPHRASE_BYTES: u64 = 4096;

#[derive(ValueEnum, Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CryptoBackend {
    PureRust,
    AwsLc,
    MlDsa65,
    MlDsa87,
}

#[derive(Parser)]
#[command(
    about = "Issue and verify SIGIL session receipts over gRPC (mTLS, Unix SO_PEERCRED, or loopback)"
)]
pub(crate) struct Args {
    #[arg(long, default_value = "127.0.0.1:50061")]
    pub(crate) listen: SocketAddr,
    /// Authenticated Unix Domain Socket path (`SO_PEERCRED`); mutually exclusive with TLS.
    #[cfg(unix)]
    #[arg(long)]
    pub(crate) listen_unix: Option<PathBuf>,
    /// Enforce sovereign profile (refuses plaintext TCP, classical signers, unencrypted keys).
    #[arg(long, default_value_t = false)]
    pub(crate) sovereign: bool,
    #[arg(long)]
    pub(crate) signing_key: PathBuf,
    /// Optional passphrase file for an encrypted PKCS#8 PEM `--signing-key`.
    #[arg(long)]
    pub(crate) signing_key_passphrase_file: Option<PathBuf>,
    /// Receipt signing backend (`pure-rust` P-384, `aws-lc` P-384, `ml-dsa-65`, or `ml-dsa-87`).
    #[arg(long, value_enum, default_value_t = CryptoBackend::PureRust)]
    pub(crate) crypto_backend: CryptoBackend,
    #[arg(long)]
    pub(crate) trust_snapshot: PathBuf,
    #[arg(long)]
    pub(crate) trust_root: PathBuf,
    #[arg(long)]
    pub(crate) state_dir: PathBuf,
    #[arg(long)]
    pub(crate) tls_cert: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_key: Option<PathBuf>,
    #[arg(long)]
    pub(crate) tls_client_ca: Option<PathBuf>,
    #[arg(long)]
    pub(crate) authz_policy: Option<PathBuf>,
    #[arg(long)]
    pub(crate) log_json: bool,
    #[arg(long, default_value_t = DEFAULT_TELEMETRY_QUEUE_CAPACITY)]
    pub(crate) telemetry_queue_capacity: usize,
    #[arg(long)]
    pub(crate) telemetry_socket: Option<PathBuf>,
    #[arg(long)]
    pub(crate) telemetry_socket_peer_uid: Option<u32>,
    #[arg(long)]
    pub(crate) metrics: bool,
    #[arg(long)]
    pub(crate) metrics_snapshot_path: Option<PathBuf>,
    #[arg(long, default_value_t = 0)]
    pub(crate) metrics_snapshot_interval_secs: u64,
    #[arg(long, default_value_t = 0)]
    pub(crate) trust_reload_interval_secs: u64,
}

pub(crate) type LoadedTelemetry = (
    TelemetryConfig,
    Option<PathBuf>,
    Option<AsyncTelemetryConfig>,
);

pub(crate) fn load_telemetry_config(args: &Args) -> anyhow::Result<LoadedTelemetry> {
    if args.metrics_snapshot_path.is_some() && !args.metrics {
        bail!("--metrics-snapshot-path requires --metrics");
    }
    if args.metrics_snapshot_interval_secs > 0
        && (!args.metrics || args.metrics_snapshot_path.is_none())
    {
        bail!("--metrics-snapshot-interval-secs requires --metrics and --metrics-snapshot-path");
    }
    if args.telemetry_socket.is_some() && !args.log_json {
        bail!("--telemetry-socket requires --log-json");
    }
    if args.telemetry_socket_peer_uid.is_some() && args.telemetry_socket.is_none() {
        bail!("--telemetry-socket-peer-uid requires --telemetry-socket");
    }
    if args.telemetry_queue_capacity == 0
        || args.telemetry_queue_capacity > MAX_TELEMETRY_QUEUE_CAPACITY
    {
        bail!("--telemetry-queue-capacity must be in 1..={MAX_TELEMETRY_QUEUE_CAPACITY}");
    }
    let target = resolve_sidecar_target(args)?;
    let async_cfg =
        (args.log_json || args.metrics_snapshot_interval_secs > 0).then(|| AsyncTelemetryConfig {
            queue_capacity: args.telemetry_queue_capacity,
            target,
            metrics_snapshot_path: args.metrics_snapshot_path.clone(),
            metrics_snapshot_interval: (args.metrics_snapshot_interval_secs > 0)
                .then(|| Duration::from_secs(args.metrics_snapshot_interval_secs)),
        });
    Ok((
        TelemetryConfig {
            json_logs: args.log_json,
            metrics_enabled: args.metrics,
        },
        args.metrics_snapshot_path.clone(),
        async_cfg,
    ))
}

fn resolve_sidecar_target(args: &Args) -> anyhow::Result<SidecarTarget> {
    let Some(path) = args.telemetry_socket.clone() else {
        return Ok(SidecarTarget::Stderr);
    };
    #[cfg(unix)]
    {
        Ok(SidecarTarget::UnixSocket {
            path,
            expected_peer_uid: args.telemetry_socket_peer_uid,
        })
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        bail!("--telemetry-socket is only supported on Unix platforms")
    }
}

pub(crate) fn load_security_config(
    args: &Args,
) -> anyhow::Result<(ListenPolicy, Option<PeerAuthzPolicy>)> {
    #[cfg(unix)]
    if args.listen_unix.is_some() {
        if args.tls_cert.is_some() || args.tls_key.is_some() || args.tls_client_ca.is_some() {
            bail!("--listen-unix cannot be combined with --tls-cert/--tls-key/--tls-client-ca");
        }
        let authz_path = args
            .authz_policy
            .as_ref()
            .context("--authz-policy is required when --listen-unix is enabled")?;
        enforce_sovereign_cli_policy(args, true)?;
        let authz_bytes = fs::read(authz_path).context("reading --authz-policy")?;
        let authz = PeerAuthzPolicy::from_json(&authz_bytes).context("parsing --authz-policy")?;
        return Ok((ListenPolicy::UnixPeerCred, Some(authz)));
    }
    match (&args.tls_cert, &args.tls_key, &args.tls_client_ca) {
        (None, None, None) => {
            if args.authz_policy.is_some() {
                bail!("--authz-policy requires --tls-cert, --tls-key, and --tls-client-ca");
            }
            enforce_sovereign_cli_policy(args, false)?;
            Ok((ListenPolicy::LoopbackPlaintext, None))
        }
        (Some(cert), Some(key), Some(ca)) => {
            let authz_path = args.authz_policy.as_ref().context(
                "--authz-policy is required when mTLS (--tls-cert/--tls-key/--tls-client-ca) is enabled",
            )?;
            enforce_sovereign_cli_policy(args, true)?;
            let mtls = MtlsConfig::new(
                fs::read(cert).context("reading --tls-cert")?,
                fs::read(key).context("reading --tls-key")?,
                fs::read(ca).context("reading --tls-client-ca")?,
            );
            let authz_bytes = fs::read(authz_path).context("reading --authz-policy")?;
            let authz =
                PeerAuthzPolicy::from_json(&authz_bytes).context("parsing --authz-policy")?;
            Ok((ListenPolicy::MutualTls(mtls), Some(authz)))
        }
        _ => bail!("--tls-cert, --tls-key, and --tls-client-ca must all be provided together"),
    }
}

fn enforce_sovereign_cli_policy(args: &Args, authenticated_transport: bool) -> anyhow::Result<()> {
    if !args.sovereign {
        return Ok(());
    }
    if !authenticated_transport {
        bail!("--sovereign refuses LoopbackPlaintext; configure mTLS or --listen-unix");
    }
    if !matches!(
        args.crypto_backend,
        CryptoBackend::MlDsa65 | CryptoBackend::MlDsa87
    ) {
        bail!("--sovereign requires `--crypto-backend ml-dsa-65` or `ml-dsa-87`");
    }
    if args.signing_key_passphrase_file.is_none() {
        bail!("--sovereign requires an encrypted signing key via --signing-key-passphrase-file");
    }
    Ok(())
}

pub(crate) fn read_bounded_secret(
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

pub(crate) fn read_passphrase_file(
    path: Option<&Path>,
) -> anyhow::Result<Option<Zeroizing<String>>> {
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
