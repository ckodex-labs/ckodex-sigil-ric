//! Health monitoring, atomic Prometheus snapshot export, and startup trust validation.

use crate::proto::session_evidence_service_server::SessionEvidenceServiceServer;
use crate::server::ServerConfig;
use crate::service::SessionEvidence;
use sigil_core::signing::EcdsaP384Signer;
use sigil_session::{
    Freshness, KeyValidity, RevocationStatus, TrustSnapshot, spki_key_id_for_signer,
};
use std::fs::{self, File, OpenOptions};
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::watch;
use tonic_health::ServingStatus;
use tonic_health::server::HealthReporter;

pub(crate) async fn start_health_monitor(
    service: &SessionEvidence,
    config: &ServerConfig,
) -> (
    HealthReporter,
    tonic_health::pb::health_server::HealthServer<impl tonic_health::pb::health_server::Health>,
    tokio::task::JoinHandle<()>,
    watch::Sender<bool>,
) {
    let (health_reporter, health_service) = tonic_health::server::health_reporter();
    let reload_rx = service.subscribe_trust_reload();
    let initial_healthy = service.is_healthy_at(service.now_unix());
    set_health_status(&health_reporter, initial_healthy).await;
    let (stop_tx, stop_rx) = watch::channel(false);
    let monitor = tokio::spawn(monitor_health(
        health_reporter.clone(),
        service.clone(),
        config.health_poll_interval,
        reload_rx,
        stop_rx,
        initial_healthy,
    ));
    (health_reporter, health_service, monitor, stop_tx)
}

pub(crate) async fn set_health_status(reporter: &HealthReporter, serving: bool) {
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
    mut reload_rx: watch::Receiver<u64>,
    mut stop_rx: watch::Receiver<bool>,
    mut currently_serving: bool,
) {
    loop {
        let sleep_dur = if currently_serving {
            next_sleep_duration(&service, poll_interval)
        } else {
            poll_interval
        };
        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {},
            res = reload_rx.changed() => {
                if res.is_err() {
                    return;
                }
            }
            _ = stop_rx.changed() => return,
        }
        let healthy = service.is_healthy_at(service.now_unix());
        if healthy != currently_serving {
            set_health_status(&reporter, healthy).await;
            service.telemetry().record_health_change(
                service.now_unix(),
                healthy,
                service.mtls_enabled(),
            );
            currently_serving = healthy;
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

static METRICS_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Atomically write Prometheus metrics text for `service` to `target` when metrics are enabled.
///
/// # Errors
/// Returns [`std::io::Error`] if directory creation, write, sync, or rename fails.
pub fn write_prometheus_snapshot(target: &Path, service: &SessionEvidence) -> std::io::Result<()> {
    let Some(text) = service.render_prometheus() else {
        return Ok(());
    };
    write_prometheus_text(target, &text)
}

fn create_private_tmp(tmp: &Path) -> std::io::Result<File> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.mode(0o600);
    }
    opts.open(tmp)
}

#[cfg(unix)]
fn sync_parent_dir(dir: &Path) -> std::io::Result<()> {
    let handle = File::open(dir)?;
    match handle.sync_all() {
        Ok(()) => Ok(()),
        Err(err)
            if matches!(
                err.kind(),
                std::io::ErrorKind::InvalidInput | std::io::ErrorKind::Unsupported
            ) =>
        {
            Ok(())
        }
        Err(err) => Err(err),
    }
}

#[cfg(not(unix))]
fn sync_parent_dir(_dir: &Path) -> std::io::Result<()> {
    Ok(())
}

pub(crate) fn write_prometheus_text(target: &Path, text: &str) -> std::io::Result<()> {
    let parent = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let seq = METRICS_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".metrics.{}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = create_private_tmp(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, target)?;
        sync_parent_dir(parent)
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    write_res
}

/// Validate startup trust snapshot freshness, signer presence, revocation, and SPKI metadata.
///
/// # Errors
/// Returns an error string if the snapshot is not current or the signer key is invalid.
pub fn validate_startup_trust(
    signer: &EcdsaP384Signer,
    trust: &TrustSnapshot,
    now_unix: u64,
) -> Result<(), String> {
    let spki = spki_key_id_for_signer(signer).map_err(|e| e.to_string())?;
    validate_startup_trust_signer(signer, &spki, trust, now_unix)
}

/// Validate startup trust snapshot for any [`sigil_core::signing::ReceiptSigner`] with a known SPKI id.
///
/// # Errors
/// Returns an error string if the snapshot is not current or the signer key is invalid.
pub fn validate_startup_trust_signer(
    signer: &dyn sigil_core::signing::ReceiptSigner,
    spki: &str,
    trust: &TrustSnapshot,
    now_unix: u64,
) -> Result<(), String> {
    if trust.freshness(now_unix) != Freshness::Current {
        return Err(format!(
            "trust snapshot {} is not current",
            trust.snapshot_id
        ));
    }
    let key_id = signer.key_id();
    let trusted = trust.key(&key_id).ok_or_else(|| {
        format!(
            "signing key {key_id} absent from snapshot {}",
            trust.snapshot_id
        )
    })?;
    if trusted.revocation != RevocationStatus::Good
        || trusted.validity_at(now_unix) != KeyValidity::Valid
    {
        return Err(format!("signing key {key_id} is not good and valid"));
    }
    if trusted.spki_key_id != spki || trusted.algorithm != signer.algorithm() {
        return Err(format!("signing key {key_id} metadata mismatches snapshot"));
    }
    Ok(())
}
