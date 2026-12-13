use super::args::{
    SessionReceiptVerificationOutcome, TrustVerifyCommand, TrustVerifyOutcome,
    VerifySessionReceiptCommand,
};
use super::ops::{looks_like_signed_snapshot, unix_now_secs};
use crate::cli::helpers::{MAX_INPUT_BYTES, MAX_POLICY_BYTES, read_bounded_to_string};
use anyhow::{Context, Result, anyhow};
use sigil_session::{
    Disposition, ExpectedBinding, FileHighWaterMarkStore, Freshness, HighWaterMarkStore, Rejection,
    RejectionDetail, SignedSessionReceipt, SignedTrustSnapshot, TrustError, TrustRootPolicy,
    TrustSnapshot, VerificationReport, verify_session_receipt,
};
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub fn trust_verify_command(cmd: &TrustVerifyCommand) -> Result<TrustVerifyOutcome> {
    let snap_raw = read_bounded_to_string(&cmd.file, MAX_INPUT_BYTES, "signed trust snapshot")?;
    let root_raw = read_bounded_to_string(&cmd.trust_root, MAX_POLICY_BYTES, "trust root policy")?;
    let signed = SignedTrustSnapshot::from_json(snap_raw.as_bytes())?;
    let policy = TrustRootPolicy::from_json(root_raw.as_bytes())?;
    let now_unix = cmd.now_unix.unwrap_or_else(unix_now_secs);
    let sigs_count = signed.signatures.len();
    let verified = match cmd.hwm_file.as_ref() {
        Some(path) => signed.verify_with_hwm(&policy, &FileHighWaterMarkStore::new(path)),
        None => signed.verify(&policy),
    };
    let hwm_version = match cmd.hwm_file.as_ref() {
        Some(path) => FileHighWaterMarkStore::new(path).current()?,
        None => None,
    };
    Ok(build_trust_verify_outcome(
        verified,
        policy.threshold,
        sigs_count,
        hwm_version,
        now_unix,
    ))
}

fn build_trust_verify_outcome(
    verified: Result<TrustSnapshot, TrustError>,
    threshold: usize,
    signatures_count: usize,
    hwm_version: Option<u64>,
    now_unix: u64,
) -> TrustVerifyOutcome {
    match verified {
        Ok(snapshot) => {
            let freshness = snapshot.freshness(now_unix);
            let valid = freshness == Freshness::Current;
            let error = (!valid).then(|| {
                format!(
                    "trust snapshot `{}` freshness is {} at unix {}",
                    snapshot.snapshot_id,
                    freshness_str(freshness),
                    now_unix
                )
            });
            TrustVerifyOutcome {
                valid,
                snapshot_id: Some(snapshot.snapshot_id),
                version: Some(snapshot.version),
                threshold,
                signatures_count,
                freshness: Some(freshness_str(freshness)),
                hwm_version,
                error,
            }
        }
        Err(err) => TrustVerifyOutcome {
            valid: false,
            snapshot_id: None,
            version: None,
            threshold,
            signatures_count,
            freshness: None,
            hwm_version,
            error: Some(err.to_string()),
        },
    }
}

pub fn verify_session_receipt_command(
    cmd: &VerifySessionReceiptCommand,
) -> Result<SessionReceiptVerificationOutcome> {
    let receipt = load_session_receipt(&cmd.receipt)?;
    let artifact = read_bounded_bytes(&cmd.artifact, MAX_INPUT_BYTES, "artifact")?;
    let (snapshot, rollback_detected) = load_snapshot_for_session_verify(
        &cmd.trust_snapshot,
        cmd.trust_root.as_deref(),
        cmd.hwm_file.as_deref(),
    )?;
    let binding = ExpectedBinding {
        tenant_id: cmd.tenant.clone(),
        session_id: cmd.session.clone(),
        turn_id: cmd.turn.clone(),
        attempt_id: cmd.attempt.clone(),
    };
    let now_unix = cmd.now_unix.unwrap_or_else(unix_now_secs);
    let report = verify_session_receipt(&receipt, &artifact, &binding, &snapshot, now_unix);
    Ok(session_outcome_from_report(report, rollback_detected))
}

fn session_outcome_from_report(
    report: VerificationReport,
    rollback_detected: bool,
) -> SessionReceiptVerificationOutcome {
    let mut reasons: Vec<RejectionDetail> =
        report.reasons.iter().map(Rejection::to_detail).collect();
    if rollback_detected {
        reasons.push(Rejection::TrustRollback.to_detail());
    }
    let valid = report.disposition == Disposition::Accept && !rollback_detected;
    let disposition = if valid { "accept" } else { "reject" };
    SessionReceiptVerificationOutcome {
        valid,
        disposition,
        receipt_digest: report.receipt_digest,
        key_id: report.key_id,
        spki_key_id: report.spki_key_id,
        trust_snapshot_id: report.trust_snapshot_id,
        trust_snapshot_version: report.trust_snapshot_version,
        signature_valid: report.signature_valid,
        artifact_matches: report.artifact_matches,
        binding_mismatches: report.binding_mismatches,
        revocation: report.revocation,
        freshness: freshness_str(report.freshness),
        reasons,
    }
}

fn load_snapshot_for_session_verify(
    snapshot_path: &Path,
    trust_root: Option<&Path>,
    hwm_path: Option<&Path>,
) -> Result<(TrustSnapshot, bool)> {
    let snap_raw = read_bounded_to_string(snapshot_path, MAX_INPUT_BYTES, "trust snapshot")?;
    let snapshot = if let Some(root_path) = trust_root {
        let root_raw = read_bounded_to_string(root_path, MAX_POLICY_BYTES, "trust root policy")?;
        let policy = TrustRootPolicy::from_json(root_raw.as_bytes())?;
        let signed = SignedTrustSnapshot::from_json(snap_raw.as_bytes())?;
        signed.verify(&policy)?
    } else {
        let val: serde_json::Value = serde_json::from_str(&snap_raw)?;
        if looks_like_signed_snapshot(&val) {
            return Err(anyhow!(
                "signed trust snapshot requires --trust-root to verify signatures"
            ));
        }
        TrustSnapshot::from_json(snap_raw.as_bytes())?
    };
    let rollback_detected = check_optional_hwm(hwm_path, snapshot.version)?;
    Ok((snapshot, rollback_detected))
}

fn check_optional_hwm(hwm_path: Option<&Path>, version: u64) -> Result<bool> {
    let Some(path) = hwm_path else {
        return Ok(false);
    };
    match FileHighWaterMarkStore::new(path).check_and_advance(version) {
        Ok(()) => Ok(false),
        Err(TrustError::RollbackDetected { .. }) => Ok(true),
        Err(err) => Err(err.into()),
    }
}

fn load_session_receipt(path: &Path) -> Result<SignedSessionReceipt> {
    let raw = read_bounded_to_string(path, MAX_INPUT_BYTES, "session receipt")?;
    let mut val: serde_json::Value = serde_json::from_str(&raw)?;
    if let Some(result) = val.get("result") {
        val = result.clone();
    }
    Ok(serde_json::from_value(val)?)
}

pub(crate) fn freshness_str(freshness: Freshness) -> &'static str {
    match freshness {
        Freshness::Current => "current",
        Freshness::Stale => "stale",
        Freshness::NotYetValid => "not_yet_valid",
        Freshness::Expired => "expired",
    }
}

fn read_bounded_bytes(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let file = File::open(path).with_context(|| format!("read {label} {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("stat {label} {}", path.display()))?;
    if !metadata.is_file() {
        return Err(anyhow!("{} is not a regular file", path.display()));
    }
    if metadata.len() > max_bytes {
        return Err(anyhow!(
            "{label} {} exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {label} {}", path.display()))?;
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    if bytes.len() > max_usize {
        return Err(anyhow!(
            "{label} {} exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        ));
    }
    Ok(bytes)
}
