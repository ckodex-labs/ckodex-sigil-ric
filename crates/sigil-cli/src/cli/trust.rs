use crate::cli::helpers::{
    MAX_INPUT_BYTES, MAX_KEY_BYTES, MAX_POLICY_BYTES, read_bounded_to_string,
};
use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use sigil_core::EcdsaP384Signer;
use sigil_core::signing::{ReceiptSigner, verifying_key_id_inline};
use sigil_session::{
    Disposition, ExpectedBinding, FileHighWaterMarkStore, Freshness, HighWaterMarkStore, Rejection,
    RejectionDetail, RevocationStatus, SignedSessionReceipt, SignedTrustSnapshot,
    TRUST_SNAPSHOT_PAYLOAD_TYPE, TrustError, TrustRootPolicy, TrustSnapshot, TrustedKey,
    VerificationReport, spki_key_id, verify_session_receipt,
};
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(clap::Args, Debug)]
pub struct TrustCommand {
    #[command(subcommand)]
    pub action: TrustSubcommand,
}

#[derive(clap::Subcommand, Debug)]
pub enum TrustSubcommand {
    /// Initialize a new unsigned TrustSnapshot JSON file.
    Init(TrustInitCommand),
    /// Add a P-384 public key to an existing TrustSnapshot (auto-computing key_id and spki_key_id).
    AddKey(TrustAddKeyCommand),
    /// Mark a key as revoked in a TrustSnapshot and bump its version.
    Revoke(TrustRevokeCommand),
    /// Sign a TrustSnapshot into a DSSE SignedTrustSnapshot (supports repeated --signing-key).
    Sign(TrustSignCommand),
    /// Inspect an unsigned TrustSnapshot or DSSE SignedTrustSnapshot.
    Inspect(TrustInspectCommand),
    /// Verify a DSSE SignedTrustSnapshot against a TrustRootPolicy, freshness, and optional HWM.
    Verify(TrustVerifyCommand),
}

#[derive(clap::Args, Debug)]
pub struct TrustInitCommand {
    /// Snapshot identifier.
    #[arg(long)]
    pub id: String,
    /// Output TrustSnapshot JSON path.
    #[arg(long)]
    pub out: PathBuf,
    /// Initial monotonic snapshot version.
    #[arg(long, default_value_t = 1)]
    pub version: u64,
    /// Snapshot issue timestamp (Unix seconds, defaults to now).
    #[arg(long)]
    pub issued_at: Option<u64>,
    /// Maximum snapshot age in seconds before staleness.
    #[arg(long, default_value_t = 3600)]
    pub max_age: u64,
    /// Signed snapshot expiry timestamp (Unix seconds).
    #[arg(long)]
    pub expires: Option<u64>,
}

#[derive(clap::Args, Debug)]
pub struct TrustAddKeyCommand {
    /// Path to an existing TrustSnapshot JSON file (updated in place).
    #[arg(long)]
    pub snapshot: PathBuf,
    /// Path to a P-384 public key file (SPKI PEM or 194-hex SEC1 point).
    #[arg(long)]
    pub key_file: PathBuf,
    /// Inclusive validity start timestamp (Unix seconds, defaults to snapshot issued_at_unix).
    #[arg(long)]
    pub valid_from: Option<u64>,
    /// Optional inclusive validity end timestamp (Unix seconds).
    #[arg(long)]
    pub valid_until: Option<u64>,
}

#[derive(clap::Args, Debug)]
pub struct TrustRevokeCommand {
    /// Path to an existing TrustSnapshot JSON file (updated in place).
    #[arg(long)]
    pub snapshot: PathBuf,
    /// Key identifier (`key_id` or `spki_key_id`) to mark revoked.
    #[arg(long)]
    pub key_id: String,
    /// Revocation timestamp (Unix seconds, defaults to now).
    #[arg(long)]
    pub revoked_at: Option<u64>,
}

#[derive(clap::Args, Debug)]
pub struct TrustSignCommand {
    /// Path to an unsigned TrustSnapshot JSON file.
    #[arg(long)]
    pub snapshot: PathBuf,
    /// Unencrypted PKCS#8 PEM root signing key (repeatable for k-of-n signing).
    #[arg(long = "signing-key", required = true)]
    pub signing_key: Vec<PathBuf>,
    /// Output path for the SignedTrustSnapshot DSSE JSON envelope.
    #[arg(long)]
    pub out: PathBuf,
}

#[derive(clap::Args, Debug)]
pub struct TrustInspectCommand {
    /// Path to an unsigned TrustSnapshot or SignedTrustSnapshot JSON file.
    #[arg(long)]
    pub file: PathBuf,
}

#[derive(clap::Args, Debug)]
pub struct TrustVerifyCommand {
    /// Path to a SignedTrustSnapshot DSSE JSON file.
    #[arg(long)]
    pub file: PathBuf,
    /// Path to a TrustRootPolicy JSON file.
    #[arg(long)]
    pub trust_root: PathBuf,
    /// Optional rollback high-water mark JSON file.
    #[arg(long)]
    pub hwm_file: Option<PathBuf>,
    /// Evaluation timestamp override (Unix seconds, defaults to now).
    #[arg(long)]
    pub now_unix: Option<u64>,
}

#[derive(clap::Args, Debug)]
pub struct VerifySessionReceiptCommand {
    /// Path to a SignedSessionReceipt JSON file.
    #[arg(long)]
    pub receipt: PathBuf,
    /// Path to the retained artifact bytes file.
    #[arg(long)]
    pub artifact: PathBuf,
    /// Path to a TrustSnapshot (or SignedTrustSnapshot when --trust-root is given).
    #[arg(long)]
    pub trust_snapshot: PathBuf,
    /// Path to a TrustRootPolicy JSON file for DSSE signature verification.
    #[arg(long)]
    pub trust_root: Option<PathBuf>,
    /// Optional rollback high-water mark JSON file.
    #[arg(long)]
    pub hwm_file: Option<PathBuf>,
    /// Expected tenant_id binding.
    #[arg(long)]
    pub tenant: Option<String>,
    /// Expected session_id binding.
    #[arg(long)]
    pub session: Option<String>,
    /// Expected turn_id binding.
    #[arg(long)]
    pub turn: Option<String>,
    /// Expected attempt_id binding.
    #[arg(long)]
    pub attempt: Option<String>,
    /// Evaluation timestamp override (Unix seconds, defaults to now).
    #[arg(long)]
    pub now_unix: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrustSnapshotOutcome {
    pub snapshot_id: String,
    pub version: u64,
    pub issued_at_unix: u64,
    pub expires_unix: u64,
    pub max_age_secs: u64,
    pub keys_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spki_key_id: Option<String>,
    pub path: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrustSignOutcome {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub snapshot_id: String,
    pub version: u64,
    pub signatures_count: usize,
    pub signer_key_ids: Vec<String>,
    pub out_path: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrustInspectOutcome {
    pub kind: &'static str,
    #[serde(rename = "payloadType", skip_serializing_if = "Option::is_none")]
    pub payload_type: Option<String>,
    pub signature_key_ids: Vec<String>,
    pub snapshot: TrustSnapshot,
}

#[derive(Clone, Debug, Serialize)]
pub struct TrustVerifyOutcome {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    pub threshold: usize,
    pub signatures_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub freshness: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hwm_version: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct SessionReceiptVerificationOutcome {
    pub valid: bool,
    pub disposition: &'static str,
    pub receipt_digest: Option<String>,
    pub key_id: String,
    pub spki_key_id: String,
    pub trust_snapshot_id: String,
    pub trust_snapshot_version: u64,
    pub signature_valid: bool,
    pub artifact_matches: bool,
    pub binding_mismatches: Vec<&'static str>,
    pub revocation: Option<RevocationStatus>,
    pub freshness: &'static str,
    pub reasons: Vec<RejectionDetail>,
}

pub(crate) fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn trust_init_command(cmd: &TrustInitCommand) -> Result<TrustSnapshotOutcome> {
    let issued_at_unix = cmd.issued_at.unwrap_or_else(unix_now_secs);
    let expires_unix = cmd
        .expires
        .unwrap_or_else(|| issued_at_unix.saturating_add(cmd.max_age.max(86_400)));
    let snapshot = TrustSnapshot {
        snapshot_id: cmd.id.clone(),
        version: cmd.version,
        issued_at_unix,
        expires_unix,
        max_age_secs: cmd.max_age,
        keys: Vec::new(),
    };
    write_pretty_json_atomic(&cmd.out, &snapshot)?;
    Ok(snapshot_outcome(&snapshot, &cmd.out, None, None))
}

pub fn trust_add_key_command(cmd: &TrustAddKeyCommand) -> Result<TrustSnapshotOutcome> {
    let mut snapshot = load_unsigned_snapshot(&cmd.snapshot)?;
    let raw_key = read_bounded_to_string(&cmd.key_file, MAX_KEY_BYTES, "public key")?;
    let public_key = raw_key.trim().to_string();
    let key_id = verifying_key_id_inline(&public_key)
        .map_err(|_| anyhow!("invalid P-384 public key in {}", cmd.key_file.display()))?;
    let spki_id = spki_key_id(&public_key)?;
    let valid_from_unix = cmd.valid_from.unwrap_or(snapshot.issued_at_unix);
    snapshot.keys.push(TrustedKey {
        key_id: key_id.clone(),
        spki_key_id: spki_id.clone(),
        algorithm: "ecdsa-p384-sha384".to_string(),
        public_key,
        revocation: RevocationStatus::Good,
        valid_from_unix,
        valid_until_unix: cmd.valid_until,
        revoked_at_unix: None,
    });
    snapshot.check()?;
    write_pretty_json_atomic(&cmd.snapshot, &snapshot)?;
    Ok(snapshot_outcome(
        &snapshot,
        &cmd.snapshot,
        Some(key_id),
        Some(spki_id),
    ))
}

pub fn trust_revoke_command(cmd: &TrustRevokeCommand) -> Result<TrustSnapshotOutcome> {
    let mut snapshot = load_unsigned_snapshot(&cmd.snapshot)?;
    let revoked_at = cmd.revoked_at.unwrap_or_else(unix_now_secs);
    let key = snapshot
        .keys
        .iter_mut()
        .find(|k| k.key_id == cmd.key_id || k.spki_key_id == cmd.key_id)
        .ok_or_else(|| {
            anyhow!(
                "key `{}` not found in trust snapshot {}",
                cmd.key_id,
                snapshot.snapshot_id
            )
        })?;
    key.revocation = RevocationStatus::Revoked;
    key.revoked_at_unix = Some(revoked_at);
    let key_id = key.key_id.clone();
    let spki_id = key.spki_key_id.clone();
    snapshot.version = snapshot
        .version
        .checked_add(1)
        .ok_or_else(|| anyhow!("trust snapshot version overflow"))?;
    snapshot.check()?;
    write_pretty_json_atomic(&cmd.snapshot, &snapshot)?;
    Ok(snapshot_outcome(
        &snapshot,
        &cmd.snapshot,
        Some(key_id),
        Some(spki_id),
    ))
}

pub fn trust_sign_command(cmd: &TrustSignCommand) -> Result<TrustSignOutcome> {
    let snapshot = load_unsigned_snapshot(&cmd.snapshot)?;
    let mut signers = Vec::with_capacity(cmd.signing_key.len());
    for key_path in &cmd.signing_key {
        let pem = read_bounded_to_string(key_path, MAX_KEY_BYTES, "signing key")?;
        let signer = EcdsaP384Signer::from_pkcs8_pem(&pem)
            .map_err(|_| anyhow!("invalid PKCS#8 PEM signing key in {}", key_path.display()))?;
        signers.push(signer);
    }
    let signer_refs: Vec<&dyn ReceiptSigner> =
        signers.iter().map(|s| s as &dyn ReceiptSigner).collect();
    let signed = SignedTrustSnapshot::sign(&snapshot, &signer_refs)?;
    write_pretty_json_atomic(&cmd.out, &signed)?;
    Ok(TrustSignOutcome {
        payload_type: TRUST_SNAPSHOT_PAYLOAD_TYPE.to_string(),
        snapshot_id: snapshot.snapshot_id,
        version: snapshot.version,
        signatures_count: signed.signatures.len(),
        signer_key_ids: signed.signatures.into_iter().map(|s| s.key_id).collect(),
        out_path: cmd.out.display().to_string(),
    })
}

pub fn trust_inspect_command(cmd: &TrustInspectCommand) -> Result<TrustInspectOutcome> {
    let raw = read_bounded_to_string(&cmd.file, MAX_INPUT_BYTES, "trust snapshot")?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    if looks_like_signed_snapshot(&val) {
        let signed = SignedTrustSnapshot::from_json(raw.as_bytes())?;
        let payload_bytes = decode_base64_standard(&signed.payload)
            .map_err(|e| TrustError::Malformed(format!("invalid base64 payload: {e}")))?;
        let snapshot = TrustSnapshot::from_json(&payload_bytes)?;
        let signature_key_ids = signed.signatures.into_iter().map(|s| s.key_id).collect();
        return Ok(TrustInspectOutcome {
            kind: "signed_trust_snapshot",
            payload_type: Some(signed.payload_type),
            signature_key_ids,
            snapshot,
        });
    }
    let snapshot = TrustSnapshot::from_json(raw.as_bytes())?;
    Ok(TrustInspectOutcome {
        kind: "trust_snapshot",
        payload_type: None,
        signature_key_ids: Vec::new(),
        snapshot,
    })
}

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

fn load_unsigned_snapshot(path: &Path) -> Result<TrustSnapshot> {
    let raw = read_bounded_to_string(path, MAX_INPUT_BYTES, "trust snapshot")?;
    Ok(TrustSnapshot::from_json(raw.as_bytes())?)
}

pub(crate) fn looks_like_signed_snapshot(val: &serde_json::Value) -> bool {
    val.get("payloadType").is_some()
        || val.get("payload").is_some()
        || val.get("signatures").is_some()
}

pub(crate) fn freshness_str(freshness: Freshness) -> &'static str {
    match freshness {
        Freshness::Current => "current",
        Freshness::Stale => "stale",
        Freshness::NotYetValid => "not_yet_valid",
        Freshness::Expired => "expired",
    }
}

fn snapshot_outcome(
    snapshot: &TrustSnapshot,
    path: &Path,
    key_id: Option<String>,
    spki_key_id: Option<String>,
) -> TrustSnapshotOutcome {
    TrustSnapshotOutcome {
        snapshot_id: snapshot.snapshot_id.clone(),
        version: snapshot.version,
        issued_at_unix: snapshot.issued_at_unix,
        expires_unix: snapshot.expires_unix,
        max_age_secs: snapshot.max_age_secs,
        keys_count: snapshot.keys.len(),
        key_id,
        spki_key_id,
        path: path.display().to_string(),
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

fn write_pretty_json_atomic<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).with_context(|| format!("create dir {}", parent.display()))?;
    let mut bytes = serde_json::to_vec_pretty(value)?;
    bytes.push(b'\n');
    let seq = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".sigil-trust.{}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(&bytes)?;
        file.sync_all()?;
        fs::rename(&tmp_path, path)
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err).with_context(|| format!("write {}", path.display()));
    }
    Ok(())
}

fn decode_base64_standard(input: &str) -> Result<Vec<u8>> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(anyhow!("base64 length must be a multiple of 4"));
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    for (idx, chunk) in bytes.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == bytes.len() / 4;
        decode_b64_chunk(chunk, is_last, &mut out)?;
    }
    Ok(out)
}

fn decode_b64_chunk(chunk: &[u8], is_last: bool, out: &mut Vec<u8>) -> Result<()> {
    let a = b64_val(chunk[0])?;
    let b = b64_val(chunk[1])?;
    let pad_c = chunk[2] == b'=';
    let pad_d = chunk[3] == b'=';
    if (pad_c && !pad_d) || ((pad_c || pad_d) && !is_last) {
        return Err(anyhow!("invalid base64 padding"));
    }
    out.push((a << 2) | (b >> 4));
    if !pad_c {
        let c = b64_val(chunk[2])?;
        out.push((b << 4) | (c >> 2));
        if !pad_d {
            let d = b64_val(chunk[3])?;
            out.push((c << 6) | d);
        }
    }
    Ok(())
}

fn b64_val(byte: u8) -> Result<u8> {
    match byte {
        b'A'..=b'Z' => Ok(byte - b'A'),
        b'a'..=b'z' => Ok(byte - b'a' + 26),
        b'0'..=b'9' => Ok(byte - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(anyhow!("invalid base64 byte {byte:#x}")),
    }
}

pub fn render_trust_snapshot(o: &TrustSnapshotOutcome) -> String {
    format!(
        "  TRUST SNAPSHOT  {}\n  version     {}\n  keys        {}\n  path        {}\n",
        o.snapshot_id, o.version, o.keys_count, o.path
    )
}

pub fn render_trust_sign(o: &TrustSignOutcome) -> String {
    format!(
        "  TRUST SIGN  {}\n  version     {}\n  signatures  {} ({})\n  out         {}\n",
        o.snapshot_id,
        o.version,
        o.signatures_count,
        o.signer_key_ids.join(", "),
        o.out_path
    )
}

pub fn render_trust_inspect(o: &TrustInspectOutcome) -> String {
    format!(
        "  TRUST INSPECT  {} ({})\n  snapshot    {} v{}\n  keys        {}\n  signatures  {}\n",
        o.snapshot.snapshot_id,
        o.kind,
        o.snapshot.snapshot_id,
        o.snapshot.version,
        o.snapshot.keys.len(),
        o.signature_key_ids.len()
    )
}

pub fn render_trust_verify(o: &TrustVerifyOutcome) -> String {
    let status = if o.valid { "VALID" } else { "INVALID" };
    let mut out = format!(
        "  TRUST VERIFY  {status}\n  snapshot    {} v{}\n  threshold   {} (sigs {})\n  freshness   {}\n",
        o.snapshot_id.as_deref().unwrap_or("-"),
        o.version.map_or_else(|| "-".into(), |v| v.to_string()),
        o.threshold,
        o.signatures_count,
        o.freshness.unwrap_or("-")
    );
    if let Some(err) = o.error.as_deref() {
        out.push_str(&format!("  error       {err}\n"));
    }
    out
}

pub fn render_session_receipt_verification(o: &SessionReceiptVerificationOutcome) -> String {
    let mut out = format!(
        "  SESSION RECEIPT  {}\n  snapshot    {} v{}\n  key id      {}\n  signature   {}\n  artifact    {}\n  freshness   {}\n",
        o.disposition.to_uppercase(),
        o.trust_snapshot_id,
        o.trust_snapshot_version,
        o.key_id,
        o.signature_valid,
        o.artifact_matches,
        o.freshness
    );
    for r in &o.reasons {
        out.push_str(&format!("  reason      {}: {}\n", r.code, r.detail));
    }
    out
}
