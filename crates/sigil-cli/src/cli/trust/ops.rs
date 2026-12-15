use super::args::{
    TrustAddKeyCommand, TrustInitCommand, TrustInspectCommand, TrustInspectOutcome,
    TrustRevokeCommand, TrustSignCommand, TrustSignOutcome, TrustSnapshotOutcome,
};
use crate::cli::helpers::{
    MAX_INPUT_BYTES, MAX_KEY_BYTES, load_receipt_signer, read_bounded_to_string,
};
use anyhow::{Context, Result, anyhow};
use serde::Serialize;
use sigil_core::signing::{ReceiptSigner, verifying_key_algorithm_inline, verifying_key_id_inline};
use sigil_session::{
    RevocationStatus, SignedTrustSnapshot, TRUST_SNAPSHOT_PAYLOAD_TYPE, TrustError, TrustSnapshot,
    TrustedKey, spki_key_id,
};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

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
    let key_id = verifying_key_id_inline(&public_key).map_err(|_| {
        anyhow!(
            "invalid verification public key in {}",
            cmd.key_file.display()
        )
    })?;
    let algorithm = verifying_key_algorithm_inline(&public_key)
        .map_err(|_| {
            anyhow!(
                "unsupported public key algorithm in {}",
                cmd.key_file.display()
            )
        })?
        .to_string();
    let spki_id = spki_key_id(&public_key)?;
    let valid_from_unix = cmd.valid_from.unwrap_or(snapshot.issued_at_unix);
    snapshot.keys.push(TrustedKey {
        key_id: key_id.clone(),
        spki_key_id: spki_id.clone(),
        algorithm,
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
    trust_sign_command_with_passphrase(cmd, None)
}

pub fn trust_sign_command_with_passphrase(
    cmd: &TrustSignCommand,
    passphrase_file: Option<&std::path::PathBuf>,
) -> Result<TrustSignOutcome> {
    let snapshot = load_unsigned_snapshot(&cmd.snapshot)?;
    let mut signers = Vec::with_capacity(cmd.signing_key.len());
    for key_path in &cmd.signing_key {
        signers.push(load_receipt_signer(key_path, passphrase_file)?);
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

fn load_unsigned_snapshot(path: &Path) -> Result<TrustSnapshot> {
    let raw = read_bounded_to_string(path, MAX_INPUT_BYTES, "trust snapshot")?;
    Ok(TrustSnapshot::from_json(raw.as_bytes())?)
}

pub(crate) fn looks_like_signed_snapshot(val: &serde_json::Value) -> bool {
    val.get("payloadType").is_some()
        || val.get("payload").is_some()
        || val.get("signatures").is_some()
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
    if (pad_c && !pad_d) || (pad_d && !is_last) {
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
