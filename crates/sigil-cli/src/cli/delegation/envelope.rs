use super::envelope_checks::verify_envelope_outcome;
use super::lease::{
    load_chain_from_path, load_lease_from_path, load_receipt_from_path,
    load_revocation_registry_from_path, unix_now_secs, write_pretty_json,
};
use crate::cli::commands::verify::{VerificationCheck, VerificationReason};
use crate::cli::helpers::{MAX_INPUT_BYTES, read_bounded_to_string, resolve_key_input};
use crate::cli::types::*;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use sigil_core::signing::ReceiptSigner;

/// Outcome of sigil-cli envelope-verify.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvelopeVerificationOutcome {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegatee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub representation_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub checks: Vec<VerificationCheck>,
    pub reasons: Vec<VerificationReason>,
}

fn load_envelope_from_path(
    path: &std::path::Path,
    max_input_bytes: u64,
) -> Result<sigil_core::AgentEnvelope> {
    let contents = read_bounded_to_string(path, max_input_bytes, "envelope")?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)
        .with_context(|| format!("parse envelope JSON from {}", path.display()))?;
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    serde_json::from_value(value)
        .with_context(|| format!("deserialize AgentEnvelope from {}", path.display()))
}

/// Creates and signs an agent envelope binding a task receipt to a lease.
pub fn envelope_create_command(
    command: &EnvelopeCreateCommand,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<sigil_core::AgentEnvelope> {
    envelope_create_command_with_limit(command, signer, MAX_INPUT_BYTES)
}

/// Creates and signs an agent envelope with bounded file reads.
pub fn envelope_create_command_with_limit(
    command: &EnvelopeCreateCommand,
    signer: Option<&dyn ReceiptSigner>,
    max_input_bytes: u64,
) -> Result<sigil_core::AgentEnvelope> {
    use sigil_core::{AgentEnvelope, payload_matches_receipt};

    let lease = load_lease_from_path(&command.lease, max_input_bytes)?;
    let receipt = load_receipt_from_path(&command.receipt, max_input_bytes)?;

    if lease.representation_digest != receipt.canonical_digest {
        return Err(anyhow!(
            "representation digest mismatch: lease specifies {}, receipt canonical digest is {}",
            lease.representation_digest,
            receipt.canonical_digest
        ));
    }

    let payload = envelope_payload(command, max_input_bytes)?;
    payload_matches_receipt(&payload, &receipt)
        .map_err(|e| anyhow!("payload representation check failed: {e}"))?;
    let envelope_id = new_envelope_id(&lease, &receipt, payload.len(), unix_now_secs());

    let mut envelope = AgentEnvelope {
        envelope_id,
        lease,
        receipt,
        payload,
        signature: None,
        signing_version: 1,
        envelope_nonce: None,
        audience: None,
        not_before: None,
        expires_at: None,
    };
    if let Some(signer) = signer {
        sign_envelope(&mut envelope, signer);
    }

    if let Some(ref out_path) = command.out {
        write_pretty_json(out_path, &envelope)?;
    }

    Ok(envelope)
}

/// The task payload: `--payload`, else the contents of `--payload-file`, else empty.
fn envelope_payload(command: &EnvelopeCreateCommand, max_input_bytes: u64) -> Result<String> {
    if let Some(ref p) = command.payload {
        Ok(p.clone())
    } else if let Some(ref path) = command.payload_file {
        read_bounded_to_string(path, max_input_bytes, "payload file")
    } else {
        Ok(String::new())
    }
}

fn new_envelope_id(
    lease: &sigil_core::CapabilityLease,
    receipt: &sigil_core::RepresentationReceipt,
    payload_len: usize,
    now: u64,
) -> String {
    use sha2::{Digest, Sha384};
    use sigil_core::signing::hex_digest;

    let seed = format!(
        "envelope|{}|{}|{}|{}",
        lease.lease_id, receipt.canonical_digest, payload_len, now
    );
    let mut hasher = Sha384::new();
    hasher.update(seed.as_bytes());
    let id_hash = hex_digest(&hasher.finalize());
    format!("env_{}", &id_hash[..16])
}

fn sign_envelope(envelope: &mut sigil_core::AgentEnvelope, signer: &dyn ReceiptSigner) {
    use sigil_core::signing::{ReceiptSignature, hex_digest};

    let msg = envelope.canonical_message();
    let sig_bytes = signer.sign(msg.as_bytes());
    envelope.signature = Some(ReceiptSignature {
        algorithm: signer.algorithm(),
        key_id: signer.key_id(),
        signature: hex_digest(&sig_bytes),
    });
}

/// Verifies an agent envelope and its bound representation receipt.
pub fn envelope_verify_command(
    command: &EnvelopeVerifyCommand,
) -> Result<EnvelopeVerificationOutcome> {
    envelope_verify_command_with_limit(command, MAX_INPUT_BYTES)
}

/// Verifies an agent envelope and its bound representation receipt with bounded file reads.
pub fn envelope_verify_command_with_limit(
    command: &EnvelopeVerifyCommand,
    max_input_bytes: u64,
) -> Result<EnvelopeVerificationOutcome> {
    let envelope = load_envelope_from_path(&command.envelope, max_input_bytes)?;
    let now = command.now.unwrap_or_else(unix_now_secs);
    let registry = match command.revocation_registry {
        Some(ref reg_path) => Some(load_revocation_registry_from_path(
            reg_path,
            max_input_bytes,
        )?),
        None => None,
    };
    let chain = match command.chain {
        Some(ref chain_path) => Some(load_chain_from_path(chain_path, max_input_bytes)?),
        None => None,
    };
    let env_key = resolve_key_input(
        command.key.as_deref(),
        command.key_file.as_ref(),
        "verification key",
    )?;
    let receipt_key = resolve_key_input(
        command.receipt_key.as_deref(),
        command.receipt_key_file.as_ref(),
        "receipt verification key",
    )?;
    Ok(verify_envelope_outcome(
        command,
        &envelope,
        chain.as_deref(),
        now,
        registry.as_ref(),
        env_key.as_deref(),
        receipt_key.as_deref(),
    ))
}
