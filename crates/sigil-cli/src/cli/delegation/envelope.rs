use super::lease::{
    load_lease_from_path, load_receipt_from_path, load_revocation_registry_from_path,
    require_root_lease_standalone, unix_now_secs, write_pretty_json,
};
use crate::cli::types::*;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use sigil_core::signing::ReceiptSigner;
use std::fs;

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
}

fn load_envelope_from_path(path: &std::path::Path) -> Result<sigil_core::AgentEnvelope> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("read envelope from {}", path.display()))?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)
        .with_context(|| format!("parse envelope JSON from {}", path.display()))?;
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let envelope: sigil_core::AgentEnvelope = serde_json::from_value(value)
        .with_context(|| format!("deserialize AgentEnvelope from {}", path.display()))?;
    Ok(envelope)
}

/// Creates and signs an agent envelope binding a task receipt to a lease.
pub fn envelope_create_command(
    command: &EnvelopeCreateCommand,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<sigil_core::AgentEnvelope> {
    use sigil_core::{AgentEnvelope, payload_matches_receipt};

    let lease = load_lease_from_path(&command.lease)?;
    let receipt = load_receipt_from_path(&command.receipt)?;

    if lease.representation_digest != receipt.canonical_digest {
        return Err(anyhow!(
            "representation digest mismatch: lease specifies {}, receipt canonical digest is {}",
            lease.representation_digest,
            receipt.canonical_digest
        ));
    }

    let payload = envelope_payload(command)?;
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
fn envelope_payload(command: &EnvelopeCreateCommand) -> Result<String> {
    if let Some(ref p) = command.payload {
        Ok(p.clone())
    } else if let Some(ref path) = command.payload_file {
        fs::read_to_string(path).with_context(|| format!("read payload file {}", path.display()))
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

fn resolve_envelope_chain<'a>(
    command: &EnvelopeVerifyCommand,
    envelope: &'a sigil_core::AgentEnvelope,
    now: u64,
    registry: Option<&sigil_core::RevocationRegistry>,
    owned: &'a mut Vec<sigil_core::CapabilityLease>,
) -> std::result::Result<&'a [sigil_core::CapabilityLease], sigil_core::DelegationError> {
    use sigil_core::{CapabilityLease, DelegationError, validate_envelope};

    if let Some(ref chain_path) = command.chain {
        let contents = fs::read_to_string(chain_path)
            .map_err(|e| DelegationError::Signature(format!("read chain: {e}")))?;
        *owned = serde_json::from_str::<Vec<CapabilityLease>>(&contents)
            .map_err(|e| DelegationError::Signature(format!("parse chain: {e}")))?;
        return Ok(owned.as_slice());
    }
    validate_envelope(envelope, now, registry, None)?;
    require_root_lease_standalone(&envelope.lease)?;
    Ok(std::slice::from_ref(&envelope.lease))
}

fn verify_envelope_verdict(
    command: &EnvelopeVerifyCommand,
    envelope: &sigil_core::AgentEnvelope,
    now: u64,
    registry: Option<&sigil_core::RevocationRegistry>,
) -> std::result::Result<(), sigil_core::DelegationError> {
    use sigil_core::{DelegationError, validate_envelope_in_chain};

    let mut owned_chain = Vec::new();
    let chain = resolve_envelope_chain(command, envelope, now, registry, &mut owned_chain)?;
    let env_key = crate::cli::helpers::resolve_key_input(
        command.key.as_deref(),
        command.key_file.as_ref(),
        "verification key",
    )
    .map_err(|e| DelegationError::Signature(e.to_string()))?
    .ok_or_else(|| {
        DelegationError::Signature(
            "verification key (--key or --key-file) is required for authority-bearing verification"
                .to_string(),
        )
    })?;
    let receipt_key = crate::cli::helpers::resolve_key_input(
        command.receipt_key.as_deref(),
        command.receipt_key_file.as_ref(),
        "receipt verification key",
    )
    .map_err(|e| DelegationError::Signature(e.to_string()))?
    .unwrap_or_else(|| env_key.clone());
    let hops: Vec<&str> = if command.hop_keys.is_empty() {
        vec![env_key.as_str(); chain.len()]
    } else {
        command.hop_keys.iter().map(String::as_str).collect()
    };
    validate_envelope_in_chain(
        envelope,
        chain,
        now,
        registry,
        &receipt_key,
        &hops,
        &env_key,
    )
}

/// Verifies an agent envelope and its bound representation receipt.
pub fn envelope_verify_command(
    command: &EnvelopeVerifyCommand,
) -> Result<EnvelopeVerificationOutcome> {
    let envelope = load_envelope_from_path(&command.envelope)?;
    let now = command.now.unwrap_or_else(unix_now_secs);
    let registry = match command.revocation_registry {
        Some(ref reg_path) => Some(load_revocation_registry_from_path(reg_path)?),
        None => None,
    };
    let verdict = verify_envelope_verdict(command, &envelope, now, registry.as_ref());
    Ok(EnvelopeVerificationOutcome {
        valid: verdict.is_ok(),
        envelope_id: Some(envelope.envelope_id.clone()),
        lease_id: Some(envelope.lease.lease_id.clone()),
        delegatee: Some(envelope.lease.delegatee.clone()),
        representation_digest: Some(envelope.lease.representation_digest.clone()),
        error: verdict.err().map(|e| e.to_string()),
    })
}
