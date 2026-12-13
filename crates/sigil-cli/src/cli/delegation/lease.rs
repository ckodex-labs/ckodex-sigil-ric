use super::verify_checks::{verify_chain_outcome, verify_single_lease_outcome};
use crate::cli::commands::verify::{VerificationCheck, VerificationReason};
use crate::cli::helpers::{MAX_INPUT_BYTES, read_bounded_to_string, resolve_key_input};
use crate::cli::types::*;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use sigil_core::signing::ReceiptSigner;
use std::fs;

/// Outcome of sigil-cli lease-verify.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseVerificationOutcome {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub depth: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegatee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_ceiling: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_length: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub checks: Vec<VerificationCheck>,
    pub reasons: Vec<VerificationReason>,
}

pub(super) fn load_receipt_from_path(
    path: &std::path::Path,
    max_input_bytes: u64,
) -> Result<sigil_core::RepresentationReceipt> {
    let contents = read_bounded_to_string(path, max_input_bytes, "receipt")?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)
        .with_context(|| format!("parse receipt JSON from {}", path.display()))?;
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let receipt_value = value.get("receipt").unwrap_or(&value);
    serde_json::from_value(receipt_value.clone())
        .with_context(|| format!("deserialize RepresentationReceipt from {}", path.display()))
}

pub(super) fn load_lease_from_path(
    path: &std::path::Path,
    max_input_bytes: u64,
) -> Result<sigil_core::CapabilityLease> {
    let contents = read_bounded_to_string(path, max_input_bytes, "lease")?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)
        .with_context(|| format!("parse lease JSON from {}", path.display()))?;
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let lease_value = value.get("lease").unwrap_or(&value);
    serde_json::from_value(lease_value.clone())
        .with_context(|| format!("deserialize CapabilityLease from {}", path.display()))
}

pub(super) fn load_revocation_registry_from_path(
    path: &std::path::Path,
    max_input_bytes: u64,
) -> Result<sigil_core::RevocationRegistry> {
    let contents = read_bounded_to_string(path, max_input_bytes, "revocation registry")?;
    serde_json::from_str(&contents)
        .with_context(|| format!("parse RevocationRegistry JSON from {}", path.display()))
}

pub(super) fn load_chain_from_path(
    path: &std::path::Path,
    max_input_bytes: u64,
) -> Result<Vec<sigil_core::CapabilityLease>> {
    let contents = read_bounded_to_string(path, max_input_bytes, "chain")?;
    serde_json::from_str(&contents)
        .with_context(|| format!("parse chain JSON from {}", path.display()))
}

/// Seconds since the Unix epoch, or 0 when the clock is before it.
pub(super) fn unix_now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Writes `value` as pretty JSON to `path`.
pub(super) fn write_pretty_json<T: Serialize>(path: &std::path::Path, value: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(value)?;
    fs::write(path, json).with_context(|| format!("write {}", path.display()))
}

/// Creates a new root or delegated capability lease.
pub fn lease_create_command(
    command: &LeaseCreateCommand,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<sigil_core::CapabilityLease> {
    lease_create_command_with_limit(command, signer, MAX_INPUT_BYTES)
}

/// Creates a new root or delegated capability lease with bounded file reads.
pub fn lease_create_command_with_limit(
    command: &LeaseCreateCommand,
    signer: Option<&dyn ReceiptSigner>,
    max_input_bytes: u64,
) -> Result<sigil_core::CapabilityLease> {
    use sigil_core::{Capability, CapabilityLease};
    use std::collections::BTreeSet;

    let representation_digest = lease_representation_digest(command, max_input_bytes)?;
    let capabilities: BTreeSet<Capability> = command.capabilities.iter().cloned().collect();
    let now = unix_now_secs();

    let lease: CapabilityLease = if let Some(ref parent_path) = command.parent {
        let parent_lease = load_lease_from_path(parent_path, max_input_bytes)?;
        delegate_lease(
            command,
            &parent_lease,
            capabilities,
            representation_digest,
            now,
            signer,
        )?
    } else {
        issue_root_lease(command, capabilities, representation_digest, now, signer)
    };

    if let Some(ref out_path) = command.out {
        write_pretty_json(out_path, &lease)?;
    }

    Ok(lease)
}

/// The digest a new lease binds to: from `--receipt` when given, else `--representation-digest`.
fn lease_representation_digest(
    command: &LeaseCreateCommand,
    max_input_bytes: u64,
) -> Result<String> {
    if let Some(ref receipt_path) = command.receipt {
        let receipt = load_receipt_from_path(receipt_path, max_input_bytes)?;
        Ok(receipt.canonical_digest)
    } else if let Some(ref digest) = command.representation_digest {
        Ok(digest.clone())
    } else {
        Err(anyhow!(
            "either --receipt or --representation-digest must be provided"
        ))
    }
}

fn delegate_lease(
    command: &LeaseCreateCommand,
    parent_lease: &sigil_core::CapabilityLease,
    capabilities: std::collections::BTreeSet<sigil_core::Capability>,
    representation_digest: String,
    now: u64,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<sigil_core::CapabilityLease> {
    use sigil_core::{DelegationRequest, delegate};

    let request = DelegationRequest {
        delegatee: command.delegatee.clone(),
        capabilities,
        authority_ceiling: command.ceiling,
        representation_digest,
        validity_seconds: command.validity,
    };
    delegate(
        parent_lease,
        &request,
        now,
        parent_lease.revocation_epoch,
        signer,
    )
    .map_err(|e| anyhow!("delegation failed: {e}"))
}

fn issue_root_lease(
    command: &LeaseCreateCommand,
    capabilities: std::collections::BTreeSet<sigil_core::Capability>,
    representation_digest: String,
    now: u64,
    signer: Option<&dyn ReceiptSigner>,
) -> sigil_core::CapabilityLease {
    use sigil_core::{RootLeaseParams, create_root_lease};

    let principal = command
        .principal
        .clone()
        .unwrap_or_else(|| "agent://root".to_string());
    let mut params = RootLeaseParams::new(principal, &command.delegatee, representation_digest);
    params.capabilities = capabilities;
    params.authority_ceiling = command.ceiling;
    params.max_depth = command.max_depth;
    params.validity_seconds = command.validity;
    params.issued_at = now;
    params.revocation_epoch = 1;
    create_root_lease(params, signer)
}

pub(super) fn require_key_present(
    key: Option<&str>,
    verdict: std::result::Result<(), sigil_core::DelegationError>,
) -> std::result::Result<(), sigil_core::DelegationError> {
    verdict.and_then(|()| {
        if key.is_none() {
            Err(sigil_core::DelegationError::Signature(
                "verification key (--key) is required for authority-bearing verification"
                    .to_string(),
            ))
        } else {
            Ok(())
        }
    })
}

pub(super) fn require_root_lease_standalone(
    lease: &sigil_core::CapabilityLease,
) -> std::result::Result<(), sigil_core::DelegationError> {
    if lease.depth > 0 || lease.parent_lease_id.is_some() {
        return Err(sigil_core::DelegationError::BrokenChain {
            expected: None,
            actual: format!(
                "{} is a delegated lease (depth {}); pass --chain for ancestor verification",
                lease.lease_id, lease.depth
            ),
        });
    }
    Ok(())
}

/// Verifies a capability lease or full delegation chain.
pub fn lease_verify_command(command: &LeaseVerifyCommand) -> Result<LeaseVerificationOutcome> {
    lease_verify_command_with_limit(command, MAX_INPUT_BYTES)
}

/// Verifies a capability lease or full delegation chain with bounded file reads.
pub fn lease_verify_command_with_limit(
    command: &LeaseVerifyCommand,
    max_input_bytes: u64,
) -> Result<LeaseVerificationOutcome> {
    let now = command.now.unwrap_or_else(unix_now_secs);
    let registry = match command.revocation_registry {
        Some(ref reg_path) => Some(load_revocation_registry_from_path(
            reg_path,
            max_input_bytes,
        )?),
        None => None,
    };
    let resolved_key = resolve_key_input(
        command.key.as_deref(),
        command.key_file.as_ref(),
        "verification key",
    )?;
    if let Some(ref chain_path) = command.chain {
        let chain = load_chain_from_path(chain_path, max_input_bytes)?;
        Ok(verify_chain_outcome(
            command,
            &chain,
            now,
            registry.as_ref(),
            resolved_key.as_deref(),
        ))
    } else if let Some(ref lease_path) = command.lease {
        let lease = load_lease_from_path(lease_path, max_input_bytes)?;
        Ok(verify_single_lease_outcome(
            &lease,
            now,
            registry.as_ref(),
            resolved_key.as_deref(),
        ))
    } else {
        Err(anyhow!("either --lease or --chain must be specified"))
    }
}

/// Reports a validation verdict against the lease at the end of the chain.
pub(super) fn lease_outcome<E: std::fmt::Display>(
    lease: Option<&sigil_core::CapabilityLease>,
    chain_length: usize,
    verdict: std::result::Result<(), E>,
    checks: Vec<VerificationCheck>,
    reasons: Vec<VerificationReason>,
) -> LeaseVerificationOutcome {
    LeaseVerificationOutcome {
        valid: verdict.is_ok(),
        lease_id: lease.map(|l| l.lease_id.clone()),
        depth: lease.map(|l| l.depth),
        delegatee: lease.map(|l| l.delegatee.clone()),
        authority_ceiling: lease.map(|l| l.authority_ceiling.to_string()),
        chain_length: Some(chain_length),
        error: verdict.err().map(|e| e.to_string()),
        checks,
        reasons,
    }
}
