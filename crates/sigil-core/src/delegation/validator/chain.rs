use super::lease_signing_bytes;
use crate::delegation::types::{
    CapabilityLease, DelegationError, RevocationRegistry, is_attenuated,
};
use crate::signing::verify_receipt_signature;

fn check_lease_structure(lease: &CapabilityLease) -> Result<(), DelegationError> {
    if lease.signing_version != 1 && lease.signing_version != 2 {
        return Err(DelegationError::UnsupportedSigningVersion {
            version: lease.signing_version,
        });
    }
    if lease.depth > lease.max_depth {
        return Err(DelegationError::MaxDepthExceeded {
            depth: lease.depth,
            max_depth: lease.max_depth,
        });
    }
    let is_root_shape = lease.depth == 0 && lease.parent_lease_id.is_none();
    let is_child_shape = lease.depth > 0 && lease.parent_lease_id.is_some();
    if !(is_root_shape || is_child_shape) {
        return Err(DelegationError::BrokenChain {
            expected: None,
            actual: lease.lease_id.clone(),
        });
    }
    if lease.representation_digest.trim().is_empty() {
        return Err(DelegationError::RepresentationMismatch {
            expected: "non-empty sha384 digest".to_string(),
            actual: "empty".to_string(),
        });
    }
    Ok(())
}

/// Validates a single capability lease for structure, validity, epoch, revocation,
/// and optional signature.
///
/// Passing `public_key = None` performs structural, temporal, and revocation inspection
/// only. Authority-bearing callers MUST pass `Some(key)`.
pub fn validate_lease(
    lease: &CapabilityLease,
    now: u64,
    registry: Option<&RevocationRegistry>,
    public_key: Option<&str>,
) -> Result<(), DelegationError> {
    check_lease_structure(lease)?;
    if now < lease.issued_at {
        return Err(DelegationError::LeasePremature {
            now,
            issued_at: lease.issued_at,
        });
    }
    if now > lease.expires_at {
        return Err(DelegationError::LeaseExpired {
            now,
            expires_at: lease.expires_at,
        });
    }
    if let Some(reg) = registry {
        if lease.revocation_epoch < reg.current_epoch {
            return Err(DelegationError::RevocationEpochExpired {
                lease_epoch: lease.revocation_epoch,
                current_epoch: reg.current_epoch,
            });
        }
        if reg.is_revoked(lease) {
            return Err(DelegationError::LeaseRevoked {
                lease_id: lease.lease_id.clone(),
            });
        }
    }
    if let Some(pk) = public_key {
        let sig = lease
            .signature
            .as_ref()
            .ok_or_else(|| DelegationError::MissingSignature(lease.lease_id.clone()))?;
        let msg = lease_signing_bytes(lease)?;
        verify_receipt_signature(&msg, sig, pk)
            .map_err(|e| DelegationError::Signature(e.to_string()))?;
    }
    Ok(())
}

/// Checks that `child` is a well-formed, attenuated delegation of `parent`.
fn check_link(parent: &CapabilityLease, child: &CapabilityLease) -> Result<(), DelegationError> {
    if child.parent_lease_id.as_deref() != Some(&parent.lease_id) {
        return Err(DelegationError::BrokenChain {
            expected: Some(parent.lease_id.clone()),
            actual: child.lease_id.clone(),
        });
    }
    if child.principal != parent.delegatee {
        return Err(DelegationError::BrokenChain {
            expected: Some(parent.delegatee.clone()),
            actual: child.principal.clone(),
        });
    }
    check_link_bounds(parent, child)?;

    if let Err(cap) = is_attenuated(&child.capabilities, &parent.capabilities) {
        return Err(DelegationError::CapabilityEscalation { requested: cap });
    }
    if !parent.authority_ceiling.permits(child.authority_ceiling) {
        return Err(DelegationError::AuthorityCeilingEscalation {
            child: child.authority_ceiling,
            parent: parent.authority_ceiling,
        });
    }
    if child.representation_digest.trim().is_empty() {
        return Err(DelegationError::RepresentationMismatch {
            expected: parent.representation_digest.clone(),
            actual: "empty".to_string(),
        });
    }
    Ok(())
}

fn check_link_bounds(
    parent: &CapabilityLease,
    child: &CapabilityLease,
) -> Result<(), DelegationError> {
    if child.depth != parent.depth + 1 {
        return Err(DelegationError::MaxDepthExceeded {
            depth: child.depth,
            max_depth: parent.max_depth,
        });
    }
    if child.max_depth > parent.max_depth {
        return Err(DelegationError::MaxDepthExceeded {
            depth: child.max_depth,
            max_depth: parent.max_depth,
        });
    }
    if child.depth > child.max_depth {
        return Err(DelegationError::MaxDepthExceeded {
            depth: child.depth,
            max_depth: child.max_depth,
        });
    }
    if child.expires_at > parent.expires_at {
        return Err(DelegationError::LeaseExpired {
            now: child.expires_at,
            expires_at: parent.expires_at,
        });
    }
    if child.issued_at < parent.issued_at {
        return Err(DelegationError::LeasePremature {
            now: child.issued_at,
            issued_at: parent.issued_at,
        });
    }
    if child.revocation_epoch < parent.revocation_epoch {
        return Err(DelegationError::RevocationEpochExpired {
            lease_epoch: child.revocation_epoch,
            current_epoch: parent.revocation_epoch,
        });
    }
    Ok(())
}

/// Validates an entire recursive delegation chain from root to leaf.
///
/// Passing `root_public_key = None` performs structural, temporal, and revocation inspection
/// only. Authority-bearing callers MUST pass `Some(key)` or use [`validate_chain_with_keys`].
pub fn validate_chain(
    chain: &[CapabilityLease],
    now: u64,
    registry: Option<&RevocationRegistry>,
    root_public_key: Option<&str>,
) -> Result<(), DelegationError> {
    if chain.is_empty() {
        return Err(DelegationError::BrokenChain {
            expected: None,
            actual: "empty_chain".to_string(),
        });
    }

    let root = &chain[0];
    if root.parent_lease_id.is_some() || root.depth != 0 {
        return Err(DelegationError::BrokenChain {
            expected: None,
            actual: root.lease_id.clone(),
        });
    }

    validate_lease(root, now, registry, root_public_key)?;

    for i in 1..chain.len() {
        let parent = &chain[i - 1];
        let child = &chain[i];
        check_link(parent, child)?;
        validate_lease(child, now, registry, root_public_key)?;
    }

    Ok(())
}

/// Validates an entire recursive delegation chain with per-hop verification keys.
pub fn validate_chain_with_keys(
    chain: &[CapabilityLease],
    now: u64,
    registry: Option<&RevocationRegistry>,
    hop_public_keys: &[&str],
) -> Result<(), DelegationError> {
    if chain.is_empty() {
        return Err(DelegationError::BrokenChain {
            expected: None,
            actual: "empty_chain".to_string(),
        });
    }
    if hop_public_keys.len() != chain.len() {
        return Err(DelegationError::Signature(format!(
            "expected {} hop verification keys, got {}",
            chain.len(),
            hop_public_keys.len()
        )));
    }
    let root = &chain[0];
    if root.parent_lease_id.is_some() || root.depth != 0 {
        return Err(DelegationError::BrokenChain {
            expected: None,
            actual: root.lease_id.clone(),
        });
    }

    validate_lease(root, now, registry, Some(hop_public_keys[0]))?;
    for i in 1..chain.len() {
        check_link(&chain[i - 1], &chain[i])?;
        validate_lease(&chain[i], now, registry, Some(hop_public_keys[i]))?;
    }
    Ok(())
}
