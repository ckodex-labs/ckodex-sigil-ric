use crate::delegation::types::{
    CapabilityLease, DelegationError, DelegationRequest, RootLeaseParams, is_attenuated,
};
use crate::signing::{ReceiptSignature, ReceiptSigner, hex_digest};
use sha2::{Digest, Sha384};

mod chain;
mod envelope;

pub use chain::{validate_chain, validate_chain_with_keys, validate_lease};
pub use envelope::{
    canonical_digest_for_payload, create_envelope_v2, payload_matches_receipt, validate_envelope,
    validate_envelope_in_chain, validate_envelope_with_replay,
};

pub(super) fn lease_signing_bytes(lease: &CapabilityLease) -> Result<Vec<u8>, DelegationError> {
    match lease.signing_version {
        1 => Ok(lease.canonical_message().into_bytes()),
        2 => lease.canonical_message_v2(),
        version => Err(DelegationError::UnsupportedSigningVersion { version }),
    }
}

pub(super) fn sign_message_into(msg: &[u8], signer: &dyn ReceiptSigner) -> ReceiptSignature {
    let sig_bytes = signer.sign(msg);
    ReceiptSignature {
        algorithm: signer.algorithm(),
        key_id: signer.key_id(),
        signature: hex_digest(&sig_bytes),
    }
}

/// Attaches a signature over the lease's canonical message when a signer is supplied.
fn sign_lease(
    lease: &mut CapabilityLease,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<(), DelegationError> {
    if let Some(s) = signer {
        let msg = lease_signing_bytes(lease)?;
        lease.signature = Some(sign_message_into(&msg, s));
    }
    Ok(())
}

fn build_root_lease(params: RootLeaseParams, signing_version: u32) -> CapabilityLease {
    let expires_at = params.issued_at.saturating_add(params.validity_seconds);
    let seed = format!(
        "root|{}|{}|{}|{}|{}",
        params.principal,
        params.delegatee,
        params.representation_digest,
        params.issued_at,
        expires_at
    );
    let mut hasher = Sha384::new();
    hasher.update(seed.as_bytes());
    let id_hash = hex_digest(&hasher.finalize());
    let lease_id = format!("lease_root_{}", &id_hash[..16]);

    CapabilityLease {
        lease_id,
        parent_lease_id: None,
        principal: params.principal,
        delegatee: params.delegatee,
        depth: 0,
        max_depth: params.max_depth,
        capabilities: params.capabilities,
        authority_ceiling: params.authority_ceiling,
        representation_digest: params.representation_digest,
        issued_at: params.issued_at,
        expires_at,
        revocation_epoch: params.revocation_epoch,
        signature: None,
        signing_version,
    }
}

/// Creates a new v1 root capability lease.
pub fn create_root_lease(
    params: RootLeaseParams,
    signer: Option<&dyn ReceiptSigner>,
) -> CapabilityLease {
    let mut lease = build_root_lease(params, 1);
    let _ = sign_lease(&mut lease, signer);
    lease
}

/// Creates a new v2 root capability lease signed with domain-separated JCS canonical JSON.
pub fn create_root_lease_v2(
    params: RootLeaseParams,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<CapabilityLease, DelegationError> {
    let mut lease = build_root_lease(params, 2);
    sign_lease(&mut lease, signer)?;
    Ok(lease)
}

/// Checks that `parent` may delegate `request` at `now`, in the order the errors are reported.
fn check_delegable(
    parent: &CapabilityLease,
    request: &DelegationRequest,
    now: u64,
) -> Result<(), DelegationError> {
    if now > parent.expires_at {
        return Err(DelegationError::LeaseExpired {
            now,
            expires_at: parent.expires_at,
        });
    }
    if now < parent.issued_at {
        return Err(DelegationError::LeasePremature {
            now,
            issued_at: parent.issued_at,
        });
    }

    let child_depth = parent.depth.saturating_add(1);
    if child_depth > parent.max_depth {
        return Err(DelegationError::MaxDepthExceeded {
            depth: parent.depth,
            max_depth: parent.max_depth,
        });
    }

    if request.representation_digest.trim().is_empty() {
        return Err(DelegationError::RepresentationMismatch {
            expected: parent.representation_digest.clone(),
            actual: "empty".to_string(),
        });
    }

    if let Err(unauthorized_cap) = is_attenuated(&request.capabilities, &parent.capabilities) {
        return Err(DelegationError::CapabilityEscalation {
            requested: unauthorized_cap,
        });
    }

    if !parent.authority_ceiling.permits(request.authority_ceiling) {
        return Err(DelegationError::AuthorityCeilingEscalation {
            child: request.authority_ceiling,
            parent: parent.authority_ceiling,
        });
    }

    Ok(())
}

fn build_child_lease(
    parent: &CapabilityLease,
    request: &DelegationRequest,
    now: u64,
    epoch: u64,
    signing_version: u32,
) -> Result<CapabilityLease, DelegationError> {
    if epoch < parent.revocation_epoch {
        return Err(DelegationError::RevocationEpochExpired {
            lease_epoch: epoch,
            current_epoch: parent.revocation_epoch,
        });
    }
    check_delegable(parent, request, now)?;
    let child_depth = parent.depth.saturating_add(1);
    let child_expires_at = now
        .saturating_add(request.validity_seconds)
        .min(parent.expires_at);

    let seed = format!(
        "child|{}|{}|{}|{}|{}",
        parent.lease_id, request.delegatee, request.representation_digest, now, child_expires_at
    );
    let mut hasher = Sha384::new();
    hasher.update(seed.as_bytes());
    let id_hash = hex_digest(&hasher.finalize());
    let lease_id = format!("lease_d{}_{}", child_depth, &id_hash[..16]);

    Ok(CapabilityLease {
        lease_id,
        parent_lease_id: Some(parent.lease_id.clone()),
        principal: parent.delegatee.clone(),
        delegatee: request.delegatee.clone(),
        depth: child_depth,
        max_depth: parent.max_depth,
        capabilities: request.capabilities.clone(),
        authority_ceiling: request.authority_ceiling,
        representation_digest: request.representation_digest.clone(),
        issued_at: now,
        expires_at: child_expires_at,
        revocation_epoch: epoch,
        signature: None,
        signing_version,
    })
}

/// Delegates an attenuated v1 child lease from an active parent lease.
pub fn delegate(
    parent: &CapabilityLease,
    request: &DelegationRequest,
    now: u64,
    epoch: u64,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<CapabilityLease, DelegationError> {
    let mut lease = build_child_lease(parent, request, now, epoch, 1)?;
    sign_lease(&mut lease, signer)?;
    Ok(lease)
}

/// Delegates an attenuated v2 child lease signed with domain-separated JCS canonical JSON.
pub fn delegate_v2(
    parent: &CapabilityLease,
    request: &DelegationRequest,
    now: u64,
    epoch: u64,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<CapabilityLease, DelegationError> {
    let mut lease = build_child_lease(parent, request, now, epoch, 2)?;
    sign_lease(&mut lease, signer)?;
    Ok(lease)
}
