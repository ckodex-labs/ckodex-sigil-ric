use crate::delegation::replay::ReplayCache;
use crate::delegation::types::*;
use crate::signing::{ReceiptSignature, ReceiptSigner, hex_digest, verify_receipt_signature};
use crate::types::RepresentationReceipt;
use sha2::{Digest, Sha384};

fn lease_signing_bytes(lease: &CapabilityLease) -> Result<Vec<u8>, DelegationError> {
    match lease.signing_version {
        1 => Ok(lease.canonical_message().into_bytes()),
        2 => lease.canonical_message_v2(),
        version => Err(DelegationError::UnsupportedSigningVersion { version }),
    }
}

fn envelope_signing_bytes(envelope: &AgentEnvelope) -> Result<Vec<u8>, DelegationError> {
    match envelope.signing_version {
        1 => Ok(envelope.canonical_message().into_bytes()),
        2 => envelope.canonical_message_v2(),
        version => Err(DelegationError::UnsupportedSigningVersion { version }),
    }
}

fn sign_message_into(msg: &[u8], signer: &dyn ReceiptSigner) -> ReceiptSignature {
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

/// Creates a v2 agent wire envelope signed with domain-separated JCS canonical JSON.
#[allow(clippy::too_many_arguments)]
pub fn create_envelope_v2(
    envelope_id: impl Into<String>,
    lease: CapabilityLease,
    receipt: RepresentationReceipt,
    payload: impl Into<String>,
    envelope_nonce: Option<String>,
    audience: Option<String>,
    not_before: Option<u64>,
    expires_at: Option<u64>,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<AgentEnvelope, DelegationError> {
    let mut envelope = AgentEnvelope {
        envelope_id: envelope_id.into(),
        lease,
        receipt,
        payload: payload.into(),
        signature: None,
        signing_version: 2,
        envelope_nonce,
        audience,
        not_before,
        expires_at,
    };
    if let Some(s) = signer {
        let msg = envelope.canonical_message_v2()?;
        envelope.signature = Some(sign_message_into(&msg, s));
    }
    Ok(envelope)
}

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

fn parse_normalization(
    normalization: &str,
) -> Result<crate::policy::Normalization, DelegationError> {
    match normalization {
        "nfc" => Ok(crate::policy::Normalization::Nfc),
        "nfkc" => Ok(crate::policy::Normalization::Nfkc),
        "none" => Ok(crate::policy::Normalization::None),
        other => Err(DelegationError::RepresentationMismatch {
            expected: "nfc|nfkc|none".to_string(),
            actual: other.to_string(),
        }),
    }
}

fn digest_graphemes(graphemes: &[crate::types::Grapheme]) -> String {
    let mut hasher = Sha384::new();
    for g in graphemes {
        hasher.update(g.text.as_bytes());
    }
    hex_digest(&hasher.finalize())
}

/// Computes the canonical SHA-384 digest for `payload` under `normalization`
/// (`"nfc"`, `"nfkc"`, or `"none"`), matching kernel `Sigil` intake.
pub fn canonical_digest_for_payload(
    payload: &str,
    normalization: &str,
) -> Result<String, DelegationError> {
    let norm = parse_normalization(normalization)?;
    let graphemes = crate::intake::graphemes_for_text(payload, 0, norm);
    Ok(digest_graphemes(&graphemes))
}

/// Verifies that `payload` matches `receipt.canonical_digest` under `receipt.normalization`,
/// including receipts emitted under `InvisibleCharPolicy::Strip` when `receipt.raw_digest`
/// matches the raw payload bytes.
pub fn payload_matches_receipt(
    payload: &str,
    receipt: &crate::types::RepresentationReceipt,
) -> Result<(), DelegationError> {
    if receipt.digest_algorithm != "sha384" {
        return Err(DelegationError::RepresentationMismatch {
            expected: "sha384".to_string(),
            actual: receipt.digest_algorithm.clone(),
        });
    }
    let norm = parse_normalization(&receipt.normalization)?;
    let graphemes = crate::intake::graphemes_for_text(payload, 0, norm);
    let norm_digest = digest_graphemes(&graphemes);
    if norm_digest == receipt.canonical_digest {
        return Ok(());
    }
    if crate::signing::sha384_hex(payload.as_bytes()) == receipt.raw_digest {
        let stripped = crate::intake::strip_invisible_graphemes(graphemes);
        if digest_graphemes(&stripped) == receipt.canonical_digest {
            return Ok(());
        }
    }
    Err(DelegationError::RepresentationMismatch {
        expected: receipt.canonical_digest.clone(),
        actual: norm_digest,
    })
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

fn check_envelope_metadata(envelope: &AgentEnvelope, now: u64) -> Result<(), DelegationError> {
    if envelope.signing_version != 1 && envelope.signing_version != 2 {
        return Err(DelegationError::UnsupportedSigningVersion {
            version: envelope.signing_version,
        });
    }
    if let Some(not_before) = envelope.not_before
        && now < not_before
    {
        return Err(DelegationError::EnvelopeNotYetValid { now, not_before });
    }
    if let Some(expires_at) = envelope.expires_at
        && now > expires_at
    {
        return Err(DelegationError::EnvelopeExpired { now, expires_at });
    }
    Ok(())
}

fn verify_envelope_binding_and_sig(
    envelope: &AgentEnvelope,
    receipt_public_key: Option<&str>,
    envelope_public_key: Option<&str>,
) -> Result<(), DelegationError> {
    if envelope.lease.representation_digest != envelope.receipt.canonical_digest {
        return Err(DelegationError::RepresentationMismatch {
            expected: envelope.lease.representation_digest.clone(),
            actual: envelope.receipt.canonical_digest.clone(),
        });
    }
    payload_matches_receipt(&envelope.payload, &envelope.receipt)?;
    if let Some(rec_pk) = receipt_public_key {
        crate::receipt::verify_receipt(&envelope.receipt, rec_pk)
            .map_err(|e| DelegationError::Signature(format!("receipt verification failed: {e}")))?;
    }
    if let Some(env_pk) = envelope_public_key {
        let sig = envelope
            .signature
            .as_ref()
            .ok_or_else(|| DelegationError::Signature("missing envelope signature".to_string()))?;
        let msg = envelope_signing_bytes(envelope)?;
        verify_receipt_signature(&msg, sig, env_pk)
            .map_err(|e| DelegationError::Signature(e.to_string()))?;
    }
    Ok(())
}

/// Validates an agent wire envelope, binding the active lease to the representation receipt.
///
/// Passing `public_key = None` performs structural, temporal, revocation, and payload-digest
/// inspection only. Authority-bearing callers MUST pass `Some(key)` or use
/// [`validate_envelope_in_chain`].
pub fn validate_envelope(
    envelope: &AgentEnvelope,
    now: u64,
    registry: Option<&RevocationRegistry>,
    public_key: Option<&str>,
) -> Result<(), DelegationError> {
    check_envelope_metadata(envelope, now)?;
    if public_key.is_some()
        && (envelope.lease.depth > 0 || envelope.lease.parent_lease_id.is_some())
    {
        return Err(DelegationError::BrokenChain {
            expected: None,
            actual: format!(
                "{} is a delegated lease (depth {}); use validate_envelope_in_chain",
                envelope.lease.lease_id, envelope.lease.depth
            ),
        });
    }

    validate_lease(&envelope.lease, now, registry, public_key)?;
    verify_envelope_binding_and_sig(envelope, public_key, public_key)
}

/// Validates an agent envelope with audience binding, temporal bounds, and
/// bounded nonce replay protection.
pub fn validate_envelope_with_replay(
    envelope: &AgentEnvelope,
    now: u64,
    registry: Option<&RevocationRegistry>,
    public_key: Option<&str>,
    expected_audience: Option<&str>,
    replay_cache: &mut ReplayCache,
) -> Result<(), DelegationError> {
    validate_envelope(envelope, now, registry, public_key)?;

    match (expected_audience, envelope.audience.as_deref()) {
        (Some(exp), Some(act)) if exp == act => {}
        (None, None) => {}
        _ => {
            return Err(DelegationError::AudienceMismatch {
                expected: expected_audience.map(str::to_string),
                actual: envelope.audience.clone(),
            });
        }
    }

    let nonce = envelope
        .envelope_nonce
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .ok_or(DelegationError::MissingEnvelopeNonce)?;

    let effective_expires = envelope
        .expires_at
        .map_or(envelope.lease.expires_at, |exp| {
            exp.min(envelope.lease.expires_at)
        });
    replay_cache.check_and_record(nonce, effective_expires, now)
}

/// Validates an agent envelope together with its full delegation chain to root
/// and separate receipt, hop, and envelope verification keys.
pub fn validate_envelope_in_chain(
    envelope: &AgentEnvelope,
    chain: &[CapabilityLease],
    now: u64,
    registry: Option<&RevocationRegistry>,
    receipt_public_key: &str,
    hop_public_keys: &[&str],
    envelope_public_key: &str,
) -> Result<(), DelegationError> {
    check_envelope_metadata(envelope, now)?;
    validate_chain_with_keys(chain, now, registry, hop_public_keys)?;
    if chain.last() != Some(&envelope.lease) {
        return Err(DelegationError::BrokenChain {
            expected: chain.last().map(|l| l.lease_id.clone()),
            actual: envelope.lease.lease_id.clone(),
        });
    }
    verify_envelope_binding_and_sig(
        envelope,
        Some(receipt_public_key),
        Some(envelope_public_key),
    )
}
