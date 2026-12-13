use super::{sign_message_into, validate_chain_with_keys, validate_lease};
use crate::delegation::replay::ReplayCache;
use crate::delegation::types::{
    AgentEnvelope, CapabilityLease, DelegationError, RevocationRegistry,
};
use crate::signing::{ReceiptSigner, hex_digest, verify_receipt_signature};
use crate::types::RepresentationReceipt;
use sha2::{Digest, Sha384};

fn envelope_signing_bytes(envelope: &AgentEnvelope) -> Result<Vec<u8>, DelegationError> {
    match envelope.signing_version {
        1 => Ok(envelope.canonical_message().into_bytes()),
        2 => envelope.canonical_message_v2(),
        version => Err(DelegationError::UnsupportedSigningVersion { version }),
    }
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
