use crate::trust::chain::{
    check_oidc_issuer, check_san_identity, check_validity_at, validate_chain,
};
use crate::trust::fetch::parse_cert;
use crate::trust::rekor::{verify_inclusion_proof, verify_rekor_entry_binding, verify_rekor_set};
use crate::trust::sct::verify_embedded_scts;
use crate::trust::types::{RekorEntry, TrustError, TrustRoot};
use crate::{BUNDLE_MEDIA_TYPE, SigstoreBundle};
use base64::Engine as _;

pub fn verify_bundle_with_trust(
    bundle: &SigstoreBundle,
    message: &[u8],
    trust: &TrustRoot,
    rekor_entry: &RekorEntry,
    expected_identity: &str,
) -> Result<(), TrustError> {
    verify_bundle_with_trust_and_issuer(
        bundle,
        message,
        trust,
        rekor_entry,
        expected_identity,
        None,
    )
}

/// Full keyless verification of a Sigstore bundle against a pinned trust root,
/// with optional OIDC issuer pinning.
pub fn verify_bundle_with_trust_and_issuer(
    bundle: &SigstoreBundle,
    message: &[u8],
    trust: &TrustRoot,
    rekor_entry: &RekorEntry,
    expected_identity: &str,
    expected_issuer: Option<&str>,
) -> Result<(), TrustError> {
    if bundle.media_type != BUNDLE_MEDIA_TYPE {
        return Err(TrustError::MediaType {
            expected: BUNDLE_MEDIA_TYPE.to_string(),
            got: bundle.media_type.clone(),
        });
    }
    crate::verify_bundle(bundle, message)
        .map_err(|e| TrustError::SignatureFailed(format!("{e:?}")))?;
    let chain_der = decode_bundle_chain(bundle)?;
    let full_chain = validate_chain(&chain_der, trust, rekor_entry.integrated_time)?;
    let leaf_cert = parse_cert(&chain_der[0])?;
    let issuer = full_chain
        .get(1)
        .ok_or_else(|| TrustError::ChainValidation("no issuer for leaf".into()))?;
    verify_embedded_scts(&leaf_cert, issuer, trust)?;
    check_san_identity(&leaf_cert, expected_identity)?;
    if let Some(oidc_issuer) = expected_issuer {
        check_oidc_issuer(&leaf_cert, oidc_issuer)?;
    }
    check_validity_at(&leaf_cert, rekor_entry.integrated_time)?;
    verify_rekor_transparency(bundle, message, trust, rekor_entry)
}

fn decode_bundle_chain(bundle: &SigstoreBundle) -> Result<Vec<Vec<u8>>, TrustError> {
    let chain_der: Vec<Vec<u8>> = bundle
        .verification_material
        .x509_certificate_chain
        .certificates
        .iter()
        .map(|c| {
            base64::engine::general_purpose::STANDARD
                .decode(&c.raw_bytes)
                .map_err(|_| TrustError::CertParse("base64 decode failed".to_string()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if chain_der.is_empty() {
        return Err(TrustError::EmptyChain);
    }
    Ok(chain_der)
}

fn resolve_rekor_key<'a>(trust: &'a TrustRoot, log_id: &str) -> Result<&'a [u8], TrustError> {
    if let Some((_, key)) = trust.rekor_keys.iter().find(|(id, _)| id == log_id) {
        return Ok(key);
    }
    if log_id == trust.rekor_log_id {
        return Ok(&trust.rekor_public_key);
    }
    Err(TrustError::LogIdMismatch {
        expected: trust.rekor_log_id.clone(),
        got: log_id.to_string(),
    })
}

fn verify_rekor_transparency(
    bundle: &SigstoreBundle,
    message: &[u8],
    trust: &TrustRoot,
    rekor_entry: &RekorEntry,
) -> Result<(), TrustError> {
    let rekor_key = resolve_rekor_key(trust, &rekor_entry.log_id)?;
    let set_b64 = rekor_entry
        .signed_entry_timestamp
        .as_deref()
        .ok_or(TrustError::MissingSet)?;
    verify_rekor_set(rekor_entry, set_b64, rekor_key)?;
    let proof = rekor_entry
        .inclusion_proof
        .as_ref()
        .ok_or(TrustError::MissingInclusionProof)?;
    verify_inclusion_proof(rekor_entry, proof, Some(rekor_key), true)?;
    verify_rekor_entry_binding(rekor_entry, message, bundle)
}

/// Verify a cosign-produced bundle in the upstream wire format with optional OIDC issuer pinning.
pub fn verify_upstream_bundle_with_issuer(
    bundle_json: &str,
    message: &[u8],
    trust: &TrustRoot,
    expected_identity: &str,
    expected_issuer: Option<&str>,
) -> Result<(), TrustError> {
    let (bundle, rekor_entry) = crate::parse_upstream_bundle(bundle_json)
        .map_err(|e| TrustError::BundleUnsupported(format!("{e}")))?;
    verify_bundle_with_trust_and_issuer(
        &bundle,
        message,
        trust,
        &rekor_entry,
        expected_identity,
        expected_issuer,
    )
}

/// Verify a cosign-produced bundle in the upstream wire format — the JSON
/// a `sigstore`/`cosign` caller actually produces, including inline
/// `tlogEntries`. Parsed by `sigstore-types` and converted to the local
/// verification inputs (`parse_upstream_bundle`); all verification steps
/// above still apply.
pub fn verify_upstream_bundle(
    bundle_json: &str,
    message: &[u8],
    trust: &TrustRoot,
    expected_identity: &str,
) -> Result<(), TrustError> {
    verify_upstream_bundle_with_issuer(bundle_json, message, trust, expected_identity, None)
}
