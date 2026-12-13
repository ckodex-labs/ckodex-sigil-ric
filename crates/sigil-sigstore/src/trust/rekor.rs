use crate::SigstoreBundle;
use crate::trust::ecdsa::verify_ecdsa_spki_or_sec1;
use crate::trust::types::{InclusionProof, RekorEntry, TrustError};
use base64::Engine as _;
use sha2::{Digest as _, Sha256, Sha384};

pub(crate) fn verify_rekor_set(
    entry: &RekorEntry,
    set_b64: &str,
    rekor_public_key: &[u8],
) -> Result<(), TrustError> {
    let canonical = format!(
        r#"{{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}}"#,
        entry.body, entry.integrated_time, entry.log_id, entry.log_index
    );
    let set_bytes = base64::engine::general_purpose::STANDARD
        .decode(set_b64)
        .map_err(|e| TrustError::SetFailed(format!("base64 decode: {e}")))?;
    verify_ecdsa_spki_or_sec1(rekor_public_key, canonical.as_bytes(), &set_bytes)
        .map_err(|e| TrustError::SetFailed(format!("SET verify: {e}")))
}

/// Verify a Rekor inclusion proof per RFC 9162 §2.1.3.2 and signed checkpoint.
pub(crate) fn verify_inclusion_proof(
    entry: &RekorEntry,
    proof: &InclusionProof,
    rekor_public_key: Option<&[u8]>,
    require_checkpoint: bool,
) -> Result<(), TrustError> {
    if proof.tree_size == 0 {
        return Err(TrustError::InclusionProofFailed(
            "tree_size must be > 0".into(),
        ));
    }
    if proof.log_index >= proof.tree_size {
        return Err(TrustError::InclusionProofFailed(format!(
            "log_index {} >= tree_size {}",
            proof.log_index, proof.tree_size
        )));
    }
    if entry.log_index < 0 {
        return Err(TrustError::InclusionProofFailed(format!(
            "negative entry log_index {}",
            entry.log_index
        )));
    }
    let global_idx = entry.log_index as u64;
    if let Some(cp) = &proof.checkpoint {
        if proof.log_index > global_idx {
            return Err(TrustError::InclusionProofFailed(format!(
                "shard proof log_index {} > global entry log_index {}",
                proof.log_index, global_idx
            )));
        }
        verify_checkpoint(cp, proof, rekor_public_key)?;
    } else if require_checkpoint {
        return Err(TrustError::InclusionProofFailed(
            "missing signed checkpoint".into(),
        ));
    } else if proof.log_index != global_idx {
        return Err(TrustError::InclusionProofFailed(format!(
            "log_index mismatch: entry={}, proof={}",
            entry.log_index, proof.log_index
        )));
    }

    let body_bytes = base64::engine::general_purpose::STANDARD
        .decode(&entry.body)
        .map_err(|e| TrustError::InclusionProofFailed(format!("body decode: {e}")))?;
    let computed = walk_merkle_audit_path(&body_bytes, proof)?;
    let computed_hex = hex::encode(computed);
    if computed_hex != proof.root_hash {
        return Err(TrustError::InclusionProofFailed(format!(
            "root hash mismatch: computed {computed_hex}, expected {}",
            proof.root_hash
        )));
    }
    Ok(())
}

fn decode_hash_32(hash_b64: &str, idx: usize) -> Result<[u8; 32], TrustError> {
    let sibling = base64::engine::general_purpose::STANDARD
        .decode(hash_b64)
        .map_err(|e| TrustError::InclusionProofFailed(format!("hash[{idx}] decode: {e}")))?;
    sibling.try_into().map_err(|v: Vec<u8>| {
        TrustError::InclusionProofFailed(format!("hash[{idx}] length {} != 32", v.len()))
    })
}

fn hash_children(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

fn walk_merkle_audit_path(
    body_bytes: &[u8],
    proof: &InclusionProof,
) -> Result<[u8; 32], TrustError> {
    let mut leaf_hasher = Sha256::new();
    leaf_hasher.update([0x00]);
    leaf_hasher.update(body_bytes);
    let mut r: [u8; 32] = leaf_hasher.finalize().into();

    let mut fn_idx = proof.log_index;
    let mut sn = proof.tree_size - 1;
    let mut hashes = proof.hashes.iter().enumerate();
    while sn != 0 {
        if fn_idx == sn && (fn_idx & 1) == 0 {
            fn_idx >>= 1;
            sn >>= 1;
            continue;
        }
        let Some((i, hash_b64)) = hashes.next() else {
            return Err(TrustError::InclusionProofFailed(format!(
                "incomplete inclusion proof path (fn={fn_idx}, sn={sn})"
            )));
        };
        let sibling = decode_hash_32(hash_b64, i)?;
        r = if (fn_idx & 1) == 1 || fn_idx == sn {
            hash_children(&sibling, &r)
        } else {
            hash_children(&r, &sibling)
        };
        fn_idx >>= 1;
        sn >>= 1;
    }
    if hashes.next().is_some() {
        return Err(TrustError::InclusionProofFailed(
            "surplus hashes in inclusion proof".into(),
        ));
    }
    Ok(r)
}

fn verify_checkpoint(
    checkpoint: &str,
    proof: &InclusionProof,
    rekor_public_key: Option<&[u8]>,
) -> Result<(), TrustError> {
    let (note_raw, sigs_raw) = checkpoint
        .split_once("\n\n")
        .ok_or_else(|| TrustError::InclusionProofFailed("malformed checkpoint note".into()))?;
    let mut lines = note_raw.lines();
    let origin = lines
        .next()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| TrustError::InclusionProofFailed("checkpoint missing origin".into()))?;
    let _ = origin;
    let cp_size: u64 = lines
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| TrustError::InclusionProofFailed("checkpoint invalid tree size".into()))?;
    if cp_size != proof.tree_size {
        return Err(TrustError::InclusionProofFailed(format!(
            "checkpoint tree_size {cp_size} != proof {}",
            proof.tree_size
        )));
    }
    let cp_root_b64 = lines
        .next()
        .ok_or_else(|| TrustError::InclusionProofFailed("checkpoint missing root hash".into()))?;
    let cp_root = base64::engine::general_purpose::STANDARD
        .decode(cp_root_b64)
        .map_err(|e| TrustError::InclusionProofFailed(format!("checkpoint root base64: {e}")))?;
    if hex::encode(&cp_root) != proof.root_hash {
        return Err(TrustError::InclusionProofFailed(
            "checkpoint root hash mismatches proof root_hash".into(),
        ));
    }
    verify_checkpoint_signatures(note_raw, sigs_raw, rekor_public_key)
}

fn verify_checkpoint_signatures(
    note_raw: &str,
    sigs_raw: &str,
    rekor_public_key: Option<&[u8]>,
) -> Result<(), TrustError> {
    let payload = format!("{note_raw}\n");
    let mut found = false;
    for line in sigs_raw.lines().filter(|l| !l.trim().is_empty()) {
        let rest = line.strip_prefix("\u{2014} ").ok_or_else(|| {
            TrustError::InclusionProofFailed("invalid checkpoint signature".into())
        })?;
        let sig_b64 = rest.rsplit(' ').next().unwrap_or("");
        let raw = base64::engine::general_purpose::STANDARD
            .decode(sig_b64)
            .map_err(|e| TrustError::InclusionProofFailed(format!("checkpoint sig base64: {e}")))?;
        if raw.len() <= 4 {
            return Err(TrustError::InclusionProofFailed(
                "checkpoint signature too short".into(),
            ));
        }
        if let Some(pk) = rekor_public_key {
            if verify_ecdsa_spki_or_sec1(pk, payload.as_bytes(), &raw[4..]).is_ok() {
                found = true;
            }
        } else {
            found = true;
        }
    }
    if found {
        Ok(())
    } else {
        Err(TrustError::InclusionProofFailed(
            "no valid checkpoint signature matched Rekor key".into(),
        ))
    }
}

fn decode_logged_leaf_cert_der(body: &serde_json::Value) -> Result<Vec<u8>, TrustError> {
    use der::Decode as _;
    let content_b64 = body
        .pointer("/spec/signature/publicKey/content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| {
            TrustError::RekorBinding("missing spec.signature.publicKey.content".into())
        })?;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(content_b64)
        .map_err(|e| TrustError::RekorBinding(format!("logged cert base64: {e}")))?;
    if let Ok(text) = std::str::from_utf8(&raw)
        && text.contains("BEGIN CERTIFICATE")
    {
        let certs = crate::trust::fetch::decode_pem_certificates(text)
            .map_err(|e| TrustError::RekorBinding(format!("logged cert PEM: {e}")))?;
        return certs
            .into_iter()
            .next()
            .ok_or_else(|| TrustError::RekorBinding("empty logged cert PEM".into()));
    }
    x509_cert::certificate::Certificate::from_der(&raw)
        .map_err(|e| TrustError::RekorBinding(format!("logged cert DER: {e}")))?;
    Ok(raw)
}

fn verify_logged_cert_matches_bundle(
    body: &serde_json::Value,
    bundle: &SigstoreBundle,
) -> Result<(), TrustError> {
    let leaf_b64 = bundle
        .verification_material
        .x509_certificate_chain
        .certificates
        .first()
        .map(|c| c.raw_bytes.as_str())
        .ok_or_else(|| TrustError::RekorBinding("bundle missing leaf certificate".into()))?;
    let bundle_leaf_der = base64::engine::general_purpose::STANDARD
        .decode(leaf_b64)
        .map_err(|e| TrustError::RekorBinding(format!("bundle leaf decode: {e}")))?;
    let logged_cert_der = decode_logged_leaf_cert_der(body)?;
    if logged_cert_der != bundle_leaf_der {
        return Err(TrustError::RekorBinding(
            "logged Rekor certificate does not match bundle leaf certificate".into(),
        ));
    }
    Ok(())
}

pub(crate) fn verify_rekor_entry_binding(
    entry: &RekorEntry,
    message: &[u8],
    bundle: &SigstoreBundle,
) -> Result<(), TrustError> {
    let body_bytes = base64::engine::general_purpose::STANDARD
        .decode(&entry.body)
        .map_err(|e| TrustError::RekorBinding(format!("body decode: {e}")))?;
    let body: serde_json::Value = serde_json::from_slice(&body_bytes)
        .map_err(|e| TrustError::RekorBinding(format!("body JSON: {e}")))?;
    if body.pointer("/kind").and_then(|v| v.as_str()) != Some("hashedrekord") {
        return Err(TrustError::RekorBinding(
            "unsupported Rekor entry kind (expected hashedrekord)".into(),
        ));
    }
    let alg = body
        .pointer("/spec/data/hash/algorithm")
        .and_then(|v| v.as_str())
        .ok_or_else(|| TrustError::RekorBinding("missing spec.data.hash.algorithm".into()))?;
    let expected_hash = match alg {
        "sha256" => hex::encode(Sha256::digest(message)),
        "sha384" => hex::encode(Sha384::digest(message)),
        other => {
            return Err(TrustError::RekorBinding(format!(
                "unsupported Rekor hash algorithm: {other}"
            )));
        }
    };
    let entry_hash = body
        .pointer("/spec/data/hash/value")
        .and_then(|v| v.as_str())
        .ok_or_else(|| TrustError::RekorBinding("missing spec.data.hash.value".into()))?;
    if entry_hash != expected_hash {
        return Err(TrustError::RekorBinding(format!(
            "artifact hash mismatch: entry={entry_hash}, expected={expected_hash}"
        )));
    }
    let entry_sig = body
        .pointer("/spec/signature/content")
        .and_then(|v| v.as_str())
        .ok_or_else(|| TrustError::RekorBinding("missing spec.signature.content".into()))?;
    if entry_sig != bundle.message_signature.signature {
        return Err(TrustError::RekorBinding(
            "signature content mismatch: entry references a different signature".into(),
        ));
    }
    verify_logged_cert_matches_bundle(&body, bundle)
}
