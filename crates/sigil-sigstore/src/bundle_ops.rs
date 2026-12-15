use crate::bundle_types::*;
use crate::error::*;
use base64::Engine as _;
use sha2::{Digest as _, Sha384};
use sigil_core::signing::SignatureVerifyError;

pub fn build_bundle(
    message: &[u8],
    signature: &[u8],
    certificate_chain_der: &[u8],
) -> Result<SigstoreBundle, SigstoreError> {
    let certificates = split_der_chain(certificate_chain_der)?
        .into_iter()
        .map(|der| BundleCertificate {
            raw_bytes: base64::engine::general_purpose::STANDARD.encode(der),
        })
        .collect();
    let mut hasher = Sha384::new();
    hasher.update(message);
    Ok(SigstoreBundle {
        media_type: BUNDLE_MEDIA_TYPE.to_string(),
        verification_material: BundleVerificationMaterial {
            x509_certificate_chain: BundleX509Chain { certificates },
        },
        message_signature: BundleMessageSignature {
            message_digest: BundleMessageDigest {
                algorithm: "SHA2_384".to_string(),
                digest: base64::engine::general_purpose::STANDARD.encode(hasher.finalize()),
            },
            signature: base64::engine::general_purpose::STANDARD.encode(signature),
        },
    })
}

/// Split a concatenated DER chain (leaf first) into individual certificates
/// by parsing each SEQUENCE length. The Fulcio response concatenates DER
/// blobs without framing, so length-walking is required.
fn split_der_chain(der: &[u8]) -> Result<Vec<Vec<u8>>, SigstoreError> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < der.len() {
        let rest = &der[cursor..];
        // SEQUENCE tag (0x30) + DER length.
        if rest.first() != Some(&0x30) {
            return Err(SigstoreError::Fulcio(
                "certificate chain is not a DER SEQUENCE sequence".to_string(),
            ));
        }
        let (length, header_len) = decode_der_length(rest)?;
        let total = header_len + length;
        if cursor + total > der.len() {
            return Err(SigstoreError::Fulcio(
                "certificate chain truncated".to_string(),
            ));
        }
        out.push(rest[..total].to_vec());
        cursor += total;
    }
    if out.is_empty() {
        return Err(SigstoreError::Fulcio("empty certificate chain".to_string()));
    }
    Ok(out)
}

/// Decode a DER length field (short or long form). Returns (length, header bytes).
fn decode_der_length(bytes: &[u8]) -> Result<(usize, usize), SigstoreError> {
    let first = *bytes
        .get(1)
        .ok_or(SigstoreError::Fulcio("truncated DER".to_string()))?;
    if first < 0x80 {
        Ok((first as usize, 2))
    } else {
        let num_bytes = (first & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || bytes.len() < 2 + num_bytes {
            return Err(SigstoreError::Fulcio("invalid DER length".to_string()));
        }
        let mut length = 0usize;
        for byte in &bytes[2..2 + num_bytes] {
            length = (length << 8) | *byte as usize;
        }
        Ok((length, 2 + num_bytes))
    }
}

fn verify_message_digest(
    bundle: &SigstoreBundle,
    message: &[u8],
) -> Result<(), SignatureVerifyError> {
    #[cfg(feature = "legacy-public-sigstore-p256")]
    use sha2::Sha256;
    use sha2::{Digest as _, Sha384};
    let expected = base64::engine::general_purpose::STANDARD
        .decode(&bundle.message_signature.message_digest.digest)
        .map_err(|_| SignatureVerifyError::InvalidSignature)?;
    let actual: Vec<u8> = match bundle.message_signature.message_digest.algorithm.as_str() {
        #[cfg(feature = "legacy-public-sigstore-p256")]
        "SHA2_256" | "sha256" => Sha256::digest(message).to_vec(),
        "SHA2_384" | "sha384" => Sha384::digest(message).to_vec(),
        other => {
            return Err(SignatureVerifyError::UnsupportedAlgorithm(
                other.to_string(),
            ));
        }
    };
    if actual != expected {
        return Err(SignatureVerifyError::Mismatch);
    }
    Ok(())
}

/// Verify a Sigstore bundle against the expected message: binds `message_digest`
/// to `message` and verifies the bundle signature (P-256 or P-384, ASN.1 DER
/// or raw `r||s`) against the leaf certificate's SPKI public key.
pub fn verify_bundle(bundle: &SigstoreBundle, message: &[u8]) -> Result<(), SignatureVerifyError> {
    use der::{Decode, Encode};

    if bundle.media_type != BUNDLE_MEDIA_TYPE {
        return Err(SignatureVerifyError::UnsupportedAlgorithm(
            bundle.media_type.clone(),
        ));
    }
    verify_message_digest(bundle, message)?;

    let leaf = bundle
        .verification_material
        .x509_certificate_chain
        .certificates
        .first()
        .ok_or(SignatureVerifyError::InvalidKey)?;
    let leaf_der = base64::engine::general_purpose::STANDARD
        .decode(&leaf.raw_bytes)
        .map_err(|_| SignatureVerifyError::InvalidKey)?;

    let certificate = x509_cert::certificate::Certificate::from_der(&leaf_der)
        .map_err(|_| SignatureVerifyError::InvalidKey)?;
    let spki_der = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|_| SignatureVerifyError::InvalidKey)?;

    let sig_bytes = base64::engine::general_purpose::STANDARD
        .decode(&bundle.message_signature.signature)
        .map_err(|_| SignatureVerifyError::InvalidSignature)?;
    crate::trust::verify_ecdsa_spki_or_sec1(&spki_der, message, &sig_bytes).map_err(|err| {
        if err.contains("key") || err.contains("SPKI") || err.contains("point") {
            SignatureVerifyError::InvalidKey
        } else if err.contains("signature parse") {
            SignatureVerifyError::InvalidSignature
        } else {
            SignatureVerifyError::Mismatch
        }
    })
}
