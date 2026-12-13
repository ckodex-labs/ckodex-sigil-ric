use super::types::TrustError;
use base64ct::{Base64, Encoding as _};
use sha2::{Digest as _, Sha256};
use sigil_core::signing::{EcdsaP384Signer, hex_digest, verifying_key_id_inline};

const PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_END: &str = "-----END PUBLIC KEY-----";
const UNCOMPRESSED_P384_SEC1_LEN: usize = 97;

/// RFC 5480 SubjectPublicKeyInfo DER header for NIST P-384 (`id-ecPublicKey`,
/// `secp384r1`) preceding a 97-byte uncompressed SEC1 point.
const P384_SPKI_HEADER: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// Compute lowercase hex SHA-256 over SPKI DER bytes extracted from SPKI PEM
/// or built from an RFC 5480 P-384 SPKI header + uncompressed SEC1 point.
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if the input is not a valid P-384 key.
pub fn spki_key_id(public_key: &str) -> Result<String, TrustError> {
    let key_id =
        verifying_key_id_inline(public_key).map_err(|_| TrustError::InvalidKey(String::new()))?;
    let der = extract_spki_der(public_key, &key_id)?;
    let digest = Sha256::digest(&der);
    Ok(hex_digest(&digest))
}

/// Compute the `spki_key_id` for an [`EcdsaP384Signer`].
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if the key fails SPKI derivation.
pub fn spki_key_id_for_signer(signer: &EcdsaP384Signer) -> Result<String, TrustError> {
    spki_key_id(&signer.verification_key_hex())
}

/// Compute the `spki_key_id` for an SPKI PEM public key.
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if `pem` is not a valid P-384 SPKI PEM.
pub fn spki_key_id_for_public_key_pem(pem: &str) -> Result<String, TrustError> {
    let trimmed = pem.trim();
    if !trimmed.starts_with(PEM_BEGIN) || !trimmed.ends_with(PEM_END) {
        return Err(TrustError::InvalidKey(String::new()));
    }
    spki_key_id(trimmed)
}

/// Compute the `spki_key_id` for an [`sigil_core::AwsLcP384Signer`].
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if the key fails SPKI derivation.
#[cfg(feature = "aws-lc-p384")]
pub fn spki_key_id_for_aws_lc_signer(
    signer: &sigil_core::AwsLcP384Signer,
) -> Result<String, TrustError> {
    spki_key_id(&signer.verification_key_hex())
}

fn extract_spki_der(public_key: &str, err_id: &str) -> Result<Vec<u8>, TrustError> {
    let trimmed = public_key.trim();
    if let Some(rest) = trimmed.strip_prefix(PEM_BEGIN)
        && let Some(body) = rest.strip_suffix(PEM_END)
    {
        let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        let der =
            Base64::decode_vec(&compact).map_err(|_| TrustError::InvalidKey(err_id.to_string()))?;
        return Ok(der);
    }
    let point = decode_hex(trimmed).ok_or_else(|| TrustError::InvalidKey(err_id.to_string()))?;
    if point.len() != UNCOMPRESSED_P384_SEC1_LEN || point[0] != 0x04 {
        return Err(TrustError::InvalidKey(err_id.to_string()));
    }
    let mut der = Vec::with_capacity(P384_SPKI_HEADER.len() + point.len());
    der.extend_from_slice(&P384_SPKI_HEADER);
    der.extend_from_slice(&point);
    Ok(der)
}

fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    let bytes = raw.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| {
            let hi = (pair[0] as char).to_digit(16)?;
            let lo = (pair[1] as char).to_digit(16)?;
            u8::try_from((hi << 4) | lo).ok()
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spki_key_id_for_public_key_pem_matches_signer_and_rejects_non_pem() {
        let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("signer");
        let pem = signer.public_key_pem().expect("spki pem");
        let expected = spki_key_id_for_signer(&signer).expect("spki");
        assert_eq!(spki_key_id_for_public_key_pem(&pem), Ok(expected));
        assert!(spki_key_id_for_public_key_pem(&signer.verification_key_hex()).is_err());
    }

    #[cfg(feature = "aws-lc-p384")]
    #[test]
    fn spki_key_id_for_aws_lc_signer_matches_pure_rust() {
        let scalar = [42u8; 48];
        let rust_signer = EcdsaP384Signer::from_private_key_bytes(&scalar).expect("rust");
        let aws_signer = sigil_core::AwsLcP384Signer::from_private_key_bytes(&scalar).expect("aws");
        assert_eq!(
            spki_key_id_for_aws_lc_signer(&aws_signer),
            spki_key_id_for_signer(&rust_signer)
        );
    }
}
