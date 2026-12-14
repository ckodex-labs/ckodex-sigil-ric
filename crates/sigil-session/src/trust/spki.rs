use super::types::TrustError;
use sha2::{Digest as _, Sha256};
use sigil_core::signing::{EcdsaP384Signer, hex_digest, verifying_key_uncompressed_sec1_inline};

const PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_END: &str = "-----END PUBLIC KEY-----";

/// RFC 5480 SubjectPublicKeyInfo DER header for NIST P-384 (`id-ecPublicKey`,
/// `secp384r1`) preceding a 97-byte uncompressed SEC1 point.
const P384_SPKI_HEADER: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// Compute lowercase hex SHA-256 over the canonical 120-byte RFC 5480 P-384
/// SPKI DER encoding (`P384_SPKI_HEADER || uncompressed_sec1_97`).
///
/// Normalizing compressed SPKI PEMs to the canonical uncompressed SEC1 form
/// ensures identical `spki_key_id` values across compressed PEM, uncompressed
/// PEM, and SEC1 hex representations.
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if the input is not a valid P-384 key.
pub fn spki_key_id(public_key: &str) -> Result<String, TrustError> {
    let point = verifying_key_uncompressed_sec1_inline(public_key)
        .map_err(|_| TrustError::InvalidKey(String::new()))?;
    let mut der = Vec::with_capacity(P384_SPKI_HEADER.len() + point.len());
    der.extend_from_slice(&P384_SPKI_HEADER);
    der.extend_from_slice(&point);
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding as _};
    use sigil_core::signing::verifying_key_uncompressed_sec1_inline;

    #[test]
    fn spki_key_id_for_public_key_pem_matches_signer_and_rejects_non_pem() {
        let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("signer");
        let pem = signer.public_key_pem().expect("spki pem");
        let expected = spki_key_id_for_signer(&signer).expect("spki");
        assert_eq!(spki_key_id_for_public_key_pem(&pem), Ok(expected));
        assert!(spki_key_id_for_public_key_pem(&signer.verification_key_hex()).is_err());
    }

    #[test]
    fn spki_key_id_normalizes_compressed_p384_pem() {
        let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("signer");
        let expected = spki_key_id_for_signer(&signer).expect("spki");
        let sec1 = verifying_key_uncompressed_sec1_inline(&signer.verification_key_hex())
            .expect("uncompressed sec1");
        let parity = 0x02u8 | (sec1[96] & 1);
        let mut compressed_der = vec![
            0x30, 0x46, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x32, 0x00, parity,
        ];
        compressed_der.extend_from_slice(&sec1[1..49]);
        let b64 = Base64::encode_string(&compressed_der);
        let wrapped = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect::<Vec<_>>()
            .join("\n");
        let compressed_pem = format!("{PEM_BEGIN}\n{wrapped}\n{PEM_END}\n");
        assert_eq!(
            spki_key_id_for_public_key_pem(&compressed_pem),
            Ok(expected)
        );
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
