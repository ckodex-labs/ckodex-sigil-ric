//! Opt-in `aws-lc-rs` ECDSA P-384 / SHA-384 signing and verification backend
//! (Wave P.8 ADR-003 Option C).
//!
//! Preserves exact wire compatibility with [`super::EcdsaP384Signer`]:
//! - `algorithm()` = `"ecdsa-p384-sha384"`
//! - `signature` = 96-byte fixed `r || s`
//! - `key_id()` = first 8 bytes of `SHA-256(uncompressed_97_byte_sec1_point)` as 16 lowercase hex chars

use std::sync::Arc;

use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    ParsedPublicKey,
};
use der::Decode as _;
use p384::elliptic_curve::sec1::ToEncodedPoint as _;
use p384::pkcs8::DecodePublicKey as _;
use sha2::{Digest, Sha256};
use x509_cert::spki::SubjectPublicKeyInfoRef;
use zeroize::Zeroizing;

use super::pkcs8_enc::{
    DEFAULT_PBKDF2_ITERATIONS, decrypt_pkcs8_pem_to_der, encrypt_pkcs8_der_to_pem,
    is_encrypted_pkcs8_pem,
};
use super::{
    InvalidSigningKey, ReceiptSignature, ReceiptSigner, SignatureVerifyError, decode_hex,
    hex_digest,
};

const PRIVATE_KEY_LABEL: &str = "PRIVATE KEY";

const P384_SIGNATURE_LEN: usize = 96;
const P384_UNCOMPRESSED_POINT_LEN: usize = 97;

/// Constant-time / FIPS-capable ECDSA P-384 signer backed by `aws-lc-rs`.
#[derive(Clone)]
pub struct AwsLcP384Signer {
    key_pair: Arc<EcdsaKeyPair>,
    key_id: String,
}

impl std::fmt::Debug for AwsLcP384Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render key material.
        f.debug_struct("AwsLcP384Signer")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl ReceiptSigner for AwsLcP384Signer {
    fn algorithm(&self) -> String {
        "ecdsa-p384-sha384".to_string()
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        self.key_pair
            .sign(&rng, message)
            .expect("aws-lc-rs ECDSA P-384 signing failed")
            .as_ref()
            .to_vec()
    }
}

impl AwsLcP384Signer {
    fn from_key_pair(key_pair: EcdsaKeyPair) -> Result<Self, InvalidSigningKey> {
        let point = key_pair.public_key().as_ref();
        if point.len() != P384_UNCOMPRESSED_POINT_LEN || point[0] != 0x04 {
            return Err(InvalidSigningKey);
        }
        let key_id = key_id_from_sec1_point(point);
        Ok(Self {
            key_pair: Arc::new(key_pair),
            key_id,
        })
    }

    /// Generate a fresh P-384 key pair via `aws-lc-rs`.
    pub fn generate() -> Result<Self, InvalidSigningKey> {
        let key_pair = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_FIXED_SIGNING)
            .map_err(|_| InvalidSigningKey)?;
        Self::from_key_pair(key_pair)
    }

    /// Build a signer from a 48-byte big-endian P-384 private scalar.
    pub fn from_private_key_bytes(bytes: &[u8; 48]) -> Result<Self, InvalidSigningKey> {
        let secret = p384::SecretKey::from_slice(bytes).map_err(|_| InvalidSigningKey)?;
        let point = secret.public_key().to_encoded_point(false);
        let key_pair = EcdsaKeyPair::from_private_key_and_public_key(
            &ECDSA_P384_SHA384_FIXED_SIGNING,
            bytes,
            point.as_bytes(),
        )
        .map_err(|_| InvalidSigningKey)?;
        Self::from_key_pair(key_pair)
    }

    /// Load a signer from an unencrypted PKCS#8 PEM private key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, InvalidSigningKey> {
        let (label, der) =
            pem_rfc7468::decode_vec(pem.trim().as_bytes()).map_err(|_| InvalidSigningKey)?;
        let der = Zeroizing::new(der);
        if label != PRIVATE_KEY_LABEL {
            return Err(InvalidSigningKey);
        }
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &der)
            .map_err(|_| InvalidSigningKey)?;
        Self::from_key_pair(key_pair)
    }

    /// Load a signer from an encrypted PKCS#8 PEM (`ENCRYPTED PRIVATE KEY`).
    pub fn from_encrypted_pkcs8_pem(
        pem: &str,
        passphrase: &str,
    ) -> Result<Self, InvalidSigningKey> {
        let der = decrypt_pkcs8_pem_to_der(pem, passphrase)?;
        let key_pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_FIXED_SIGNING, &der)
            .map_err(|_| InvalidSigningKey)?;
        Self::from_key_pair(key_pair)
    }

    /// Load a signer from PKCS#8 PEM with explicit passphrase expectation.
    /// Fails closed if `passphrase` is `Some(_)` on an unencrypted PEM.
    pub fn from_pkcs8_pem_with_passphrase(
        pem: &str,
        passphrase: Option<&str>,
    ) -> Result<Self, InvalidSigningKey> {
        match (is_encrypted_pkcs8_pem(pem), passphrase) {
            (true, Some(pass)) => Self::from_encrypted_pkcs8_pem(pem, pass),
            (false, None) => Self::from_pkcs8_pem(pem),
            (true, None) | (false, Some(_)) => Err(InvalidSigningKey),
        }
    }

    /// Serialize the private key as unencrypted PKCS#8 v1 PEM.
    pub fn to_pkcs8_pem(&self) -> Result<String, InvalidSigningKey> {
        let doc = self.key_pair.to_pkcs8v1().map_err(|_| InvalidSigningKey)?;
        let der = Zeroizing::new(doc.as_ref().to_vec());
        pem_rfc7468::encode_string(PRIVATE_KEY_LABEL, pem_rfc7468::LineEnding::LF, &der)
            .map_err(|_| InvalidSigningKey)
    }

    /// Serialize the private key as PBES2 encrypted PKCS#8 PEM (AES-256-CBC + PBKDF2-HMAC-SHA384).
    pub fn to_encrypted_pkcs8_pem(&self, passphrase: &str) -> Result<String, InvalidSigningKey> {
        self.to_encrypted_pkcs8_pem_with_iterations(passphrase, DEFAULT_PBKDF2_ITERATIONS)
    }

    /// Serialize the private key as PBES2 encrypted PKCS#8 PEM with custom iteration count (`>= 10_000`).
    pub fn to_encrypted_pkcs8_pem_with_iterations(
        &self,
        passphrase: &str,
        iterations: u32,
    ) -> Result<String, InvalidSigningKey> {
        let doc = self.key_pair.to_pkcs8v1().map_err(|_| InvalidSigningKey)?;
        let der = Zeroizing::new(doc.as_ref().to_vec());
        encrypt_pkcs8_der_to_pem(&der, passphrase, iterations)
    }

    /// Serialize the verification key as SPKI PEM.
    pub fn public_key_pem(&self) -> Result<String, InvalidSigningKey> {
        let der = self
            .key_pair
            .public_key()
            .as_der()
            .map_err(|_| InvalidSigningKey)?;
        pem_rfc7468::encode_string("PUBLIC KEY", pem_rfc7468::LineEnding::LF, der.as_ref())
            .map_err(|_| InvalidSigningKey)
    }

    /// Hex-encoded uncompressed SEC1 verification key (97 bytes / 194 hex chars).
    pub fn verification_key_hex(&self) -> String {
        hex_digest(self.key_pair.public_key().as_ref())
    }
}

/// Verify a receipt signature via `aws-lc-rs` against an inline verification key
/// (SPKI PEM or 194-hex uncompressed SEC1 point). Never probes the filesystem.
pub fn verify_receipt_signature_aws_lc(
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<(), SignatureVerifyError> {
    verify_receipt_signature_aws_lc_returning_key_id(message, signature, verification_key)
        .map(|_| ())
}

/// Verify a receipt signature via `aws-lc-rs` against an inline verification key
/// and return the deterministic 16-hex `key_id` (`SHA-256(point)[..8]`).
pub fn verify_receipt_signature_aws_lc_returning_key_id(
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<String, SignatureVerifyError> {
    let (parsed_key, key_id) = parse_aws_lc_verifying_key(verification_key)?;
    if signature.algorithm != "ecdsa-p384-sha384" {
        return Err(SignatureVerifyError::UnsupportedAlgorithm(
            signature.algorithm.clone(),
        ));
    }
    let sig_bytes =
        decode_hex(&signature.signature).ok_or(SignatureVerifyError::InvalidSignature)?;
    if sig_bytes.len() != P384_SIGNATURE_LEN {
        return Err(SignatureVerifyError::InvalidSignature);
    }
    parsed_key
        .verify_sig(message, &sig_bytes)
        .map_err(|_| SignatureVerifyError::Mismatch)?;
    Ok(key_id)
}

fn parse_aws_lc_verifying_key(
    key_input: &str,
) -> Result<(ParsedPublicKey, String), SignatureVerifyError> {
    let trimmed = key_input.trim();
    if trimmed.contains("-----BEGIN PUBLIC KEY-----")
        && let Ok((label, der)) = pem_rfc7468::decode_vec(trimmed.as_bytes())
        && label == "PUBLIC KEY"
        && let Ok(parsed) = ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &der)
        && let Ok(key_id) = key_id_from_spki_der(&der)
    {
        return Ok((parsed, key_id));
    }
    if let Some(bytes) = decode_hex(trimmed)
        && bytes.len() == P384_UNCOMPRESSED_POINT_LEN
        && bytes[0] == 0x04
        && let Ok(parsed) = ParsedPublicKey::new(&ECDSA_P384_SHA384_FIXED, &bytes)
    {
        return Ok((parsed, key_id_from_sec1_point(&bytes)));
    }
    Err(SignatureVerifyError::InvalidKey)
}

fn key_id_from_spki_der(spki_der: &[u8]) -> Result<String, SignatureVerifyError> {
    if let Ok(spki) = SubjectPublicKeyInfoRef::from_der(spki_der) {
        let raw = spki.subject_public_key.raw_bytes();
        if raw.len() == P384_UNCOMPRESSED_POINT_LEN && raw[0] == 0x04 {
            return Ok(key_id_from_sec1_point(raw));
        }
    }
    let vk = p384::ecdsa::VerifyingKey::from_public_key_der(spki_der)
        .map_err(|_| SignatureVerifyError::InvalidKey)?;
    Ok(key_id_from_sec1_point(
        vk.to_encoded_point(false).as_bytes(),
    ))
}

fn key_id_from_sec1_point(point: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(point);
    let digest = hasher.finalize();
    hex_digest(&digest[..8])
}
