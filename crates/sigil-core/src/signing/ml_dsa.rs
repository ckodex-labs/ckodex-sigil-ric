//! Post-quantum NIST FIPS 204 `ML-DSA-65` receipt signer and verifier.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`) with protocol-versioned domain
//! separation (`ML_DSA_65_CONTEXT`) and PKCS#8 / PBES2 custody matching
//! `EcdsaP384Signer`.

use super::{
    InvalidSigningKey, ReceiptSignature, ReceiptSigner, SignatureVerifyError, decode_hex,
    hex_digest, pkcs8_enc,
};
use ml_dsa::signature::Keypair as _;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, Seed, Signature, SigningKey, VerifyingKey,
};
use p384::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Algorithm identifier recorded on FIPS 204 `ML-DSA-65` receipts and trust snapshots.
pub const ML_DSA_65_ALGORITHM: &str = "ml-dsa-65";
/// Protocol-versioned FIPS 204 domain-separation context string (`<= 255` bytes).
pub const ML_DSA_65_CONTEXT: &[u8] = b"sigil:receipt:mldsa65:v1";
/// Encoded FIPS 204 `ML-DSA-65` verifying key length in bytes.
pub const ML_DSA_65_VERIFICATION_KEY_BYTES: usize = 1952;
/// Encoded FIPS 204 `ML-DSA-65` signature length in bytes.
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;

/// NIST FIPS 204 `ML-DSA-65` receipt signer.
#[derive(Clone)]
pub struct MlDsa65Signer {
    signing_key: Box<SigningKey<MlDsa65>>,
    key_id: String,
}

impl std::fmt::Debug for MlDsa65Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsa65Signer")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl MlDsa65Signer {
    /// Generate a fresh `ML-DSA-65` signer from OS CSPRNG entropy (`getrandom`).
    pub fn generate() -> Result<Self, InvalidSigningKey> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| InvalidSigningKey)?;
        Ok(Self::from_seed(&seed))
    }

    /// Construct a deterministic `ML-DSA-65` signer from a 32-byte seed `xi`.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = Box::new(SigningKey::<MlDsa65>::from_seed(&Seed::from(*seed)));
        let key_id = ml_dsa_65_key_id_for(&signing_key.verifying_key());
        Self {
            signing_key,
            key_id,
        }
    }

    /// Parse an unencrypted RFC 9881 `PRIVATE KEY` PKCS#8 PEM.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, InvalidSigningKey> {
        let signing_key = Box::new(
            SigningKey::<MlDsa65>::from_pkcs8_pem(pem.trim()).map_err(|_| InvalidSigningKey)?,
        );
        let key_id = ml_dsa_65_key_id_for(&signing_key.verifying_key());
        Ok(Self {
            signing_key,
            key_id,
        })
    }

    /// Parse either an unencrypted PKCS#8 PEM or a PBES2 `ENCRYPTED PRIVATE KEY` PEM.
    pub fn from_pkcs8_pem_with_passphrase(
        pem: &str,
        passphrase: Option<&str>,
    ) -> Result<Self, InvalidSigningKey> {
        if pkcs8_enc::is_encrypted_pkcs8_pem(pem) {
            let pass = passphrase.ok_or(InvalidSigningKey)?;
            let der = pkcs8_enc::decrypt_pkcs8_pem_to_der(pem, pass)?;
            let signing_key = Box::new(
                SigningKey::<MlDsa65>::from_pkcs8_der(&der).map_err(|_| InvalidSigningKey)?,
            );
            let key_id = ml_dsa_65_key_id_for(&signing_key.verifying_key());
            return Ok(Self {
                signing_key,
                key_id,
            });
        }
        Self::from_pkcs8_pem(pem)
    }

    /// Encode this key as an unencrypted RFC 9881 `PRIVATE KEY` PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, InvalidSigningKey> {
        self.signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|_| InvalidSigningKey)
    }

    /// Encode this key as a PBES2 AES-256-CBC + HMAC-SHA-384 `ENCRYPTED PRIVATE KEY` PEM.
    pub fn to_encrypted_pkcs8_pem(
        &self,
        passphrase: &str,
    ) -> Result<Zeroizing<String>, InvalidSigningKey> {
        let der = self
            .signing_key
            .to_pkcs8_der()
            .map_err(|_| InvalidSigningKey)?;
        let pem = pkcs8_enc::encrypt_pkcs8_der_to_pem(
            der.as_bytes(),
            passphrase,
            super::DEFAULT_PBKDF2_ITERATIONS,
        )?;
        Ok(Zeroizing::new(pem))
    }

    /// Return the RFC 9881 SPKI DER encoding of the verification key.
    pub fn public_key_der(&self) -> Result<Vec<u8>, InvalidSigningKey> {
        self.signing_key
            .verifying_key()
            .to_public_key_der()
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|_| InvalidSigningKey)
    }

    /// Return the RFC 9881 SPKI PEM encoding of the verification key.
    pub fn public_key_pem(&self) -> Result<String, InvalidSigningKey> {
        self.signing_key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| InvalidSigningKey)
    }

    /// Return the raw 1952-byte FIPS 204 verifying key as lowercase hex.
    #[must_use]
    pub fn verification_key_hex(&self) -> String {
        hex_digest(self.signing_key.verifying_key().encode().as_slice())
    }
}

impl ReceiptSigner for MlDsa65Signer {
    fn algorithm(&self) -> String {
        ML_DSA_65_ALGORITHM.to_string()
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        self.signing_key
            .expanded_key()
            .sign_deterministic(message, ML_DSA_65_CONTEXT)
            .expect("ML_DSA_65_CONTEXT <= 255 bytes")
            .encode()
            .as_slice()
            .to_vec()
    }
}

pub(crate) fn ml_dsa_65_key_id_for(vk: &VerifyingKey<MlDsa65>) -> String {
    let encoded = vk.encode();
    let digest = Sha256::digest(encoded.as_slice());
    hex_digest(&digest[..8])
}

pub(crate) fn parse_ml_dsa_65_verifying_key(
    key_input: &str,
) -> Result<VerifyingKey<MlDsa65>, SignatureVerifyError> {
    let trimmed = key_input.trim();
    if trimmed.contains("-----BEGIN PUBLIC KEY-----")
        && let Ok(vk) = VerifyingKey::<MlDsa65>::from_public_key_pem(trimmed)
    {
        return Ok(vk);
    }
    if let Some(bytes) = decode_hex(trimmed)
        && bytes.len() == ML_DSA_65_VERIFICATION_KEY_BYTES
        && let Ok(enc) = EncodedVerifyingKey::<MlDsa65>::try_from(bytes.as_slice())
    {
        return Ok(VerifyingKey::<MlDsa65>::decode(&enc));
    }
    Err(SignatureVerifyError::InvalidKey)
}

pub(crate) fn verify_ml_dsa_65_returning_key_id(
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<String, SignatureVerifyError> {
    if signature.algorithm != ML_DSA_65_ALGORITHM {
        return Err(SignatureVerifyError::UnsupportedAlgorithm(
            signature.algorithm.clone(),
        ));
    }
    let vk = parse_ml_dsa_65_verifying_key(verification_key)?;
    let key_id = ml_dsa_65_key_id_for(&vk);
    let sig_bytes =
        decode_hex(&signature.signature).ok_or(SignatureVerifyError::InvalidSignature)?;
    if sig_bytes.len() != ML_DSA_65_SIGNATURE_BYTES {
        return Err(SignatureVerifyError::InvalidSignature);
    }
    let enc = EncodedSignature::<MlDsa65>::try_from(sig_bytes.as_slice())
        .map_err(|_| SignatureVerifyError::InvalidSignature)?;
    let sig = Signature::<MlDsa65>::decode(&enc).ok_or(SignatureVerifyError::InvalidSignature)?;
    if vk.verify_with_context(message, ML_DSA_65_CONTEXT, &sig) {
        Ok(key_id)
    } else {
        Err(SignatureVerifyError::Mismatch)
    }
}

/// Parse an inline `ML-DSA-65` key (SPKI PEM or 1952-byte hex) and return its
/// canonical RFC 9881 SPKI DER bytes.
pub fn verifying_key_ml_dsa65_spki_der_inline(
    verification_key: &str,
) -> Result<Vec<u8>, SignatureVerifyError> {
    let vk = parse_ml_dsa_65_verifying_key(verification_key)?;
    vk.to_public_key_der()
        .map(|doc| doc.as_bytes().to_vec())
        .map_err(|_| SignatureVerifyError::InvalidKey)
}
