//! Receipt signing (RIC DEV-3).
//!
//! The kernel defines a signer *port*; key material never enters `Policy`
//! (which is plain serializable data). Deployments attach a signer to the
//! engine explicitly; the reference adapter is **ECDSA P-384** (NIST
//! P-384 / secp384r1) with SHA-384 and deterministic nonces per RFC 6979 —
//! no RNG dependency, deterministic signatures. Sigstore keyless, HSM, and
//! opt-in constant-time `aws-lc-rs` signers implement the same port.
//!
//! The signed message is the canonical receipt content — raw digest,
//! canonical digest, normalization profile, tokenizer identity, and token
//! count — so any tampering with the admitted-representation binding is
//! detectable (docs/RIC-CONTRACT.md RIC-R-1..R-4).

#[cfg(feature = "aws-lc-p384")]
mod aws_lc;
mod ml_dsa;
mod pkcs8_enc;
#[cfg(test)]
mod tests;

#[cfg(feature = "aws-lc-p384")]
pub use aws_lc::{
    AwsLcP384Signer, verify_receipt_signature_aws_lc,
    verify_receipt_signature_aws_lc_returning_key_id,
};
pub use ml_dsa::{
    ML_DSA_65_ALGORITHM, ML_DSA_65_CONTEXT, ML_DSA_65_SIGNATURE_BYTES,
    ML_DSA_65_VERIFICATION_KEY_BYTES, ML_DSA_87_ALGORITHM, ML_DSA_87_CONTEXT,
    ML_DSA_87_SIGNATURE_BYTES, ML_DSA_87_VERIFICATION_KEY_BYTES, MlDsa65Signer, MlDsa87Signer,
    verifying_key_ml_dsa65_spki_der_inline, verifying_key_ml_dsa87_spki_der_inline,
};
pub use pkcs8_enc::{
    DEFAULT_AUTHENTICATED_PBKDF2_ITERATIONS, DEFAULT_PBKDF2_ITERATIONS,
    MIN_AUTHENTICATED_PBKDF2_ITERATIONS,
};

use p384::ecdsa::{
    Signature, SigningKey, VerifyingKey, signature::Signer as _, signature::Verifier as _,
};
use p384::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Signature attached to a `RepresentationReceipt`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReceiptSignature {
    /// Signature algorithm identifier (e.g. "ecdsa-p384-sha384").
    pub algorithm: String,
    /// Identifier of the signing key (derived from the verification key).
    pub key_id: String,
    /// Signature bytes (r||s, 96 bytes for P-384), hex-encoded.
    pub signature: String,
}

/// Verification failures. Malformed inputs are distinct from cryptographic
/// mismatches so operators can tell misconfiguration from tampering.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum SignatureVerifyError {
    #[error("unsupported signature algorithm: {0}")]
    UnsupportedAlgorithm(String),
    #[error("invalid verification key encoding")]
    InvalidKey,
    #[error("invalid signature encoding")]
    InvalidSignature,
    #[error("signature does not match the receipt content")]
    Mismatch,
}

/// Signer port. Implementations hold key material; the kernel only calls
/// `sign`, and records `algorithm` and `key_id` with the receipt.
pub trait ReceiptSigner: std::fmt::Debug + Send + Sync {
    /// Signature algorithm identifier recorded on the receipt
    /// (e.g. "ecdsa-p384-sha384").
    fn algorithm(&self) -> String;
    fn key_id(&self) -> String;
    fn sign(&self, message: &[u8]) -> Vec<u8>;
    /// DER-encoded signing certificate chain, when the signer is
    /// certificate-bearing (Sigstore keyless signers return the Fulcio
    /// chain; file-based signers return `None`). Verification of a
    /// keyless receipt requires the certificate to establish identity.
    fn certificate_chain(&self) -> Option<Vec<u8>> {
        None
    }
}

/// Deterministic message binding a receipt's content. Versioned so the
/// scheme can evolve without ambiguity about what was signed. v2 adds the
/// digest algorithm label to the signed content (SHA-384 mandate, RIC §5).
pub fn receipt_message(
    raw_digest: &str,
    canonical_digest: &str,
    digest_algorithm: &str,
    normalization: &str,
    vocab: &str,
    token_count: usize,
) -> Vec<u8> {
    format!(
        "sigil-receipt-v2|raw={raw_digest}|canonical={canonical_digest}|digest={digest_algorithm}|norm={normalization}|vocab={vocab}|tokens={token_count}"
    )
    .into_bytes()
}

/// ECDSA P-384 reference signer (NIST P-384 / secp384r1, SHA-384, RFC 6979
/// deterministic nonces). Constructed from a 48-byte private scalar; key
/// generation belongs to deployment tooling, not to this library.
#[derive(Clone)]
pub struct EcdsaP384Signer {
    signing_key: SigningKey,
    key_id: String,
}

/// Invalid private-key material (zero scalar or out of range).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("invalid ECDSA P-384 private key bytes")]
pub struct InvalidSigningKey;

impl std::fmt::Debug for EcdsaP384Signer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render key material.
        f.debug_struct("EcdsaP384Signer")
            .field("key_id", &self.key_id)
            .finish()
    }
}

impl ReceiptSigner for EcdsaP384Signer {
    fn algorithm(&self) -> String {
        "ecdsa-p384-sha384".to_string()
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        let signature: Signature = self.signing_key.sign(message);
        signature.to_bytes().to_vec()
    }
}

impl EcdsaP384Signer {
    /// Build a signer from a 48-byte P-384 private scalar.
    pub fn from_private_key_bytes(bytes: &[u8; 48]) -> Result<Self, InvalidSigningKey> {
        let signing_key = SigningKey::from_slice(bytes).map_err(|_| InvalidSigningKey)?;
        let key_id = key_id_for(signing_key.verifying_key());
        Ok(Self {
            signing_key,
            key_id,
        })
    }

    /// Generate a fresh key pair from OS entropy. The scalar is redrawn on
    /// the (astronomically unlikely) event of an out-of-range value.
    pub fn generate() -> Result<Self, InvalidSigningKey> {
        loop {
            let mut bytes = [0u8; 48];
            getrandom::fill(&mut bytes).map_err(|_| InvalidSigningKey)?;
            if let Ok(signer) = Self::from_private_key_bytes(&bytes) {
                return Ok(signer);
            }
        }
    }

    /// Return `true` when `pem` has an RFC 7468 `ENCRYPTED PRIVATE KEY` envelope.
    pub fn is_encrypted_pkcs8_pem(pem: &str) -> bool {
        pkcs8_enc::is_encrypted_pkcs8_pem(pem)
    }

    /// Load a signer from an unencrypted PKCS#8 PEM private key
    /// (OpenSSL-interoperable: `openssl pkcs8 -topk8 -nocrypt`).
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, InvalidSigningKey> {
        let signing_key = SigningKey::from_pkcs8_pem(pem).map_err(|_| InvalidSigningKey)?;
        let key_id = key_id_for(signing_key.verifying_key());
        Ok(Self {
            signing_key,
            key_id,
        })
    }

    /// Load a signer from an encrypted PKCS#8 PEM (`ENCRYPTED PRIVATE KEY`).
    pub fn from_encrypted_pkcs8_pem(
        pem: &str,
        passphrase: &str,
    ) -> Result<Self, InvalidSigningKey> {
        let der = pkcs8_enc::decrypt_pkcs8_pem_to_der(pem, passphrase)?;
        let signing_key = SigningKey::from_pkcs8_der(&der).map_err(|_| InvalidSigningKey)?;
        let key_id = key_id_for(signing_key.verifying_key());
        Ok(Self {
            signing_key,
            key_id,
        })
    }

    /// Load a signer from PKCS#8 PEM with explicit passphrase expectation.
    /// Fails closed when `passphrase` is `Some(_)` on an unencrypted PEM.
    pub fn from_pkcs8_pem_with_passphrase(
        pem: &str,
        passphrase: Option<&str>,
    ) -> Result<Self, InvalidSigningKey> {
        match (Self::is_encrypted_pkcs8_pem(pem), passphrase) {
            (true, Some(pass)) => Self::from_encrypted_pkcs8_pem(pem, pass),
            (false, None) => Self::from_pkcs8_pem(pem),
            (true, None) | (false, Some(_)) => Err(InvalidSigningKey),
        }
    }

    /// Serialize the private key as unencrypted PKCS#8 PEM.
    pub fn to_pkcs8_pem(&self) -> Result<String, InvalidSigningKey> {
        self.signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .map(|pem| pem.to_string())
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
        let der = self
            .signing_key
            .to_pkcs8_der()
            .map_err(|_| InvalidSigningKey)?;
        pkcs8_enc::encrypt_pkcs8_der_to_pem(der.as_bytes(), passphrase, iterations)
    }

    /// Serialize the private key as an authenticated Encrypt-then-MAC `SIGIL AUTHENTICATED PRIVATE KEY` PEM.
    pub fn to_authenticated_pkcs8_pem(
        &self,
        passphrase: &str,
    ) -> Result<zeroize::Zeroizing<String>, InvalidSigningKey> {
        self.to_authenticated_pkcs8_pem_with_iterations(
            passphrase,
            DEFAULT_AUTHENTICATED_PBKDF2_ITERATIONS,
        )
    }

    /// Serialize as authenticated EtM custody PEM with explicit PBKDF2 iteration count (`>= 210_000`).
    pub fn to_authenticated_pkcs8_pem_with_iterations(
        &self,
        passphrase: &str,
        iterations: u32,
    ) -> Result<zeroize::Zeroizing<String>, InvalidSigningKey> {
        let der = self
            .signing_key
            .to_pkcs8_der()
            .map_err(|_| InvalidSigningKey)?;
        pkcs8_enc::encrypt_authenticated_pkcs8_der_to_pem(der.as_bytes(), passphrase, iterations)
    }

    /// Serialize the verification key as SPKI PEM (public material).
    pub fn public_key_pem(&self) -> Result<String, InvalidSigningKey> {
        self.signing_key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| InvalidSigningKey)
    }

    /// Hex-encoded verification key (uncompressed SEC1 point, 97 bytes)
    /// to pin in verifiers.
    pub fn verification_key_hex(&self) -> String {
        let point = self.signing_key.verifying_key().to_sec1_point(false);
        hex_digest(point.as_bytes())
    }
}

/// Verify a receipt signature against an inline verification key. Accepts:
///   - a hex-encoded uncompressed SEC1 point (97 bytes, 194 hex characters)
///   - an SPKI PEM string ("-----BEGIN PUBLIC KEY-----...")
///
/// Never probes the filesystem.
/// Verify a receipt signature against an inline verification key (SPKI PEM or
/// raw hex encoding). Supports `ecdsa-p384-sha384` and `ml-dsa-65`.
pub fn verify_receipt_signature(
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<(), SignatureVerifyError> {
    verify_receipt_signature_inline(message, signature, verification_key)
}

/// Verify a receipt signature against an inline verification key and return the
/// verified `key_id` computed from the exact key instance that verified the
/// signature. Never probes the filesystem.
pub fn verify_receipt_signature_returning_key_id(
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<String, SignatureVerifyError> {
    verify_receipt_signature_inline_returning_key_id(message, signature, verification_key)
}

/// Verify a receipt signature using only an inline verification key and return
/// the deterministic `key_id` of the exact parsed key, without probing the
/// filesystem. Supports `ecdsa-p384-sha384` and `ml-dsa-65`.
pub fn verify_receipt_signature_inline_returning_key_id(
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<String, SignatureVerifyError> {
    match signature.algorithm.as_str() {
        "ecdsa-p384-sha384" => {
            let key = parse_verifying_key_inline(verification_key)?;
            let key_id = key_id_for(&key);
            verify_signature_with_key(message, signature, key)?;
            Ok(key_id)
        }
        ml_dsa::ML_DSA_65_ALGORITHM => {
            ml_dsa::verify_ml_dsa_65_returning_key_id(message, signature, verification_key)
        }
        ml_dsa::ML_DSA_87_ALGORITHM => {
            ml_dsa::verify_ml_dsa_87_returning_key_id(message, signature, verification_key)
        }
        other => Err(SignatureVerifyError::UnsupportedAlgorithm(
            other.to_string(),
        )),
    }
}

/// Verify a receipt signature using only an inline verification key, without
/// probing the filesystem.
pub fn verify_receipt_signature_inline(
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<(), SignatureVerifyError> {
    verify_receipt_signature_inline_returning_key_id(message, signature, verification_key)
        .map(|_| ())
}

fn verify_signature_with_key(
    message: &[u8],
    signature: &ReceiptSignature,
    verifying_key: VerifyingKey,
) -> Result<(), SignatureVerifyError> {
    if signature.algorithm != "ecdsa-p384-sha384" {
        return Err(SignatureVerifyError::UnsupportedAlgorithm(
            signature.algorithm.clone(),
        ));
    }
    let sig_bytes =
        decode_hex(&signature.signature).ok_or(SignatureVerifyError::InvalidSignature)?;
    let signature =
        Signature::from_slice(&sig_bytes).map_err(|_| SignatureVerifyError::InvalidSignature)?;
    verifying_key
        .verify(message, &signature)
        .map_err(|_| SignatureVerifyError::Mismatch)
}

fn parse_verifying_key_inline(key_input: &str) -> Result<VerifyingKey, SignatureVerifyError> {
    let trimmed = key_input.trim();

    if trimmed.contains("-----BEGIN PUBLIC KEY-----")
        && let Ok(key) = VerifyingKey::from_public_key_pem(trimmed)
    {
        return Ok(key);
    }

    if let Some(bytes) = decode_hex(trimmed)
        && let Ok(key) = VerifyingKey::from_sec1_bytes(&bytes)
    {
        return Ok(key);
    }

    Err(SignatureVerifyError::InvalidKey)
}

/// Parse an inline `verification_key` (SPKI PEM, P-384 SEC1 hex, or ML-DSA-65 hex)
/// and return its deterministic 16-hex `key_id`. Never probes the filesystem.
pub fn verifying_key_id(verification_key: &str) -> Result<String, SignatureVerifyError> {
    verifying_key_id_inline(verification_key)
}

/// Parse an inline verification key (SPKI PEM, P-384 SEC1 hex, or ML-DSA hex)
/// and return its deterministic `key_id`.
pub fn verifying_key_id_inline(verification_key: &str) -> Result<String, SignatureVerifyError> {
    if let Ok(vk) = parse_verifying_key_inline(verification_key) {
        return Ok(key_id_for(&vk));
    }
    if let Ok(vk) = ml_dsa::parse_ml_dsa_65_verifying_key(verification_key) {
        return Ok(ml_dsa::ml_dsa_65_key_id_for(&vk));
    }
    ml_dsa::parse_ml_dsa_87_verifying_key(verification_key)
        .map(|vk| ml_dsa::ml_dsa_87_key_id_for(&vk))
}

/// Detect the canonical algorithm name (`"ecdsa-p384-sha384"`, `"ml-dsa-65"`, or
/// `"ml-dsa-87"`) for an inline public verification key.
pub fn verifying_key_algorithm_inline(
    verification_key: &str,
) -> Result<&'static str, SignatureVerifyError> {
    if parse_verifying_key_inline(verification_key).is_ok() {
        return Ok("ecdsa-p384-sha384");
    }
    if ml_dsa::parse_ml_dsa_65_verifying_key(verification_key).is_ok() {
        return Ok(ml_dsa::ML_DSA_65_ALGORITHM);
    }
    if ml_dsa::parse_ml_dsa_87_verifying_key(verification_key).is_ok() {
        return Ok(ml_dsa::ML_DSA_87_ALGORITHM);
    }
    Err(SignatureVerifyError::InvalidKey)
}

/// Parse an inline verification key (SPKI PEM or uncompressed SEC1 hex) and
/// return its canonical 97-byte uncompressed SEC1 point (`0x04 || X || Y`).
pub fn verifying_key_uncompressed_sec1_inline(
    verification_key: &str,
) -> Result<[u8; 97], SignatureVerifyError> {
    let vk = parse_verifying_key_inline(verification_key)?;
    let point = vk.to_sec1_point(false);
    point
        .as_bytes()
        .try_into()
        .map_err(|_| SignatureVerifyError::InvalidKey)
}

fn key_id_for(verifying_key: &VerifyingKey) -> String {
    let point = verifying_key.to_sec1_point(false);
    let mut hasher = Sha256::new();
    hasher.update(point.as_bytes());
    let digest = hasher.finalize();
    hex_digest(&digest[..8])
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub(crate) fn decode_hex(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| Some((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?))
        .collect()
}

pub fn sha384_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    let mut hasher = sha2::Sha384::new();
    hasher.update(bytes);
    hex_digest(&hasher.finalize())
}

pub fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}
