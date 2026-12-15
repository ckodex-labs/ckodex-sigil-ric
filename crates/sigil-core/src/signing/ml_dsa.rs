//! Post-quantum NIST FIPS 204 `ML-DSA-65` and `ML-DSA-87` receipt signers and verifiers.
//!
//! Pure safe Rust (`#![forbid(unsafe_code)]`) with protocol-versioned domain
//! separation (`ML_DSA_65_CONTEXT` / `ML_DSA_87_CONTEXT`), SHA-384 128-bit
//! key identifiers, and PBES2 / authenticated Encrypt-then-MAC custody.

use super::{
    InvalidSigningKey, ReceiptSignature, ReceiptSigner, SignatureVerifyError, decode_hex,
    hex_digest, pkcs8_enc,
};
use ml_dsa::signature::Keypair as _;
use ml_dsa::{
    EncodedSignature, EncodedVerifyingKey, MlDsa65, MlDsa87, MlDsaParams, Seed, Signature,
    SigningKey, VerifyingKey,
};
use p384::pkcs8::der::AnyRef;
use p384::pkcs8::spki::AssociatedAlgorithmIdentifier;
use p384::pkcs8::{
    DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey, LineEnding,
};
use sha2::{Digest, Sha384};
use zeroize::Zeroizing;

/// Algorithm identifier recorded on FIPS 204 `ML-DSA-65` receipts and trust snapshots.
pub const ML_DSA_65_ALGORITHM: &str = "ml-dsa-65";
/// Protocol-versioned FIPS 204 domain-separation context string for `ML-DSA-65` (`<= 255` bytes).
pub const ML_DSA_65_CONTEXT: &[u8] = b"sigil:receipt:mldsa65:v1";
/// Encoded FIPS 204 `ML-DSA-65` verifying key length in bytes.
pub const ML_DSA_65_VERIFICATION_KEY_BYTES: usize = 1952;
/// Encoded FIPS 204 `ML-DSA-65` signature length in bytes.
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3309;

/// Algorithm identifier recorded on FIPS 204 `ML-DSA-87` receipts and trust snapshots.
pub const ML_DSA_87_ALGORITHM: &str = "ml-dsa-87";
/// Protocol-versioned FIPS 204 domain-separation context string for `ML-DSA-87` (`<= 255` bytes).
pub const ML_DSA_87_CONTEXT: &[u8] = b"sigil:receipt:mldsa87:v1";
/// Encoded FIPS 204 `ML-DSA-87` verifying key length in bytes.
pub const ML_DSA_87_VERIFICATION_KEY_BYTES: usize = 2592;
/// Encoded FIPS 204 `ML-DSA-87` signature length in bytes.
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4627;

#[derive(Clone)]
struct MlDsaCore<P: MlDsaParams> {
    signing_key: Box<SigningKey<P>>,
    key_id: String,
}

impl<P> MlDsaCore<P>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    fn generate() -> Result<Self, InvalidSigningKey> {
        let mut seed = Zeroizing::new([0u8; 32]);
        getrandom::fill(&mut *seed).map_err(|_| InvalidSigningKey)?;
        Ok(Self::from_seed(&seed))
    }

    fn from_seed(seed: &[u8; 32]) -> Self {
        let signing_key = Box::new(SigningKey::<P>::from_seed(&Seed::from(*seed)));
        let key_id = ml_dsa_key_id_for(&signing_key.verifying_key());
        Self {
            signing_key,
            key_id,
        }
    }

    fn from_pkcs8_pem(pem: &str) -> Result<Self, InvalidSigningKey> {
        let signing_key =
            Box::new(SigningKey::<P>::from_pkcs8_pem(pem.trim()).map_err(|_| InvalidSigningKey)?);
        let key_id = ml_dsa_key_id_for(&signing_key.verifying_key());
        Ok(Self {
            signing_key,
            key_id,
        })
    }

    fn from_pkcs8_pem_with_passphrase(
        pem: &str,
        passphrase: Option<&str>,
    ) -> Result<Self, InvalidSigningKey> {
        match (pkcs8_enc::is_encrypted_pkcs8_pem(pem), passphrase) {
            (true, Some(pass)) => {
                let der = pkcs8_enc::decrypt_pkcs8_pem_to_der(pem, pass)?;
                let signing_key =
                    Box::new(SigningKey::<P>::from_pkcs8_der(&der).map_err(|_| InvalidSigningKey)?);
                let key_id = ml_dsa_key_id_for(&signing_key.verifying_key());
                Ok(Self {
                    signing_key,
                    key_id,
                })
            }
            (false, None) => Self::from_pkcs8_pem(pem),
            (true, None) | (false, Some(_)) => Err(InvalidSigningKey),
        }
    }

    fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, InvalidSigningKey> {
        self.signing_key
            .to_pkcs8_pem(LineEnding::LF)
            .map_err(|_| InvalidSigningKey)
    }

    fn to_encrypted_pkcs8_pem_with_iterations(
        &self,
        passphrase: &str,
        iterations: u32,
    ) -> Result<Zeroizing<String>, InvalidSigningKey> {
        let der = self
            .signing_key
            .to_pkcs8_der()
            .map_err(|_| InvalidSigningKey)?;
        pkcs8_enc::encrypt_pkcs8_der_to_pem(der.as_bytes(), passphrase, iterations)
            .map(Zeroizing::new)
    }

    fn to_authenticated_pkcs8_pem_with_iterations(
        &self,
        passphrase: &str,
        iterations: u32,
    ) -> Result<Zeroizing<String>, InvalidSigningKey> {
        let der = self
            .signing_key
            .to_pkcs8_der()
            .map_err(|_| InvalidSigningKey)?;
        pkcs8_enc::encrypt_authenticated_pkcs8_der_to_pem(der.as_bytes(), passphrase, iterations)
    }

    fn public_key_der(&self) -> Result<Vec<u8>, InvalidSigningKey> {
        self.signing_key
            .verifying_key()
            .to_public_key_der()
            .map(|doc| doc.as_bytes().to_vec())
            .map_err(|_| InvalidSigningKey)
    }

    fn public_key_pem(&self) -> Result<String, InvalidSigningKey> {
        self.signing_key
            .verifying_key()
            .to_public_key_pem(LineEnding::LF)
            .map_err(|_| InvalidSigningKey)
    }

    fn verification_key_hex(&self) -> String {
        hex_digest(self.signing_key.verifying_key().encode().as_slice())
    }

    fn sign_ctx(&self, message: &[u8], ctx: &[u8]) -> Vec<u8> {
        self.signing_key
            .expanded_key()
            .sign_deterministic(message, ctx)
            .expect("FIPS 204 context <= 255 bytes")
            .encode()
            .as_slice()
            .to_vec()
    }
}

macro_rules! define_ml_dsa_signer {
    ($name:ident, $param:ty, $alg:ident, $ctx:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name {
            inner: MlDsaCore<$param>,
        }

        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name))
                    .field("key_id", &self.inner.key_id)
                    .finish()
            }
        }

        impl $name {
            /// Generate a fresh keypair from OS CSPRNG entropy (`getrandom`).
            pub fn generate() -> Result<Self, InvalidSigningKey> {
                Ok(Self {
                    inner: MlDsaCore::generate()?,
                })
            }

            /// Construct a deterministic signer from a 32-byte seed `xi`.
            #[must_use]
            pub fn from_seed(seed: &[u8; 32]) -> Self {
                Self {
                    inner: MlDsaCore::from_seed(seed),
                }
            }

            /// Parse an unencrypted RFC 9881 `PRIVATE KEY` PKCS#8 PEM.
            pub fn from_pkcs8_pem(pem: &str) -> Result<Self, InvalidSigningKey> {
                Ok(Self {
                    inner: MlDsaCore::from_pkcs8_pem(pem)?,
                })
            }

            /// Parse either an unencrypted PKCS#8 PEM, PBES2 `ENCRYPTED PRIVATE KEY`,
            /// or `SIGIL AUTHENTICATED PRIVATE KEY` custody PEM.
            pub fn from_pkcs8_pem_with_passphrase(
                pem: &str,
                passphrase: Option<&str>,
            ) -> Result<Self, InvalidSigningKey> {
                Ok(Self {
                    inner: MlDsaCore::from_pkcs8_pem_with_passphrase(pem, passphrase)?,
                })
            }

            /// Encode this key as an unencrypted RFC 9881 `PRIVATE KEY` PKCS#8 PEM.
            pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, InvalidSigningKey> {
                self.inner.to_pkcs8_pem()
            }

            /// Encode this key as a PBES2 AES-256-CBC + HMAC-SHA-384 `ENCRYPTED PRIVATE KEY` PEM.
            pub fn to_encrypted_pkcs8_pem(
                &self,
                passphrase: &str,
            ) -> Result<Zeroizing<String>, InvalidSigningKey> {
                self.inner.to_encrypted_pkcs8_pem_with_iterations(
                    passphrase,
                    super::DEFAULT_PBKDF2_ITERATIONS,
                )
            }

            /// Encode this key as an authenticated Encrypt-then-MAC `SIGIL AUTHENTICATED PRIVATE KEY` PEM.
            pub fn to_authenticated_pkcs8_pem(
                &self,
                passphrase: &str,
            ) -> Result<Zeroizing<String>, InvalidSigningKey> {
                self.to_authenticated_pkcs8_pem_with_iterations(
                    passphrase,
                    pkcs8_enc::DEFAULT_AUTHENTICATED_PBKDF2_ITERATIONS,
                )
            }

            /// Encode as authenticated EtM custody PEM with explicit PBKDF2 iteration count (`>= 210_000`).
            pub fn to_authenticated_pkcs8_pem_with_iterations(
                &self,
                passphrase: &str,
                iterations: u32,
            ) -> Result<Zeroizing<String>, InvalidSigningKey> {
                self.inner
                    .to_authenticated_pkcs8_pem_with_iterations(passphrase, iterations)
            }

            /// Return the RFC 9881 SPKI DER encoding of the verification key.
            pub fn public_key_der(&self) -> Result<Vec<u8>, InvalidSigningKey> {
                self.inner.public_key_der()
            }

            /// Return the RFC 9881 SPKI PEM encoding of the verification key.
            pub fn public_key_pem(&self) -> Result<String, InvalidSigningKey> {
                self.inner.public_key_pem()
            }

            /// Return the raw verification key bytes as lowercase hex.
            #[must_use]
            pub fn verification_key_hex(&self) -> String {
                self.inner.verification_key_hex()
            }
        }

        impl ReceiptSigner for $name {
            fn algorithm(&self) -> String {
                $alg.to_string()
            }

            fn key_id(&self) -> String {
                self.inner.key_id.clone()
            }

            fn sign(&self, message: &[u8]) -> Vec<u8> {
                self.inner.sign_ctx(message, $ctx)
            }
        }
    };
}

define_ml_dsa_signer!(
    MlDsa65Signer,
    MlDsa65,
    ML_DSA_65_ALGORITHM,
    ML_DSA_65_CONTEXT,
    "NIST FIPS 204 `ML-DSA-65` receipt signer."
);
define_ml_dsa_signer!(
    MlDsa87Signer,
    MlDsa87,
    ML_DSA_87_ALGORITHM,
    ML_DSA_87_CONTEXT,
    "NIST FIPS 204 `ML-DSA-87` (CNSA 2.0 / NIST Category 5) receipt and root signer."
);

pub(crate) fn ml_dsa_key_id_for<P: MlDsaParams>(vk: &VerifyingKey<P>) -> String {
    let encoded = vk.encode();
    let digest = Sha384::digest(encoded.as_slice());
    hex_digest(&digest[..16])
}

pub(crate) fn ml_dsa_65_key_id_for(vk: &VerifyingKey<MlDsa65>) -> String {
    ml_dsa_key_id_for(vk)
}

pub(crate) fn ml_dsa_87_key_id_for(vk: &VerifyingKey<MlDsa87>) -> String {
    ml_dsa_key_id_for(vk)
}

pub(crate) fn parse_ml_dsa_verifying_key<P>(
    key_input: &str,
    expected_len: usize,
) -> Result<VerifyingKey<P>, SignatureVerifyError>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    let trimmed = key_input.trim();
    if trimmed.contains("-----BEGIN PUBLIC KEY-----")
        && let Ok(vk) = VerifyingKey::<P>::from_public_key_pem(trimmed)
    {
        return Ok(vk);
    }
    if let Some(bytes) = decode_hex(trimmed)
        && bytes.len() == expected_len
        && let Ok(enc) = EncodedVerifyingKey::<P>::try_from(bytes.as_slice())
    {
        return Ok(VerifyingKey::<P>::decode(&enc));
    }
    Err(SignatureVerifyError::InvalidKey)
}

pub(crate) fn parse_ml_dsa_65_verifying_key(
    key_input: &str,
) -> Result<VerifyingKey<MlDsa65>, SignatureVerifyError> {
    parse_ml_dsa_verifying_key::<MlDsa65>(key_input, ML_DSA_65_VERIFICATION_KEY_BYTES)
}

pub(crate) fn parse_ml_dsa_87_verifying_key(
    key_input: &str,
) -> Result<VerifyingKey<MlDsa87>, SignatureVerifyError> {
    parse_ml_dsa_verifying_key::<MlDsa87>(key_input, ML_DSA_87_VERIFICATION_KEY_BYTES)
}

fn verify_ml_dsa_returning_key_id<P>(
    expected_alg: &str,
    expected_ctx: &[u8],
    expected_vk_len: usize,
    expected_sig_len: usize,
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<String, SignatureVerifyError>
where
    P: MlDsaParams + AssociatedAlgorithmIdentifier<Params = AnyRef<'static>>,
{
    if signature.algorithm != expected_alg {
        return Err(SignatureVerifyError::UnsupportedAlgorithm(
            signature.algorithm.clone(),
        ));
    }
    let vk = parse_ml_dsa_verifying_key::<P>(verification_key, expected_vk_len)?;
    let key_id = ml_dsa_key_id_for(&vk);
    let sig_bytes =
        decode_hex(&signature.signature).ok_or(SignatureVerifyError::InvalidSignature)?;
    if sig_bytes.len() != expected_sig_len {
        return Err(SignatureVerifyError::InvalidSignature);
    }
    let enc = EncodedSignature::<P>::try_from(sig_bytes.as_slice())
        .map_err(|_| SignatureVerifyError::InvalidSignature)?;
    let sig = Signature::<P>::decode(&enc).ok_or(SignatureVerifyError::InvalidSignature)?;
    if vk.verify_with_context(message, expected_ctx, &sig) {
        Ok(key_id)
    } else {
        Err(SignatureVerifyError::Mismatch)
    }
}

pub(crate) fn verify_ml_dsa_65_returning_key_id(
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<String, SignatureVerifyError> {
    verify_ml_dsa_returning_key_id::<MlDsa65>(
        ML_DSA_65_ALGORITHM,
        ML_DSA_65_CONTEXT,
        ML_DSA_65_VERIFICATION_KEY_BYTES,
        ML_DSA_65_SIGNATURE_BYTES,
        message,
        signature,
        verification_key,
    )
}

pub(crate) fn verify_ml_dsa_87_returning_key_id(
    message: &[u8],
    signature: &ReceiptSignature,
    verification_key: &str,
) -> Result<String, SignatureVerifyError> {
    verify_ml_dsa_returning_key_id::<MlDsa87>(
        ML_DSA_87_ALGORITHM,
        ML_DSA_87_CONTEXT,
        ML_DSA_87_VERIFICATION_KEY_BYTES,
        ML_DSA_87_SIGNATURE_BYTES,
        message,
        signature,
        verification_key,
    )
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

/// Parse an inline `ML-DSA-87` key (SPKI PEM or 2592-byte hex) and return its
/// canonical RFC 9881 SPKI DER bytes.
pub fn verifying_key_ml_dsa87_spki_der_inline(
    verification_key: &str,
) -> Result<Vec<u8>, SignatureVerifyError> {
    let vk = parse_ml_dsa_87_verifying_key(verification_key)?;
    vk.to_public_key_der()
        .map(|doc| doc.as_bytes().to_vec())
        .map_err(|_| SignatureVerifyError::InvalidKey)
}
