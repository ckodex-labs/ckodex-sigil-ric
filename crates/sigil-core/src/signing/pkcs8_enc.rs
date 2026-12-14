//! Encrypted PKCS#8 (RFC 5958 / RFC 8018 PBES2) key custody helpers.
//!
//! Pure-Rust implementation over `der` + `hmac` + `sha2` + `aes` + `cbc` with
//! explicit `zeroize::Zeroizing` buffers for passphrases, derived keys, and
//! decrypted PKCS#8 DER bytes. Rejects `hmacWithSHA1` (explicit or omitted)
//! fail-closed.

use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use der::asn1::{ObjectIdentifier, OctetStringRef};
use der::{AnyRef, Decode, Encode, Sequence};
use hmac::{Hmac, Mac};
use sha2::{Sha256, Sha384, Sha512};
use zeroize::Zeroizing;

use super::InvalidSigningKey;

/// Default PBKDF2 iteration count for encrypting PKCS#8 private keys (OWASP P-384 / SHA-384).
pub const DEFAULT_PBKDF2_ITERATIONS: u32 = 210_000;
const MIN_ENCRYPT_PBKDF2_ITERATIONS: u32 = 10_000;
const MAX_PBKDF2_ITERATIONS: u32 = 5_000_000;
const MIN_SALT_LEN: usize = 8;
const MAX_SALT_LEN: usize = 1024;
const AES_BLOCK_LEN: usize = 16;
const SALT_LEN: usize = 16;

pub(crate) const ENCRYPTED_PRIVATE_KEY_LABEL: &str = "ENCRYPTED PRIVATE KEY";

const OID_PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
const OID_PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
const OID_HMAC_WITH_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.9");
const OID_HMAC_WITH_SHA384: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.10");
const OID_HMAC_WITH_SHA512: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.11");
const OID_AES128_CBC_PAD: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2");
const OID_AES192_CBC_PAD: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.22");
const OID_AES256_CBC_PAD: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");

#[derive(Sequence)]
struct AlgorithmIdentifier<'a> {
    oid: ObjectIdentifier,
    parameters: Option<AnyRef<'a>>,
}

#[derive(Sequence)]
struct Pbkdf2Params<'a> {
    salt: OctetStringRef<'a>,
    iteration_count: u32,
    key_length: Option<u32>,
    prf: Option<AlgorithmIdentifier<'a>>,
}

#[derive(Sequence)]
struct Pbes2Params<'a> {
    kdf: AlgorithmIdentifier<'a>,
    scheme: AlgorithmIdentifier<'a>,
}

#[derive(Sequence)]
struct EncryptedPrivateKeyInfo<'a> {
    algorithm: AlgorithmIdentifier<'a>,
    encrypted_data: OctetStringRef<'a>,
}

#[derive(Clone, Copy)]
enum Pbkdf2Prf {
    Sha256,
    Sha384,
    Sha512,
}

#[derive(Clone, Copy)]
enum AesCbcScheme {
    Aes128,
    Aes192,
    Aes256,
}

impl AesCbcScheme {
    const fn key_len(self) -> usize {
        match self {
            Self::Aes128 => 16,
            Self::Aes192 => 24,
            Self::Aes256 => 32,
        }
    }
}

/// Return `true` when `pem` has an RFC 7468 `ENCRYPTED PRIVATE KEY` envelope.
pub(crate) fn is_encrypted_pkcs8_pem(pem: &str) -> bool {
    matches!(
        pem_rfc7468::decode_label(pem.trim().as_bytes()),
        Ok(ENCRYPTED_PRIVATE_KEY_LABEL)
    )
}

pub(crate) fn encrypt_pkcs8_der_to_pem(
    pkcs8_der: &[u8],
    passphrase: &str,
    iterations: u32,
) -> Result<String, InvalidSigningKey> {
    if pkcs8_der.is_empty()
        || passphrase.is_empty()
        || !(MIN_ENCRYPT_PBKDF2_ITERATIONS..=MAX_PBKDF2_ITERATIONS).contains(&iterations)
    {
        return Err(InvalidSigningKey);
    }
    let mut salt = [0u8; SALT_LEN];
    let mut iv = [0u8; AES_BLOCK_LEN];
    getrandom::getrandom(&mut salt).map_err(|_| InvalidSigningKey)?;
    getrandom::getrandom(&mut iv).map_err(|_| InvalidSigningKey)?;

    let key = derive_pbkdf2_key(
        Pbkdf2Prf::Sha384,
        passphrase.as_bytes(),
        &salt,
        iterations,
        32,
    )?;
    let ciphertext = encrypt_aes256_cbc(&key, &iv, pkcs8_der)?;
    let der = encode_pbes2_der(&salt, iterations, &iv, &ciphertext)?;
    pem_rfc7468::encode_string(
        ENCRYPTED_PRIVATE_KEY_LABEL,
        pem_rfc7468::LineEnding::LF,
        &der,
    )
    .map_err(|_| InvalidSigningKey)
}

pub(crate) fn decrypt_pkcs8_pem_to_der(
    pem: &str,
    passphrase: &str,
) -> Result<Zeroizing<Vec<u8>>, InvalidSigningKey> {
    if passphrase.is_empty() {
        return Err(InvalidSigningKey);
    }
    let (label, der) =
        pem_rfc7468::decode_vec(pem.trim().as_bytes()).map_err(|_| InvalidSigningKey)?;
    if label != ENCRYPTED_PRIVATE_KEY_LABEL {
        return Err(InvalidSigningKey);
    }
    let info = EncryptedPrivateKeyInfo::from_der(&der).map_err(|_| InvalidSigningKey)?;
    if info.algorithm.oid != OID_PBES2 {
        return Err(InvalidSigningKey);
    }
    let pbes2_raw = info.algorithm.parameters.ok_or(InvalidSigningKey)?;
    let pbes2 = pbes2_raw
        .decode_as::<Pbes2Params<'_>>()
        .map_err(|_| InvalidSigningKey)?;
    decrypt_pbes2(
        &pbes2,
        info.encrypted_data.as_bytes(),
        passphrase.as_bytes(),
    )
}

fn decrypt_pbes2(
    pbes2: &Pbes2Params<'_>,
    ciphertext: &[u8],
    passphrase: &[u8],
) -> Result<Zeroizing<Vec<u8>>, InvalidSigningKey> {
    if pbes2.kdf.oid != OID_PBKDF2 {
        return Err(InvalidSigningKey);
    }
    let pbkdf2 = pbes2
        .kdf
        .parameters
        .ok_or(InvalidSigningKey)?
        .decode_as::<Pbkdf2Params<'_>>()
        .map_err(|_| InvalidSigningKey)?;
    let (scheme, iv) = parse_aes_cbc_scheme(&pbes2.scheme)?;
    let (prf, iterations, salt) = validate_pbkdf2_params(&pbkdf2, scheme.key_len())?;
    let key = derive_pbkdf2_key(prf, passphrase, salt, iterations, scheme.key_len())?;
    decrypt_aes_cbc(scheme, &key, &iv, ciphertext)
}

fn validate_pbkdf2_params<'a>(
    params: &Pbkdf2Params<'a>,
    expected_key_len: usize,
) -> Result<(Pbkdf2Prf, u32, &'a [u8]), InvalidSigningKey> {
    let salt = params.salt.as_bytes();
    if !(MIN_SALT_LEN..=MAX_SALT_LEN).contains(&salt.len()) {
        return Err(InvalidSigningKey);
    }
    if !(1..=MAX_PBKDF2_ITERATIONS).contains(&params.iteration_count) {
        return Err(InvalidSigningKey);
    }
    if let Some(klen) = params.key_length
        && usize::try_from(klen).ok() != Some(expected_key_len)
    {
        return Err(InvalidSigningKey);
    }
    let prf = parse_prf(params.prf.as_ref())?;
    Ok((prf, params.iteration_count, salt))
}

fn parse_prf(prf: Option<&AlgorithmIdentifier<'_>>) -> Result<Pbkdf2Prf, InvalidSigningKey> {
    // RFC 8018 §A.2: omitted `prf` defaults to `hmacWithSHA1`, which we reject fail-closed.
    let alg = prf.ok_or(InvalidSigningKey)?;
    if let Some(params) = alg.parameters
        && !params.is_null()
    {
        return Err(InvalidSigningKey);
    }
    if alg.oid == OID_HMAC_WITH_SHA256 {
        Ok(Pbkdf2Prf::Sha256)
    } else if alg.oid == OID_HMAC_WITH_SHA384 {
        Ok(Pbkdf2Prf::Sha384)
    } else if alg.oid == OID_HMAC_WITH_SHA512 {
        Ok(Pbkdf2Prf::Sha512)
    } else {
        Err(InvalidSigningKey)
    }
}

fn parse_aes_cbc_scheme(
    scheme: &AlgorithmIdentifier<'_>,
) -> Result<(AesCbcScheme, [u8; AES_BLOCK_LEN]), InvalidSigningKey> {
    let alg = if scheme.oid == OID_AES128_CBC_PAD {
        AesCbcScheme::Aes128
    } else if scheme.oid == OID_AES192_CBC_PAD {
        AesCbcScheme::Aes192
    } else if scheme.oid == OID_AES256_CBC_PAD {
        AesCbcScheme::Aes256
    } else {
        return Err(InvalidSigningKey);
    };
    let iv_octet = scheme
        .parameters
        .ok_or(InvalidSigningKey)?
        .decode_as::<OctetStringRef<'_>>()
        .map_err(|_| InvalidSigningKey)?;
    let iv: [u8; AES_BLOCK_LEN] = iv_octet
        .as_bytes()
        .try_into()
        .map_err(|_| InvalidSigningKey)?;
    Ok((alg, iv))
}

fn derive_pbkdf2_key(
    prf: Pbkdf2Prf,
    passphrase: &[u8],
    salt: &[u8],
    iterations: u32,
    key_len: usize,
) -> Result<Zeroizing<Vec<u8>>, InvalidSigningKey> {
    let mut out = Zeroizing::new(vec![0u8; key_len]);
    match prf {
        Pbkdf2Prf::Sha256 => {
            let mac = Hmac::<Sha256>::new_from_slice(passphrase).map_err(|_| InvalidSigningKey)?;
            pbkdf2_with_mac(&mac, salt, iterations, &mut out);
        }
        Pbkdf2Prf::Sha384 => {
            let mac = Hmac::<Sha384>::new_from_slice(passphrase).map_err(|_| InvalidSigningKey)?;
            pbkdf2_with_mac(&mac, salt, iterations, &mut out);
        }
        Pbkdf2Prf::Sha512 => {
            let mac = Hmac::<Sha512>::new_from_slice(passphrase).map_err(|_| InvalidSigningKey)?;
            pbkdf2_with_mac(&mac, salt, iterations, &mut out);
        }
    }
    Ok(out)
}

fn pbkdf2_with_mac<M: Mac + Clone>(base_mac: &M, salt: &[u8], iterations: u32, out: &mut [u8]) {
    let mut block_index = 1u32;
    let mut offset = 0usize;
    while offset < out.len() {
        let mut first = base_mac.clone();
        first.update(salt);
        first.update(&block_index.to_be_bytes());
        let mut u = Zeroizing::new(first.finalize().into_bytes());
        let mut t = u.clone();
        for _ in 1..iterations {
            let mut next = base_mac.clone();
            next.update(&u);
            u.copy_from_slice(&next.finalize().into_bytes());
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        let take = (out.len() - offset).min(t.len());
        out[offset..offset + take].copy_from_slice(&t[..take]);
        offset += take;
        block_index = block_index.saturating_add(1);
    }
}

fn encrypt_aes256_cbc(
    key: &[u8],
    iv: &[u8; AES_BLOCK_LEN],
    plaintext: &[u8],
) -> Result<Vec<u8>, InvalidSigningKey> {
    let key_arr: &[u8; 32] = key.try_into().map_err(|_| InvalidSigningKey)?;
    let pad_len = AES_BLOCK_LEN - (plaintext.len() % AES_BLOCK_LEN);
    let mut buf = Zeroizing::new(vec![0u8; plaintext.len() + pad_len]);
    buf[..plaintext.len()].copy_from_slice(plaintext);
    let ct = cbc::Encryptor::<aes::Aes256>::new(key_arr.into(), iv.into())
        .encrypt_padded_mut::<Pkcs7>(&mut buf, plaintext.len())
        .map_err(|_| InvalidSigningKey)?;
    Ok(ct.to_vec())
}

fn decrypt_aes_cbc(
    scheme: AesCbcScheme,
    key: &[u8],
    iv: &[u8; AES_BLOCK_LEN],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, InvalidSigningKey> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(AES_BLOCK_LEN) {
        return Err(InvalidSigningKey);
    }
    let mut buf = Zeroizing::new(ciphertext.to_vec());
    let pt_len = match scheme {
        AesCbcScheme::Aes128 => {
            let k: &[u8; 16] = key.try_into().map_err(|_| InvalidSigningKey)?;
            cbc::Decryptor::<aes::Aes128>::new(k.into(), iv.into())
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|_| InvalidSigningKey)?
                .len()
        }
        AesCbcScheme::Aes192 => {
            let k: &[u8; 24] = key.try_into().map_err(|_| InvalidSigningKey)?;
            cbc::Decryptor::<aes::Aes192>::new(k.into(), iv.into())
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|_| InvalidSigningKey)?
                .len()
        }
        AesCbcScheme::Aes256 => {
            let k: &[u8; 32] = key.try_into().map_err(|_| InvalidSigningKey)?;
            cbc::Decryptor::<aes::Aes256>::new(k.into(), iv.into())
                .decrypt_padded_mut::<Pkcs7>(&mut buf)
                .map_err(|_| InvalidSigningKey)?
                .len()
        }
    };
    Ok(Zeroizing::new(buf[..pt_len].to_vec()))
}

fn encode_pbes2_der(
    salt: &[u8],
    iterations: u32,
    iv: &[u8; AES_BLOCK_LEN],
    ciphertext: &[u8],
) -> Result<Vec<u8>, InvalidSigningKey> {
    let pbkdf2 = Pbkdf2Params {
        salt: OctetStringRef::new(salt).map_err(|_| InvalidSigningKey)?,
        iteration_count: iterations,
        key_length: None,
        prf: Some(AlgorithmIdentifier {
            oid: OID_HMAC_WITH_SHA384,
            parameters: Some(AnyRef::NULL),
        }),
    };
    let pbkdf2_der = pbkdf2.to_der().map_err(|_| InvalidSigningKey)?;
    let iv_der = OctetStringRef::new(iv)
        .map_err(|_| InvalidSigningKey)?
        .to_der()
        .map_err(|_| InvalidSigningKey)?;
    let pbes2 = Pbes2Params {
        kdf: AlgorithmIdentifier {
            oid: OID_PBKDF2,
            parameters: Some(AnyRef::from_der(&pbkdf2_der).map_err(|_| InvalidSigningKey)?),
        },
        scheme: AlgorithmIdentifier {
            oid: OID_AES256_CBC_PAD,
            parameters: Some(AnyRef::from_der(&iv_der).map_err(|_| InvalidSigningKey)?),
        },
    };
    let pbes2_der = pbes2.to_der().map_err(|_| InvalidSigningKey)?;
    let info = EncryptedPrivateKeyInfo {
        algorithm: AlgorithmIdentifier {
            oid: OID_PBES2,
            parameters: Some(AnyRef::from_der(&pbes2_der).map_err(|_| InvalidSigningKey)?),
        },
        encrypted_data: OctetStringRef::new(ciphertext).map_err(|_| InvalidSigningKey)?,
    };
    info.to_der().map_err(|_| InvalidSigningKey)
}
