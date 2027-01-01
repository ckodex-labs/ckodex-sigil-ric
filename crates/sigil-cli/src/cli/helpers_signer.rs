//! Key resolution, memory hardening, passphrase custody, and receipt-signer loaders.

use crate::cli::helpers::{MAX_KEY_BYTES, MAX_PASSPHRASE_BYTES, read_bounded_to_string};
use crate::cli::types::KeyAlgorithmArg;
use anyhow::{Result, anyhow};
use sigil_core::EcdsaP384Signer;
use sigil_core::signing::{MlDsa65Signer, MlDsa87Signer, ReceiptSigner};
use std::path::PathBuf;
use zeroize::Zeroizing;

/// Resolve either an inline key string or an explicit `--*-file` path without
/// probing the filesystem when an inline string is passed (ADR-002).
pub fn resolve_key_input(
    inline: Option<&str>,
    file: Option<&PathBuf>,
    label: &str,
) -> Result<Option<String>> {
    if let Some(path) = file {
        let contents = read_bounded_to_string(path, MAX_KEY_BYTES, label)?;
        return Ok(Some(contents));
    }
    Ok(inline.map(str::to_string))
}

/// If an inline key flag value failed parsing and matches an existing path on
/// disk, return an explicit hint suggesting `file_flag` (`--key-file` etc.).
/// Never called when inline key parsing succeeded.
pub fn inline_key_path_hint(inline: Option<&str>, file_flag: &str) -> Option<String> {
    let val = inline?;
    if sigil_core::signing::verifying_key_id_inline(val).is_err()
        && std::path::Path::new(val).exists()
    {
        Some(format!(
            "`{val}` is an existing path on disk; pass `{file_flag} {val}` to read a key from a file"
        ))
    } else {
        None
    }
}

/// Disable core dumps (`RLIMIT_CORE = 0`) so secret keys in process memory
/// cannot be written to disk on abort or signal.
pub fn harden_process_memory() -> Result<()> {
    #[cfg(unix)]
    {
        use rustix::process::{Resource, Rlimit, setrlimit};

        let zero = Rlimit {
            current: Some(0),
            maximum: Some(0),
        };
        setrlimit(Resource::Core, zero)
            .map_err(|err| anyhow!("failed to set RLIMIT_CORE=0: {err}"))?;
    }
    Ok(())
}

/// Signer wrapper supporting ECDSA P-384, ML-DSA-65, and ML-DSA-87 keys.
#[derive(Clone, Debug)]
pub enum LoadedSigner {
    P384(EcdsaP384Signer),
    MlDsa65(MlDsa65Signer),
    MlDsa87(MlDsa87Signer),
}

impl LoadedSigner {
    pub fn generate(algorithm: KeyAlgorithmArg) -> Result<Self> {
        match algorithm {
            KeyAlgorithmArg::EcdsaP384 => Ok(Self::P384(
                EcdsaP384Signer::generate().map_err(|e| anyhow!("{e}"))?,
            )),
            KeyAlgorithmArg::MlDsa65 => Ok(Self::MlDsa65(
                MlDsa65Signer::generate().map_err(|e| anyhow!("{e}"))?,
            )),
            KeyAlgorithmArg::MlDsa87 => Ok(Self::MlDsa87(
                MlDsa87Signer::generate().map_err(|e| anyhow!("{e}"))?,
            )),
        }
    }

    pub fn from_pkcs8_pem_with_passphrase(pem: &str, passphrase: Option<&str>) -> Result<Self> {
        if let Ok(s) = EcdsaP384Signer::from_pkcs8_pem_with_passphrase(pem, passphrase) {
            return Ok(Self::P384(s));
        }
        if let Ok(s) = MlDsa65Signer::from_pkcs8_pem_with_passphrase(pem, passphrase) {
            return Ok(Self::MlDsa65(s));
        }
        if let Ok(s) = MlDsa87Signer::from_pkcs8_pem_with_passphrase(pem, passphrase) {
            return Ok(Self::MlDsa87(s));
        }
        Err(anyhow!("unsupported or invalid PKCS#8 PEM signing key"))
    }

    pub fn public_key_pem(&self) -> Result<String> {
        match self {
            Self::P384(s) => s.public_key_pem().map_err(|e| anyhow!("{e}")),
            Self::MlDsa65(s) => s.public_key_pem().map_err(|e| anyhow!("{e}")),
            Self::MlDsa87(s) => s.public_key_pem().map_err(|e| anyhow!("{e}")),
        }
    }

    pub fn verification_key_hex(&self) -> String {
        match self {
            Self::P384(s) => s.verification_key_hex(),
            Self::MlDsa65(s) => s.verification_key_hex(),
            Self::MlDsa87(s) => s.verification_key_hex(),
        }
    }

    pub fn spki_key_id(&self) -> Result<String> {
        match self {
            Self::P384(s) => Ok(sigil_session::spki_key_id_for_signer(s)?),
            Self::MlDsa65(s) => Ok(sigil_session::spki_key_id_for_ml_dsa65_signer(s)?),
            Self::MlDsa87(s) => Ok(sigil_session::spki_key_id_for_ml_dsa87_signer(s)?),
        }
    }

    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>> {
        match self {
            Self::P384(s) => s
                .to_pkcs8_pem()
                .map(Zeroizing::new)
                .map_err(|e| anyhow!("{e}")),
            Self::MlDsa65(s) => s.to_pkcs8_pem().map_err(|e| anyhow!("{e}")),
            Self::MlDsa87(s) => s.to_pkcs8_pem().map_err(|e| anyhow!("{e}")),
        }
    }

    pub fn to_encrypted_pkcs8_pem(&self, passphrase: &str) -> Result<Zeroizing<String>> {
        match self {
            Self::P384(s) => s
                .to_encrypted_pkcs8_pem(passphrase)
                .map(Zeroizing::new)
                .map_err(|e| anyhow!("{e}")),
            Self::MlDsa65(s) => s
                .to_encrypted_pkcs8_pem(passphrase)
                .map_err(|e| anyhow!("{e}")),
            Self::MlDsa87(s) => s
                .to_encrypted_pkcs8_pem(passphrase)
                .map_err(|e| anyhow!("{e}")),
        }
    }

    pub fn to_authenticated_pkcs8_pem(&self, passphrase: &str) -> Result<Zeroizing<String>> {
        match self {
            Self::P384(s) => s
                .to_authenticated_pkcs8_pem(passphrase)
                .map_err(|e| anyhow!("{e}")),
            Self::MlDsa65(s) => s
                .to_authenticated_pkcs8_pem(passphrase)
                .map_err(|e| anyhow!("{e}")),
            Self::MlDsa87(s) => s
                .to_authenticated_pkcs8_pem(passphrase)
                .map_err(|e| anyhow!("{e}")),
        }
    }
}

impl ReceiptSigner for LoadedSigner {
    fn key_id(&self) -> String {
        match self {
            Self::P384(s) => s.key_id(),
            Self::MlDsa65(s) => s.key_id(),
            Self::MlDsa87(s) => s.key_id(),
        }
    }

    fn algorithm(&self) -> String {
        match self {
            Self::P384(s) => s.algorithm(),
            Self::MlDsa65(s) => s.algorithm(),
            Self::MlDsa87(s) => s.algorithm(),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::P384(s) => s.sign(message),
            Self::MlDsa65(s) => s.sign(message),
            Self::MlDsa87(s) => s.sign(message),
        }
    }
}

/// Read a passphrase from a bounded regular file into zeroized memory.
pub fn read_passphrase_file_zeroizing(path: &std::path::Path) -> Result<Zeroizing<String>> {
    let mut raw = Zeroizing::new(read_bounded_to_string(
        path,
        MAX_PASSPHRASE_BYTES,
        "passphrase file",
    )?);
    while raw.ends_with(['\r', '\n']) {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(anyhow!("passphrase file {} is empty", path.display()));
    }
    Ok(raw)
}

/// Read a passphrase from a bounded regular file, trimming trailing line endings.
pub fn read_passphrase_file(path: &std::path::Path) -> Result<String> {
    Ok(read_passphrase_file_zeroizing(path)?.as_str().to_owned())
}

/// Load a signing key (`ECDSA P-384`, `ML-DSA-65`, or `ML-DSA-87`) with optional passphrase.
pub fn load_receipt_signer(
    path: &std::path::Path,
    passphrase_file: Option<&PathBuf>,
) -> Result<LoadedSigner> {
    harden_process_memory()?;
    let pem = Zeroizing::new(read_bounded_to_string(path, MAX_KEY_BYTES, "signing key")?);
    let passphrase = passphrase_file
        .map(|p| read_passphrase_file_zeroizing(p))
        .transpose()?;
    LoadedSigner::from_pkcs8_pem_with_passphrase(&pem, passphrase.as_deref().map(String::as_str))
        .map_err(|_| {
            anyhow!(
                "invalid or encrypted PKCS#8 PEM signing key in {} (check format or --signing-key-passphrase-file)",
                path.display()
            )
        })
}

/// Load an `EcdsaP384Signer` from PKCS#8 PEM with optional passphrase file.
pub fn load_p384_signer(
    path: &std::path::Path,
    passphrase_file: Option<&PathBuf>,
) -> Result<EcdsaP384Signer> {
    harden_process_memory()?;
    let pem = Zeroizing::new(read_bounded_to_string(path, MAX_KEY_BYTES, "signing key")?);
    let passphrase = passphrase_file
        .map(|p| read_passphrase_file_zeroizing(p))
        .transpose()?;
    EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&pem, passphrase.as_deref().map(String::as_str))
        .map_err(|_| {
            anyhow!(
                "invalid or encrypted PKCS#8 PEM signing key in {} (check format or --signing-key-passphrase-file)",
                path.display()
            )
        })
}

/// Load the `--signing-key` PEM file into a shared signer, if provided.
pub fn load_signing_key(
    path: Option<&PathBuf>,
) -> Result<Option<std::sync::Arc<dyn ReceiptSigner>>> {
    load_signing_key_with_passphrase(path, None)
}

/// Load the `--signing-key` PEM file with an optional passphrase file.
pub fn load_signing_key_with_passphrase(
    path: Option<&PathBuf>,
    passphrase_file: Option<&PathBuf>,
) -> Result<Option<std::sync::Arc<dyn ReceiptSigner>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let signer = load_receipt_signer(path, passphrase_file)?;
    Ok(Some(std::sync::Arc::new(signer)))
}
