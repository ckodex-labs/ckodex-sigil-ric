//! Separately provisioned trust material for offline verification.
//!
//! A verifier looks the receipt's `key_id` up in a [`TrustSnapshot`] and
//! verifies with the key found there. A key carried by the receipt itself is
//! never used. Snapshots are versioned, expiring, and wrapped in a DSSE-style
//! [`SignedTrustSnapshot`] verified against a k-of-n [`TrustRootPolicy`], with
//! a monotonic [`HighWaterMarkStore`] preventing rollback.

use crate::jcs;
use base64ct::{Base64, Encoding as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use sigil_core::signing::{
    EcdsaP384Signer, ReceiptSignature, ReceiptSigner, hex_digest,
    verify_receipt_signature_inline_returning_key_id, verifying_key_id_inline,
};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Write as _};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

/// DSSE payload type for a serialized [`TrustSnapshot`].
pub const TRUST_SNAPSHOT_PAYLOAD_TYPE: &str = "application/vnd.sigil.trust-snapshot+json";

const PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_END: &str = "-----END PUBLIC KEY-----";
const UNCOMPRESSED_P384_SEC1_LEN: usize = 97;

/// RFC 5480 SubjectPublicKeyInfo DER header for NIST P-384 (`id-ecPublicKey`,
/// `secp384r1`) preceding a 97-byte uncompressed SEC1 point.
const P384_SPKI_HEADER: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

static HWM_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Revocation status of a key as recorded in the snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationStatus {
    Good,
    Revoked,
    /// The snapshot's source could not say.
    Unknown,
}

/// Age and signed-expiry state of the snapshot relative to evaluation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Current,
    /// Older than `max_age_secs`: revocations issued since may be missing.
    Stale,
    /// Issued after the evaluation time (clock skew or a wrong snapshot).
    NotYetValid,
    /// Past signed `expires_unix`: hard rejection (TUF freeze defence).
    Expired,
}

/// Per-key validity window status relative to evaluation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyValidity {
    Valid,
    NotYetValid,
    Expired,
}

/// One trusted verification key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    /// 16-hex legacy key id, `SHA-256(SEC1 point)[..8]`.
    pub key_id: String,
    /// 64-hex algorithm-neutral key id, `SHA-256(SPKI DER)`.
    pub spki_key_id: String,
    /// Signature algorithm identifier (e.g. `ecdsa-p384-sha384`).
    pub algorithm: String,
    /// SPKI PEM or uncompressed SEC1 hex.
    pub public_key: String,
    pub revocation: RevocationStatus,
    /// Inclusive validity start (Unix seconds).
    pub valid_from_unix: u64,
    /// Optional inclusive validity end (Unix seconds).
    pub valid_until_unix: Option<u64>,
    /// Optional revocation timestamp (Unix seconds).
    pub revoked_at_unix: Option<u64>,
}

impl TrustedKey {
    /// Evaluate inclusive validity bounds at `now_unix`.
    #[must_use]
    pub fn validity_at(&self, now_unix: u64) -> KeyValidity {
        if now_unix < self.valid_from_unix {
            KeyValidity::NotYetValid
        } else if self.valid_until_unix.is_some_and(|until| now_unix > until) {
            KeyValidity::Expired
        } else {
            KeyValidity::Valid
        }
    }
}

/// A point-in-time set of trusted keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustSnapshot {
    pub snapshot_id: String,
    pub version: u64,
    pub issued_at_unix: u64,
    pub expires_unix: u64,
    pub max_age_secs: u64,
    pub keys: Vec<TrustedKey>,
}

/// One root signature in a [`SignedTrustSnapshot`] envelope.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotSignature {
    pub key_id: String,
    /// Standard Base64 signature bytes over DSSE PAE.
    pub sig: String,
}

/// DSSE-style signed envelope carrying a [`TrustSnapshot`] payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTrustSnapshot {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    /// Standard Base64 JSON payload (`TrustSnapshot`).
    pub payload: String,
    pub signatures: Vec<SnapshotSignature>,
}

/// One trusted root key authorized to sign [`TrustSnapshot`] envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RootTrustKey {
    pub key_id: String,
    pub algorithm: String,
    pub public_key: String,
}

/// Threshold trust-root policy for verifying [`SignedTrustSnapshot`] envelopes.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustRootPolicy {
    pub threshold: usize,
    pub root_keys: Vec<RootTrustKey>,
}

/// Trust material that does not hold together.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TrustError {
    #[error("trust snapshot is not valid JSON for this schema: {0}")]
    Malformed(String),
    #[error("key {0}: public key does not parse")]
    InvalidKey(String),
    #[error("key {0}: declared key_id does not match the public key")]
    KeyIdMismatch(String),
    #[error("key {0}: declared spki_key_id does not match the SPKI DER digest")]
    SpkiKeyIdMismatch(String),
    #[error("key {0} appears more than once")]
    DuplicateKeyId(String),
    #[error("key {0}: invalid validity window or empty algorithm")]
    InvalidKeyMetadata(String),
    #[error("invalid trust root policy: {0}")]
    InvalidPolicy(String),
    #[error("unexpected DSSE payloadType: {0}")]
    InvalidPayloadType(String),
    #[error("snapshot signature threshold not met: required {required}, verified {verified}")]
    ThresholdNotMet { required: usize, verified: usize },
    #[error(
        "trust snapshot rollback detected: candidate version {candidate} < high-water mark {current}"
    )]
    RollbackDetected { current: u64, candidate: u64 },
    #[error("high-water mark store failed: {0}")]
    HighWaterMarkIo(String),
    #[error("trust snapshot encoding failed: {0}")]
    Encoding(String),
    #[error("trust snapshot {snapshot_id} expired at {expires_unix} (now {now_unix})")]
    SnapshotExpired {
        snapshot_id: String,
        expires_unix: u64,
        now_unix: u64,
    },
}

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

impl TrustSnapshot {
    /// Parse and check a snapshot, preserving serde error details.
    ///
    /// # Errors
    /// Returns [`TrustError`] for malformed JSON or inconsistent keys.
    pub fn from_json(bytes: &[u8]) -> Result<Self, TrustError> {
        let snapshot: Self =
            serde_json::from_slice(bytes).map_err(|e| TrustError::Malformed(e.to_string()))?;
        snapshot.check()?;
        Ok(snapshot)
    }

    /// Check that every key's `key_id`, `spki_key_id`, algorithm, and validity
    /// window are consistent and unique.
    ///
    /// # Errors
    /// Returns the first inconsistency found.
    pub fn check(&self) -> Result<(), TrustError> {
        let mut seen_ids = BTreeSet::new();
        let mut seen_spki = BTreeSet::new();
        for key in &self.keys {
            validate_trusted_key(key)?;
            if !seen_ids.insert(key.key_id.as_str()) {
                return Err(TrustError::DuplicateKeyId(key.key_id.clone()));
            }
            if !seen_spki.insert(key.spki_key_id.as_str()) {
                return Err(TrustError::DuplicateKeyId(key.spki_key_id.clone()));
            }
        }
        Ok(())
    }

    /// Freshness at `now_unix`. Signed expiry dominates staleness and issue time.
    #[must_use]
    pub fn freshness(&self, now_unix: u64) -> Freshness {
        if now_unix > self.expires_unix {
            return Freshness::Expired;
        }
        match now_unix.checked_sub(self.issued_at_unix) {
            None => Freshness::NotYetValid,
            Some(age) if age > self.max_age_secs => Freshness::Stale,
            Some(_) => Freshness::Current,
        }
    }

    /// The trusted key with this id, if any.
    #[must_use]
    pub fn key(&self, key_id: &str) -> Option<&TrustedKey> {
        self.keys.iter().find(|key| key.key_id == key_id)
    }
}

fn validate_trusted_key(key: &TrustedKey) -> Result<(), TrustError> {
    if key.algorithm.trim().is_empty() {
        return Err(TrustError::InvalidKeyMetadata(key.key_id.clone()));
    }
    if let Some(until) = key.valid_until_unix
        && until < key.valid_from_unix
    {
        return Err(TrustError::InvalidKeyMetadata(key.key_id.clone()));
    }
    let derived_id = verifying_key_id_inline(&key.public_key)
        .map_err(|_| TrustError::InvalidKey(key.key_id.clone()))?;
    if derived_id != key.key_id {
        return Err(TrustError::KeyIdMismatch(key.key_id.clone()));
    }
    let derived_spki =
        spki_key_id(&key.public_key).map_err(|_| TrustError::InvalidKey(key.key_id.clone()))?;
    if derived_spki != key.spki_key_id {
        return Err(TrustError::SpkiKeyIdMismatch(key.key_id.clone()));
    }
    Ok(())
}

impl TrustRootPolicy {
    /// Parse and validate a root policy JSON document.
    ///
    /// # Errors
    /// Returns [`TrustError`] if JSON is invalid or policy invariants fail.
    pub fn from_json(bytes: &[u8]) -> Result<Self, TrustError> {
        let policy: Self =
            serde_json::from_slice(bytes).map_err(|e| TrustError::Malformed(e.to_string()))?;
        policy.check()?;
        Ok(policy)
    }

    /// Ensure threshold >= 1, threshold <= `root_keys.len()`, and keys are valid
    /// and unique by `key_id`.
    ///
    /// # Errors
    /// Returns [`TrustError`] on invalid policy configuration.
    pub fn check(&self) -> Result<(), TrustError> {
        if self.threshold == 0 || self.threshold > self.root_keys.len() {
            return Err(TrustError::InvalidPolicy(format!(
                "threshold {} invalid for {} root keys",
                self.threshold,
                self.root_keys.len()
            )));
        }
        let mut seen = BTreeSet::new();
        for key in &self.root_keys {
            if key.algorithm.trim().is_empty() {
                return Err(TrustError::InvalidKeyMetadata(key.key_id.clone()));
            }
            let derived = verifying_key_id_inline(&key.public_key)
                .map_err(|_| TrustError::InvalidKey(key.key_id.clone()))?;
            if derived != key.key_id {
                return Err(TrustError::KeyIdMismatch(key.key_id.clone()));
            }
            if !seen.insert(key.key_id.as_str()) {
                return Err(TrustError::DuplicateKeyId(key.key_id.clone()));
            }
        }
        Ok(())
    }
}

impl SignedTrustSnapshot {
    /// Parse a signed snapshot envelope from JSON.
    ///
    /// # Errors
    /// Returns [`TrustError::Malformed`] with serde error details on invalid JSON.
    pub fn from_json(bytes: &[u8]) -> Result<Self, TrustError> {
        serde_json::from_slice(bytes).map_err(|e| TrustError::Malformed(e.to_string()))
    }

    /// Serialize this signed snapshot envelope to JSON.
    ///
    /// # Errors
    /// Returns [`TrustError::Encoding`] if serialization fails.
    pub fn to_json(&self) -> Result<Vec<u8>, TrustError> {
        serde_json::to_vec(self).map_err(|e| TrustError::Encoding(e.to_string()))
    }

    /// Canonicalize `snapshot` and sign a DSSE envelope with each signer.
    ///
    /// # Errors
    /// Returns [`TrustError`] if the snapshot is inconsistent or cannot encode.
    pub fn sign(
        snapshot: &TrustSnapshot,
        signers: &[&dyn ReceiptSigner],
    ) -> Result<Self, TrustError> {
        snapshot.check()?;
        let value =
            serde_json::to_value(snapshot).map_err(|e| TrustError::Encoding(e.to_string()))?;
        let payload_bytes =
            jcs::canonicalize(&value).map_err(|e| TrustError::Encoding(e.to_string()))?;
        let pae = dsse_pae(TRUST_SNAPSHOT_PAYLOAD_TYPE, &payload_bytes);
        let signatures = signers
            .iter()
            .map(|signer| SnapshotSignature {
                key_id: signer.key_id(),
                sig: Base64::encode_string(&signer.sign(&pae)),
            })
            .collect();
        Ok(Self {
            payload_type: TRUST_SNAPSHOT_PAYLOAD_TYPE.to_string(),
            payload: Base64::encode_string(&payload_bytes),
            signatures,
        })
    }

    /// Verify threshold signatures against `policy` (deduplicated by `key_id`)
    /// and return the validated inner [`TrustSnapshot`].
    ///
    /// # Errors
    /// Returns [`TrustError`] on policy error, signature failure, or invalid snapshot.
    pub fn verify(&self, policy: &TrustRootPolicy) -> Result<TrustSnapshot, TrustError> {
        policy.check()?;
        if self.payload_type != TRUST_SNAPSHOT_PAYLOAD_TYPE {
            return Err(TrustError::InvalidPayloadType(self.payload_type.clone()));
        }
        let payload_bytes = Base64::decode_vec(&self.payload)
            .map_err(|e| TrustError::Malformed(format!("invalid base64 payload: {e}")))?;
        let pae = dsse_pae(&self.payload_type, &payload_bytes);
        let verified = count_verified_root_signers(&self.signatures, policy, &pae);
        if verified < policy.threshold {
            return Err(TrustError::ThresholdNotMet {
                required: policy.threshold,
                verified,
            });
        }
        TrustSnapshot::from_json(&payload_bytes)
    }

    /// Verify threshold signatures and enforce monotonic version against `hwm`.
    /// Signatures and snapshot consistency are verified before advancing `hwm`.
    ///
    /// # Errors
    /// Returns [`TrustError`] on signature failure, invalid snapshot, or rollback.
    pub fn verify_with_hwm(
        &self,
        policy: &TrustRootPolicy,
        hwm: &dyn HighWaterMarkStore,
    ) -> Result<TrustSnapshot, TrustError> {
        let snapshot = self.verify(policy)?;
        hwm.check_and_advance(snapshot.version)?;
        Ok(snapshot)
    }
}

fn count_verified_root_signers(
    signatures: &[SnapshotSignature],
    policy: &TrustRootPolicy,
    pae: &[u8],
) -> usize {
    let mut verified_keys = BTreeSet::new();
    for entry in signatures {
        if verified_keys.contains(entry.key_id.as_str()) {
            continue;
        }
        let Some(root_key) = policy.root_keys.iter().find(|k| k.key_id == entry.key_id) else {
            continue;
        };
        let Ok(sig_bytes) = Base64::decode_vec(&entry.sig) else {
            continue;
        };
        let receipt_sig = ReceiptSignature {
            algorithm: root_key.algorithm.clone(),
            key_id: root_key.key_id.clone(),
            signature: hex_digest(&sig_bytes),
        };
        if verify_receipt_signature_inline_returning_key_id(pae, &receipt_sig, &root_key.public_key)
            .is_ok_and(|id| id == root_key.key_id)
        {
            verified_keys.insert(entry.key_id.as_str());
        }
    }
    verified_keys.len()
}

pub(crate) fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let header = format!(
        "DSSEv1 {} {} {} ",
        payload_type.len(),
        payload_type,
        payload.len()
    );
    let mut out = Vec::with_capacity(header.len() + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Persistent monotonic high-water mark store for [`TrustSnapshot::version`].
pub trait HighWaterMarkStore: Send + Sync {
    /// Return the currently persisted version, if any.
    ///
    /// # Errors
    /// Returns [`TrustError::HighWaterMarkIo`] if persisted state is unreadable.
    fn current(&self) -> Result<Option<u64>, TrustError>;

    /// Reject `version < current` with [`TrustError::RollbackDetected`];
    /// otherwise atomically advance the persisted version to `version`.
    ///
    /// # Errors
    /// Returns [`TrustError::RollbackDetected`] or [`TrustError::HighWaterMarkIo`].
    fn check_and_advance(&self, version: u64) -> Result<(), TrustError>;
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HwmRecord {
    version: u64,
}

/// Atomic file-backed [`HighWaterMarkStore`].
#[derive(Debug)]
pub struct FileHighWaterMarkStore {
    path: PathBuf,
    guard: Mutex<()>,
}

impl FileHighWaterMarkStore {
    /// Store the high-water mark at `path`.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            guard: Mutex::new(()),
        }
    }

    /// Path to the persisted high-water mark file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn read_unlocked(&self) -> Result<Option<u64>, TrustError> {
        match fs::read(&self.path) {
            Ok(bytes) => {
                let record: HwmRecord = serde_json::from_slice(&bytes)
                    .map_err(|e| TrustError::HighWaterMarkIo(format!("corrupt hwm file: {e}")))?;
                Ok(Some(record.version))
            }
            Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
            Err(err) => Err(TrustError::HighWaterMarkIo(err.to_string())),
        }
    }

    fn write_atomic_unlocked(&self, version: u64) -> Result<(), TrustError> {
        let parent = self
            .path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|e| TrustError::HighWaterMarkIo(e.to_string()))?;
        let seq = HWM_TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = parent.join(format!(".hwm.{}.{seq}.tmp", std::process::id()));
        let bytes = serde_json::to_vec(&HwmRecord { version })
            .map_err(|e| TrustError::HighWaterMarkIo(e.to_string()))?;
        let write_result = (|| -> std::io::Result<()> {
            let mut file = File::create(&tmp_path)?;
            file.write_all(&bytes)?;
            file.sync_all()?;
            fs::rename(&tmp_path, &self.path)
        })();
        if let Err(err) = write_result {
            let _ = fs::remove_file(&tmp_path);
            return Err(TrustError::HighWaterMarkIo(err.to_string()));
        }
        Ok(())
    }
}

impl HighWaterMarkStore for FileHighWaterMarkStore {
    fn current(&self) -> Result<Option<u64>, TrustError> {
        let _lock = self
            .guard
            .lock()
            .map_err(|_| TrustError::HighWaterMarkIo("hwm mutex poisoned".into()))?;
        self.read_unlocked()
    }

    fn check_and_advance(&self, version: u64) -> Result<(), TrustError> {
        let _lock = self
            .guard
            .lock()
            .map_err(|_| TrustError::HighWaterMarkIo("hwm mutex poisoned".into()))?;
        if let Some(current) = self.read_unlocked()? {
            if version < current {
                return Err(TrustError::RollbackDetected {
                    current,
                    candidate: version,
                });
            }
            if version == current {
                return Ok(());
            }
        }
        self.write_atomic_unlocked(version)
    }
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
