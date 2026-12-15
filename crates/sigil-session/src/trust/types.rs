use serde::{Deserialize, Serialize};

/// DSSE payload type for a serialized [`TrustSnapshot`].
pub const TRUST_SNAPSHOT_PAYLOAD_TYPE: &str = "application/vnd.sigil.trust-snapshot+json";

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
    #[error(
        "trust snapshot equivocation at version {version}: committed {expected_digest}, candidate {actual_digest}"
    )]
    EquivocationDetected {
        version: u64,
        expected_digest: String,
        actual_digest: String,
    },
    #[error("required established high-water mark state missing at {0}")]
    MissingEstablishedState(String),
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
