//! Separately provisioned trust material for offline verification.
//!
//! A verifier looks the receipt's `key_id` up in a [`TrustSnapshot`] and
//! verifies with the key found there. A key carried by the receipt itself is
//! never used. The snapshot records when it was issued, how long it may be
//! relied on, and each key's revocation status as known at that time, so a
//! report can say "stale" or "unknown" instead of implying "good".

use serde::{Deserialize, Serialize};
use sigil_core::signing::verifying_key_id_inline;
use std::collections::BTreeSet;

/// Revocation status of a key as recorded in the snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RevocationStatus {
    Good,
    Revoked,
    /// The snapshot's source could not say.
    Unknown,
}

/// Age of the snapshot relative to the evaluation time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Freshness {
    Current,
    /// Older than `max_age_secs`: revocations issued since may be missing.
    Stale,
    /// Issued after the evaluation time (clock skew or a wrong snapshot).
    NotYetValid,
}

/// One trusted verification key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKey {
    /// 16-hex key id, `SHA-256(SEC1 point)[..8]`, as `sigil-core` derives it.
    pub key_id: String,
    /// SPKI PEM or uncompressed SEC1 hex.
    pub public_key: String,
    pub revocation: RevocationStatus,
}

/// A point-in-time set of trusted keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustSnapshot {
    pub snapshot_id: String,
    pub issued_at_unix: u64,
    pub max_age_secs: u64,
    pub keys: Vec<TrustedKey>,
}

/// Trust material that does not hold together.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TrustError {
    #[error("trust snapshot is not valid JSON for this schema")]
    Malformed,
    #[error("key {0}: public key does not parse")]
    InvalidKey(String),
    #[error("key {0}: declared key_id does not match the public key")]
    KeyIdMismatch(String),
    #[error("key {0} appears more than once")]
    DuplicateKeyId(String),
}

impl TrustSnapshot {
    /// Parse and check a snapshot.
    ///
    /// # Errors
    /// Returns [`TrustError`] for malformed JSON or inconsistent keys.
    pub fn from_json(bytes: &[u8]) -> Result<Self, TrustError> {
        let snapshot: Self = serde_json::from_slice(bytes).map_err(|_| TrustError::Malformed)?;
        snapshot.check()?;
        Ok(snapshot)
    }

    /// Every declared `key_id` must be the one derived from its public key,
    /// and appear once.
    ///
    /// # Errors
    /// Returns the first inconsistency found.
    pub fn check(&self) -> Result<(), TrustError> {
        let mut seen = BTreeSet::new();
        for key in &self.keys {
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

    /// Freshness at `now_unix`.
    #[must_use]
    pub fn freshness(&self, now_unix: u64) -> Freshness {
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
