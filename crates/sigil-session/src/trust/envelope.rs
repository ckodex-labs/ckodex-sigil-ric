use super::hwm::{HighWaterMarkStore, SnapshotCommitment};
use super::spki::spki_key_id;
use super::types::{
    Freshness, SignedTrustSnapshot, SnapshotSignature, TRUST_SNAPSHOT_PAYLOAD_TYPE, TrustError,
    TrustRootPolicy, TrustSnapshot, TrustedKey,
};
use crate::jcs;
use base64ct::{Base64, Encoding as _};
use sigil_core::signing::{
    ReceiptSignature, ReceiptSigner, hex_digest, sha384_hex,
    verify_receipt_signature_inline_returning_key_id, verifying_key_id_inline,
};
use std::collections::BTreeSet;

const MAX_SNAPSHOT_SIGNATURES: usize = 64;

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
        if self.signatures.len() > MAX_SNAPSHOT_SIGNATURES {
            return Err(TrustError::Malformed(format!(
                "too many snapshot signatures: {} > {MAX_SNAPSHOT_SIGNATURES}",
                self.signatures.len()
            )));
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

    /// Compute the canonical SHA-384 [`SnapshotCommitment`] for this envelope
    /// and its governing [`TrustRootPolicy`].
    ///
    /// # Errors
    /// Returns [`TrustError`] if payload decoding or canonical serialization fails.
    pub fn commitment(
        &self,
        policy: &TrustRootPolicy,
        snapshot: &TrustSnapshot,
    ) -> Result<SnapshotCommitment, TrustError> {
        let payload_bytes = Base64::decode_vec(&self.payload)
            .map_err(|e| TrustError::Malformed(format!("invalid base64 payload: {e}")))?;
        let policy_val =
            serde_json::to_value(policy).map_err(|e| TrustError::Encoding(e.to_string()))?;
        let policy_canon =
            jcs::canonicalize(&policy_val).map_err(|e| TrustError::Encoding(e.to_string()))?;
        Ok(SnapshotCommitment {
            version: snapshot.version,
            snapshot_sha384: sha384_hex(&payload_bytes),
            root_policy_sha384: sha384_hex(&policy_canon),
        })
    }

    /// Verify threshold signatures and enforce monotonic epoch + content commitment against `hwm`.
    /// Signatures and snapshot consistency are verified before advancing `hwm`.
    ///
    /// # Errors
    /// Returns [`TrustError`] on signature failure, invalid snapshot, equivocation, or rollback.
    pub fn verify_with_hwm(
        &self,
        policy: &TrustRootPolicy,
        hwm: &dyn HighWaterMarkStore,
    ) -> Result<TrustSnapshot, TrustError> {
        let snapshot = self.verify(policy)?;
        let commitment = self.commitment(policy, &snapshot)?;
        hwm.check_and_advance_committed(&commitment)?;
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
