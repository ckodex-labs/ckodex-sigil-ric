use super::{CapabilityLease, DelegationError, default_v1, escape_field};
use crate::delegation::jcs::encode_domain_jcs;
use crate::signing::{ReceiptSignature, hex_digest};
use crate::types::RepresentationReceipt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use std::collections::{BTreeMap, BTreeSet};

/// Domain separator for v2 JCS canonical agent envelope signing messages.
pub const ENVELOPE_SIGNING_DOMAIN_V2: &str = "sigil-envelope-v2";

/// Typed wire envelope carrying representation receipt, delegation lease, and task payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentEnvelope {
    pub envelope_id: String,
    pub lease: CapabilityLease,
    pub receipt: RepresentationReceipt,
    pub payload: String,
    pub signature: Option<ReceiptSignature>,
    /// Signing format version (`1` = legacy pipe-delimited, `2` = JCS canonical JSON).
    #[serde(default = "default_v1")]
    pub signing_version: u32,
    /// Unique per-envelope nonce used for replay protection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub envelope_nonce: Option<String>,
    /// Intended recipient / audience identifier for the envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub audience: Option<String>,
    /// Earliest Unix epoch seconds at which this envelope is valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_before: Option<u64>,
    /// Latest Unix epoch seconds at which this envelope is valid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<u64>,
}

#[derive(Serialize)]
struct EnvelopeSigningPayloadV2<'a> {
    audience: Option<&'a str>,
    envelope_id: &'a str,
    envelope_nonce: Option<&'a str>,
    expires_at: Option<u64>,
    lease_id: &'a str,
    not_before: Option<u64>,
    payload_digest: &'a str,
    payload_len: u64,
    receipt_canonical_digest: &'a str,
    signing_version: u32,
}

impl AgentEnvelope {
    /// Generates the v1 deterministic canonical message for signing an agent envelope.
    pub fn canonical_message(&self) -> String {
        let mut hasher = Sha384::new();
        hasher.update(self.payload.as_bytes());
        let payload_digest = hex_digest(&hasher.finalize());
        format!(
            "sigil-envelope-v1|id={}|lease={}|receipt={}|payload_digest={}|payload_len={}",
            escape_field(&self.envelope_id),
            escape_field(&self.lease.lease_id),
            escape_field(&self.receipt.canonical_digest),
            payload_digest,
            self.payload.len()
        )
    }

    /// Generates the v2 domain-separated JCS canonical JSON signing message for this envelope.
    pub fn canonical_message_v2(&self) -> Result<Vec<u8>, DelegationError> {
        let mut hasher = Sha384::new();
        hasher.update(self.payload.as_bytes());
        let payload_digest = hex_digest(&hasher.finalize());
        let payload = EnvelopeSigningPayloadV2 {
            audience: self.audience.as_deref(),
            envelope_id: &self.envelope_id,
            envelope_nonce: self.envelope_nonce.as_deref(),
            expires_at: self.expires_at,
            lease_id: &self.lease.lease_id,
            not_before: self.not_before,
            payload_digest: &payload_digest,
            payload_len: self.payload.len() as u64,
            receipt_canonical_digest: &self.receipt.canonical_digest,
            signing_version: self.signing_version,
        };
        encode_domain_jcs(ENVELOPE_SIGNING_DOMAIN_V2, &payload)
    }
}

/// In-memory revocation registry tracking revoked lease IDs and revocation epoch.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RevocationRegistry {
    pub current_epoch: u64,
    pub revoked_lease_ids: BTreeSet<String>,
    #[serde(default)]
    pub parent_map: BTreeMap<String, String>,
}

impl RevocationRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn revoke(&mut self, lease_id: impl Into<String>) {
        self.revoked_lease_ids.insert(lease_id.into());
    }

    pub fn record_lineage(
        &mut self,
        lease_id: impl Into<String>,
        parent_lease_id: impl Into<String>,
    ) {
        self.parent_map
            .insert(lease_id.into(), parent_lease_id.into());
    }

    pub fn advance_epoch(&mut self) {
        self.current_epoch = self.current_epoch.saturating_add(1);
    }

    pub fn is_revoked(&self, lease: &CapabilityLease) -> bool {
        if lease.revocation_epoch < self.current_epoch {
            return true;
        }
        if self.revoked_lease_ids.contains(&lease.lease_id) {
            return true;
        }
        if let Some(parent) = &lease.parent_lease_id {
            if self.revoked_lease_ids.contains(parent) {
                return true;
            }
            let mut visited = BTreeSet::new();
            visited.insert(lease.lease_id.as_str());
            let mut curr = parent.as_str();
            while visited.insert(curr) {
                let Some(ancestor) = self.parent_map.get(curr) else {
                    return false;
                };
                if self.revoked_lease_ids.contains(ancestor) {
                    return true;
                }
                curr = ancestor.as_str();
            }
            // Cycle detected in revocation lineage: fail closed.
            return true;
        }
        false
    }
}
