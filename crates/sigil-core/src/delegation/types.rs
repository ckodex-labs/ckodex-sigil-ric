use crate::delegation::jcs::{canonicalize_json, encode_domain_jcs};
use crate::signing::ReceiptSignature;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

mod capability;
mod envelope;

pub use capability::{AuthorityCeiling, Capability, is_attenuated};
pub use envelope::{AgentEnvelope, ENVELOPE_SIGNING_DOMAIN_V2, RevocationRegistry};

/// Domain separator for v2 JCS canonical capability lease signing messages.
pub const LEASE_SIGNING_DOMAIN_V2: &str = "sigil-lease-v2";

pub(super) fn default_v1() -> u32 {
    1
}

pub(super) fn escape_field(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace('=', "\\=")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

/// Cryptographically bound delegation lease issued from a principal to an agent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapabilityLease {
    /// Unique lease identifier.
    pub lease_id: String,
    /// Parent lease ID in the delegation tree, or None for root intent.
    pub parent_lease_id: Option<String>,
    /// Identity of the delegating principal.
    pub principal: String,
    /// Identity of the delegated agent.
    pub delegatee: String,
    /// Current recursion depth where 0 represents root and 1 represents first child.
    pub depth: u32,
    /// Hard recursion depth limit.
    pub max_depth: u32,
    /// Attenuated set of permitted capabilities.
    pub capabilities: BTreeSet<Capability>,
    /// Maximum authority ceiling.
    pub authority_ceiling: AuthorityCeiling,
    /// SHA-384 canonical digest of the admitted task representation receipt.
    pub representation_digest: String,
    /// Issue timestamp in Unix epoch seconds.
    pub issued_at: u64,
    /// Expiration timestamp in Unix epoch seconds.
    pub expires_at: u64,
    /// Monotonic revocation epoch.
    pub revocation_epoch: u64,
    /// ECDSA P-384 signature over canonical lease message by delegator.
    pub signature: Option<ReceiptSignature>,
    /// Signing format version (`1` = legacy pipe-delimited, `2` = JCS canonical JSON).
    #[serde(default = "default_v1")]
    pub signing_version: u32,
}

#[derive(Serialize)]
struct LeaseSigningPayloadV2<'a> {
    authority_ceiling: AuthorityCeiling,
    capabilities: Vec<serde_json::Value>,
    delegatee: &'a str,
    depth: u32,
    expires_at: u64,
    issued_at: u64,
    lease_id: &'a str,
    max_depth: u32,
    parent_lease_id: Option<&'a str>,
    principal: &'a str,
    representation_digest: &'a str,
    revocation_epoch: u64,
    signing_version: u32,
}

impl CapabilityLease {
    /// Generates the v1 pipe-delimited deterministic signing message for this lease.
    pub fn canonical_message(&self) -> String {
        let mut caps_list: Vec<String> = self
            .capabilities
            .iter()
            .map(|c| serde_json::to_string(c).unwrap_or_default())
            .collect();
        caps_list.sort();
        let caps_joined = caps_list.join(";");

        format!(
            "sigil-lease-v1|id={}|parent={}|principal={}|delegatee={}|depth={}|max_depth={}|ceiling={:?}|rep={}|issued={}|expires={}|epoch={}|caps={}",
            escape_field(&self.lease_id),
            escape_field(self.parent_lease_id.as_deref().unwrap_or("none")),
            escape_field(&self.principal),
            escape_field(&self.delegatee),
            self.depth,
            self.max_depth,
            self.authority_ceiling,
            escape_field(&self.representation_digest),
            self.issued_at,
            self.expires_at,
            self.revocation_epoch,
            escape_field(&caps_joined)
        )
    }

    /// Generates the v2 domain-separated JCS canonical JSON signing message for this lease.
    pub fn canonical_message_v2(&self) -> Result<Vec<u8>, DelegationError> {
        let mut cap_items: Vec<(Vec<u8>, serde_json::Value)> =
            Vec::with_capacity(self.capabilities.len());
        for cap in &self.capabilities {
            let val = serde_json::to_value(cap)
                .map_err(|e| DelegationError::CanonicalEncoding(e.to_string()))?;
            let bytes = canonicalize_json(&val)?;
            cap_items.push((bytes, val));
        }
        cap_items.sort_by(|a, b| a.0.cmp(&b.0));
        let capabilities = cap_items.into_iter().map(|(_, v)| v).collect();

        let payload = LeaseSigningPayloadV2 {
            authority_ceiling: self.authority_ceiling,
            capabilities,
            delegatee: &self.delegatee,
            depth: self.depth,
            expires_at: self.expires_at,
            issued_at: self.issued_at,
            lease_id: &self.lease_id,
            max_depth: self.max_depth,
            parent_lease_id: self.parent_lease_id.as_deref(),
            principal: &self.principal,
            representation_digest: &self.representation_digest,
            revocation_epoch: self.revocation_epoch,
            signing_version: self.signing_version,
        };
        encode_domain_jcs(LEASE_SIGNING_DOMAIN_V2, &payload)
    }
}

/// Parameters for initializing a root capability lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootLeaseParams {
    pub principal: String,
    pub delegatee: String,
    pub capabilities: BTreeSet<Capability>,
    pub authority_ceiling: AuthorityCeiling,
    pub representation_digest: String,
    pub max_depth: u32,
    pub validity_seconds: u64,
    pub issued_at: u64,
    pub revocation_epoch: u64,
}

impl RootLeaseParams {
    pub fn new(
        principal: impl Into<String>,
        delegatee: impl Into<String>,
        representation_digest: impl Into<String>,
    ) -> Self {
        Self {
            principal: principal.into(),
            delegatee: delegatee.into(),
            capabilities: BTreeSet::new(),
            authority_ceiling: AuthorityCeiling::Act,
            representation_digest: representation_digest.into(),
            max_depth: 3,
            validity_seconds: 3600,
            issued_at: 0,
            revocation_epoch: 1,
        }
    }
}

/// Request to create a delegated child lease.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DelegationRequest {
    pub delegatee: String,
    pub capabilities: BTreeSet<Capability>,
    pub authority_ceiling: AuthorityCeiling,
    pub representation_digest: String,
    pub validity_seconds: u64,
}

/// Errors occurring during lease creation, attenuation, or verification.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DelegationError {
    #[error("capability escalation: child requested {requested:?}, not permitted by parent lease")]
    CapabilityEscalation { requested: Capability },

    #[error(
        "authority ceiling escalation: child ceiling {child:?} exceeds parent ceiling {parent:?}"
    )]
    AuthorityCeilingEscalation {
        child: AuthorityCeiling,
        parent: AuthorityCeiling,
    },

    #[error("max delegation depth {max_depth} reached (current: {depth})")]
    MaxDepthExceeded { depth: u32, max_depth: u32 },

    #[error("representation digest mismatch: lease specifies {expected}, receipt has {actual}")]
    RepresentationMismatch { expected: String, actual: String },

    #[error("expired lease: now {now} > expires_at {expires_at}")]
    LeaseExpired { now: u64, expires_at: u64 },

    #[error("premature lease: now {now} < issued_at {issued_at}")]
    LeasePremature { now: u64, issued_at: u64 },

    #[error("lease has been revoked: {lease_id}")]
    LeaseRevoked { lease_id: String },

    #[error("revocation epoch expired: lease epoch {lease_epoch} < current {current_epoch}")]
    RevocationEpochExpired {
        lease_epoch: u64,
        current_epoch: u64,
    },

    #[error("broken delegation chain: parent lease id {expected:?} does not match actual {actual}")]
    BrokenChain {
        expected: Option<String>,
        actual: String,
    },

    #[error("signature error: {0}")]
    Signature(String),

    #[error("missing signature on lease: {0}")]
    MissingSignature(String),

    #[error("unsupported signing version: {version}")]
    UnsupportedSigningVersion { version: u32 },

    #[error("canonical encoding error: {0}")]
    CanonicalEncoding(String),

    #[error("envelope nonce already replayed: {nonce}")]
    EnvelopeReplayed { nonce: String },

    #[error("missing or empty envelope nonce required for replay protection")]
    MissingEnvelopeNonce,

    #[error("envelope audience mismatch: expected {expected:?}, actual {actual:?}")]
    AudienceMismatch {
        expected: Option<String>,
        actual: Option<String>,
    },

    #[error("envelope not yet valid: now {now} < not_before {not_before}")]
    EnvelopeNotYetValid { now: u64, not_before: u64 },

    #[error("envelope expired: now {now} > expires_at {expires_at}")]
    EnvelopeExpired { now: u64, expires_at: u64 },
}
