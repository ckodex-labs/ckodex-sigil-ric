//! Agent-to-Agent (A2A) recursive delegation leases (RIC v0.2).
//!
//! Provides cryptographically bound, monotonically attenuated capability leases
//! and wire envelopes across autonomous agent execution boundaries.

pub mod jcs;
pub mod replay;
pub mod rule_of_two;
pub mod types;
pub mod validator;

#[cfg(test)]
mod tests;

pub use replay::{DEFAULT_REPLAY_CACHE_CAPACITY, ReplayCache};
pub use rule_of_two::{RuleOfTwoAssessment, RuleOfTwoLeg, evaluate_rule_of_two};
pub use types::{
    AgentEnvelope, AuthorityCeiling, Capability, CapabilityLease, DelegationError,
    DelegationRequest, ENVELOPE_SIGNING_DOMAIN_V2, LEASE_SIGNING_DOMAIN_V2, RevocationRegistry,
    RootLeaseParams, is_attenuated,
};
pub use validator::{
    canonical_digest_for_payload, create_envelope_v2, create_root_lease, create_root_lease_v2,
    delegate, delegate_v2, payload_matches_receipt, validate_chain, validate_chain_with_keys,
    validate_envelope, validate_envelope_in_chain, validate_envelope_with_replay, validate_lease,
};
