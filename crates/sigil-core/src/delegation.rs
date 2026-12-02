//! Agent-to-Agent (A2A) recursive delegation leases (RIC v0.2).
//!
//! Provides cryptographically bound, monotonically attenuated capability leases
//! and wire envelopes across autonomous agent execution boundaries.

pub mod types;
pub mod validator;

#[cfg(test)]
mod tests;

pub use types::{
    AgentEnvelope, AuthorityCeiling, Capability, CapabilityLease, DelegationError,
    DelegationRequest, RevocationRegistry, RootLeaseParams, is_attenuated,
};
pub use validator::{
    canonical_digest_for_payload, create_root_lease, delegate, payload_matches_receipt,
    validate_chain, validate_chain_with_keys, validate_envelope, validate_envelope_in_chain,
    validate_lease,
};
