#![no_main]

use libfuzzer_sys::fuzz_target;
use sigil_core::delegation::{
    AgentEnvelope, CapabilityLease, RevocationRegistry, RootLeaseParams, create_root_lease,
    validate_envelope, validate_lease,
};

// `sigil_core::delegation::jcs::canonicalize_json` is `pub(crate)`; external callers
// exercise JCS canonicalization via `CapabilityLease::canonical_message_v2` and
// `AgentEnvelope::canonical_message_v2`.
fuzz_target!(|data: &[u8]| {
    if let Ok(lease) = serde_json::from_slice::<CapabilityLease>(data) {
        let _ = lease.canonical_message();
        let _ = lease.canonical_message_v2();
        let _ = validate_lease(&lease, lease.issued_at, None, None);
        let _ = validate_lease(&lease, u64::MAX, Some(&RevocationRegistry::new()), None);
    }

    if let Ok(envelope) = serde_json::from_slice::<AgentEnvelope>(data) {
        let _ = envelope.canonical_message();
        let _ = envelope.canonical_message_v2();
        let _ = validate_envelope(&envelope, envelope.lease.issued_at, None, None);
    }

    if let Ok(registry) = serde_json::from_slice::<RevocationRegistry>(data) {
        let mut probe = create_root_lease(RootLeaseParams::new("root", "agent", "digest"), None);
        if let Some(first_parent) = registry.parent_map.keys().next() {
            probe.parent_lease_id = Some(first_parent.clone());
        }
        let _ = registry.is_revoked(&probe);
    }
});
