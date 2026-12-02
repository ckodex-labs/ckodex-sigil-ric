//! RIC v0.2 Conformance Vectors (CV-RIC-009 .. CV-RIC-014).
//!
//! Executable pins for Agent-to-Agent (A2A) recursive delegation leases
//! and representation integrity envelopes across autonomous agent boundaries.

use sigil_core::delegation::{
    AgentEnvelope, AuthorityCeiling, Capability, CapabilityLease, DelegationError,
    DelegationRequest, RevocationRegistry, RootLeaseParams, canonical_digest_for_payload,
    create_root_lease, delegate, validate_chain, validate_chain_with_keys, validate_envelope,
    validate_envelope_in_chain, validate_lease,
};
use sigil_core::policy::Policy;
use sigil_core::signing::{EcdsaP384Signer, ReceiptSignature, ReceiptSigner};
use sigil_core::types::RepresentationReceipt;
use sigil_core::{Sigil, Vocab};
use std::collections::BTreeSet;
use std::sync::Arc;

fn test_signer() -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("valid deterministic test key")
}

#[allow(clippy::too_many_arguments)]
fn make_root(
    principal: &str,
    delegatee: &str,
    caps: BTreeSet<Capability>,
    ceiling: AuthorityCeiling,
    digest: &str,
    max_depth: u32,
    validity: u64,
    now: u64,
    epoch: u64,
    signer: Option<&EcdsaP384Signer>,
) -> CapabilityLease {
    create_root_lease(
        RootLeaseParams {
            principal: principal.to_string(),
            delegatee: delegatee.to_string(),
            capabilities: caps,
            authority_ceiling: ceiling,
            representation_digest: digest.to_string(),
            max_depth,
            validity_seconds: validity,
            issued_at: now,
            revocation_epoch: epoch,
        },
        signer.map(|s| s as &dyn sigil_core::signing::ReceiptSigner),
    )
}

/// A request for an `Act`-ceiling child lease carrying `caps`.
fn act_request(
    delegatee: &str,
    caps: &BTreeSet<Capability>,
    digest: &str,
    validity_seconds: u64,
) -> DelegationRequest {
    DelegationRequest {
        delegatee: delegatee.to_string(),
        capabilities: caps.clone(),
        authority_ceiling: AuthorityCeiling::Act,
        representation_digest: digest.to_string(),
        validity_seconds,
    }
}

/// A representation receipt whose varying fields are the canonical digest and token count.
fn receipt_with(canonical_digest: &str, token_count: usize) -> RepresentationReceipt {
    RepresentationReceipt {
        receipt_version: sigil_core::RECEIPT_VERSION,
        consumed: None,
        raw_digest: "raw_384".to_string(),
        canonical_digest: canonical_digest.to_string(),
        digest_algorithm: "sha384".to_string(),
        normalization: "nfc".to_string(),
        vocab: "cl100k_base".to_string(),
        token_count,
        signature: None,
    }
}

/// CV-RIC-009: Valid multi-hop recursive delegation chain with monotonic attenuation.
/// Demonstrates Root (Act) -> Planner (Draft) -> Worker (Observe).
#[test]
fn cv_ric_009_valid_recursive_delegation_chain() {
    let signer = test_signer();
    let pubkey_hex = signer.verification_key_hex();
    let now = 1_000_000;

    let mut root_caps = BTreeSet::new();
    root_caps.insert(Capability::Read {
        path: "repo/*".to_string(),
    });
    root_caps.insert(Capability::Write {
        path: "repo/src/*".to_string(),
    });
    root_caps.insert(Capability::Execute {
        command: "cargo test".to_string(),
    });
    root_caps.insert(Capability::Tool {
        name: "mcp:*".to_string(),
    });

    // 1. Root lease
    let root = make_root(
        "agent://human-operator",
        "agent://orchestrator",
        root_caps,
        AuthorityCeiling::Act,
        "digest_root_intent_384",
        4, // max_depth
        7200,
        now,
        1,
        Some(&signer),
    );

    assert_eq!(root.depth, 0);
    assert_eq!(root.parent_lease_id, None);
    assert!(root.signature.is_some());

    // 2. Child delegation to Planner (attenuates to Read + Tool, ceiling Draft)
    let mut planner_caps = BTreeSet::new();
    planner_caps.insert(Capability::Read {
        path: "repo/src/*".to_string(),
    });
    planner_caps.insert(Capability::Tool {
        name: "mcp:search".to_string(),
    });

    let planner_req = DelegationRequest {
        delegatee: "agent://planner".to_string(),
        capabilities: planner_caps.clone(),
        authority_ceiling: AuthorityCeiling::Draft,
        representation_digest: "digest_planner_intent_384".to_string(),
        validity_seconds: 3600,
    };

    let planner_lease =
        delegate(&root, &planner_req, now + 10, 1, Some(&signer)).expect("planner delegation");
    assert_eq!(planner_lease.depth, 1);
    assert_eq!(planner_lease.parent_lease_id, Some(root.lease_id.clone()));
    assert_eq!(planner_lease.authority_ceiling, AuthorityCeiling::Draft);

    // 3. Child delegation to Researcher (attenuates to Read only, ceiling Observe)
    let mut researcher_caps = BTreeSet::new();
    researcher_caps.insert(Capability::Read {
        path: "repo/src/lib.rs".to_string(),
    });

    let researcher_req = DelegationRequest {
        delegatee: "agent://researcher".to_string(),
        capabilities: researcher_caps,
        authority_ceiling: AuthorityCeiling::Observe,
        representation_digest: "digest_research_intent_384".to_string(),
        validity_seconds: 1800,
    };

    let researcher_lease = delegate(&planner_lease, &researcher_req, now + 20, 1, Some(&signer))
        .expect("researcher delegation");
    assert_eq!(researcher_lease.depth, 2);
    assert_eq!(
        researcher_lease.parent_lease_id,
        Some(planner_lease.lease_id.clone())
    );
    assert_eq!(
        researcher_lease.authority_ceiling,
        AuthorityCeiling::Observe
    );

    // Verify entire recursive chain
    let chain = vec![root, planner_lease, researcher_lease];
    let result = validate_chain(&chain, now + 50, None, Some(&pubkey_hex));
    assert!(
        result.is_ok(),
        "chain must validate cryptographically and structurally"
    );
}

/// CV-RIC-010: Monotonic capability attenuation. A child agent cannot claim
/// a capability that was not granted to its delegating parent.
#[test]
fn cv_ric_010_capability_escalation_denied() {
    let now = 1_000_000;
    let mut root_caps = BTreeSet::new();
    root_caps.insert(Capability::Read {
        path: "public/*".to_string(),
    });

    let root = make_root(
        "agent://root",
        "agent://reader",
        root_caps,
        AuthorityCeiling::Act,
        "digest_root",
        3,
        3600,
        now,
        1,
        None,
    );

    // Subagent attempts to claim Write access
    let mut escalated_caps = BTreeSet::new();
    escalated_caps.insert(Capability::Read {
        path: "public/file.txt".to_string(),
    });
    escalated_caps.insert(Capability::Write {
        path: "public/file.txt".to_string(),
    });

    let req = DelegationRequest {
        delegatee: "agent://writer".to_string(),
        capabilities: escalated_caps,
        authority_ceiling: AuthorityCeiling::Draft,
        representation_digest: "digest_child".to_string(),
        validity_seconds: 1800,
    };

    let result = delegate(&root, &req, now + 5, 1, None);
    assert!(
        matches!(result, Err(DelegationError::CapabilityEscalation { .. })),
        "attempting to claim ungranted capability must fail with CapabilityEscalation"
    );
}

/// CV-RIC-011: Authority ceiling monotonicity. A child agent cannot be granted
/// a higher authority ceiling than its parent possesses.
#[test]
fn cv_ric_011_authority_ceiling_escalation_denied() {
    let now = 1_000_000;
    let caps = BTreeSet::new();

    let root = make_root(
        "agent://root",
        "agent://observer",
        caps.clone(),
        AuthorityCeiling::Observe,
        "digest_root",
        3,
        3600,
        now,
        1,
        None,
    );

    // Child requests Act ceiling from an Observe parent
    let req = DelegationRequest {
        delegatee: "agent://actor".to_string(),
        capabilities: caps,
        authority_ceiling: AuthorityCeiling::Act,
        representation_digest: "digest_child".to_string(),
        validity_seconds: 1800,
    };

    let result = delegate(&root, &req, now + 5, 1, None);
    assert!(
        matches!(
            result,
            Err(DelegationError::AuthorityCeilingEscalation { .. })
        ),
        "requesting Act from Observe parent must fail with AuthorityCeilingEscalation"
    );
}

/// CV-RIC-012: Bounded recursion depth limit. Recursive delegation ceases once
/// max_depth is reached, preventing runaway agent spawn loops.
#[test]
fn cv_ric_012_max_depth_enforced() {
    let now = 1_000_000;
    let caps = BTreeSet::new();

    // Max depth set to 2
    let root = make_root(
        "agent://root",
        "agent://tier1",
        caps.clone(),
        AuthorityCeiling::Act,
        "digest_0",
        2,
        3600,
        now,
        1,
        None,
    );

    // Tier 1 -> Tier 2 (depth = 1, allowed)
    let tier1 = delegate(
        &root,
        &act_request("agent://tier2", &caps, "digest_1", 1800),
        now + 1,
        1,
        None,
    )
    .expect("tier 1 delegation succeeds");
    assert_eq!(tier1.depth, 1);

    // Tier 2 -> Tier 3 (depth = 2, allowed)
    let tier2 = delegate(
        &tier1,
        &act_request("agent://tier3", &caps, "digest_2", 900),
        now + 2,
        1,
        None,
    )
    .expect("tier 2 delegation succeeds");
    assert_eq!(tier2.depth, 2);

    // Tier 3 -> Tier 4 (depth = 3 > max_depth 2, MUST FAIL)
    let result = delegate(
        &tier2,
        &act_request("agent://tier4", &caps, "digest_3", 450),
        now + 3,
        1,
        None,
    );

    assert!(
        matches!(result, Err(DelegationError::MaxDepthExceeded { .. })),
        "exceeding max depth must fail with MaxDepthExceeded"
    );
}

/// CV-RIC-013: Representation binding. An agent wire envelope is rejected if
/// the admitted representation receipt digest does not match the lease digest.
#[test]
fn cv_ric_013_representation_binding_divergence_denied() {
    let now = 1_000_000;
    let admitted_digest =
        canonical_digest_for_payload("legitimate task instructions", "nfc").unwrap();
    let lease = make_root(
        "agent://root",
        "agent://worker",
        BTreeSet::new(),
        AuthorityCeiling::Act,
        &admitted_digest,
        2,
        3600,
        now,
        1,
        None,
    );

    let matching_receipt = receipt_with(&admitted_digest, 15);

    let valid_envelope = AgentEnvelope {
        envelope_id: "env_approved".to_string(),
        lease: lease.clone(),
        receipt: matching_receipt,
        payload: "legitimate task instructions".to_string(),
        signature: None,
    };

    assert!(
        validate_envelope(&valid_envelope, now + 1, None, None).is_ok(),
        "matching representation digest envelope must pass validation"
    );

    let tampered_receipt = receipt_with("canonical_digest_injected_exploit", 15);

    let tampered_envelope = AgentEnvelope {
        envelope_id: "env_tampered".to_string(),
        lease,
        receipt: tampered_receipt,
        payload: "unauthorized altered instructions".to_string(),
        signature: None,
    };

    let result = validate_envelope(&tampered_envelope, now + 1, None, None);
    assert!(
        matches!(result, Err(DelegationError::RepresentationMismatch { .. })),
        "mismatched representation digest must fail with RepresentationMismatch"
    );
}

/// CV-RIC-014: Revocation cascade. Revoking an ancestor lease in the registry
/// immediately invalidates all active descendant child leases.
#[test]
fn cv_ric_014_revocation_cascade_invalidates_descendants() {
    let now = 1_000_000;
    let caps = BTreeSet::new();

    let root = make_root(
        "agent://root",
        "agent://planner",
        caps.clone(),
        AuthorityCeiling::Act,
        "digest_root",
        3,
        3600,
        now,
        1,
        None,
    );

    let child = delegate(
        &root,
        &act_request("agent://worker", &caps, "digest_child", 1800),
        now + 10,
        1,
        None,
    )
    .expect("child delegation");

    let mut registry = RevocationRegistry::new();
    assert!(
        validate_lease(&child, now + 20, Some(&registry), None).is_ok(),
        "unrevoked child lease must be valid"
    );

    // Revoking parent lease cascades to invalidate child
    registry.revoke(&root.lease_id);
    let result = validate_lease(&child, now + 20, Some(&registry), None);
    assert!(
        matches!(result, Err(DelegationError::LeaseRevoked { .. })),
        "revoking ancestor lease must cascade and invalidate child lease"
    );

    // Advancing revocation epoch invalidates all leases issued under older epochs
    let epoch_registry = RevocationRegistry {
        current_epoch: 2, // Registry advanced to epoch 2
        revoked_lease_ids: BTreeSet::new(),
        parent_map: std::collections::BTreeMap::new(),
    };

    let epoch_result = validate_lease(&root, now + 20, Some(&epoch_registry), None);
    assert!(
        matches!(
            epoch_result,
            Err(DelegationError::RevocationEpochExpired { .. })
        ),
        "lease issued under older revocation epoch must be rejected"
    );
}

/// Security regression test for CRIT-01: Agent envelope payload malleability.
/// Tampering with payload content while preserving character length MUST invalidate the signature.
#[test]
fn sec_audit_crit_01_payload_malleability_rejected() {
    let now = 1_000_000;
    let signer = test_signer();
    let pubkey_hex = signer.verification_key_hex();

    let sigil = Sigil::new(Vocab::tiktoken("cl100k_base"), Policy::default())
        .expect("sigil")
        .with_receipt_signer(Arc::new(signer.clone()));
    let receipt = sigil
        .scan_text("clean task instruction")
        .expect("scan")
        .receipt;

    let root = make_root(
        "agent://root",
        "agent://worker",
        BTreeSet::new(),
        AuthorityCeiling::Act,
        &receipt.canonical_digest,
        1,
        3600,
        now,
        1,
        Some(&signer),
    );

    let mut envelope = AgentEnvelope {
        envelope_id: "env_audit_crit01".to_string(),
        lease: root,
        receipt,
        payload: "clean task instruction".to_string(),
        signature: None,
    };

    let msg = envelope.canonical_message();
    let sig_bytes = signer.sign(msg.as_bytes());
    envelope.signature = Some(ReceiptSignature {
        algorithm: signer.algorithm(),
        key_id: signer.key_id(),
        signature: sigil_core::signing::hex_digest(&sig_bytes),
    });

    // Valid envelope must pass
    assert!(validate_envelope(&envelope, now + 1, None, Some(&pubkey_hex)).is_ok());

    // Adversary replaces payload with same-length malicious instructions
    assert_eq!(
        "clean task instruction".len(),
        "MALICIOUS INJECTIONS!!".len()
    );
    envelope.payload = "MALICIOUS INJECTIONS!!".to_string();

    // Must fail payload-to-receipt representation binding (or signature verification)
    let result = validate_envelope(&envelope, now + 1, None, Some(&pubkey_hex));
    assert!(
        matches!(
            result,
            Err(DelegationError::RepresentationMismatch { .. } | DelegationError::Signature(_))
        ),
        "same-length payload tampering must be rejected, got {result:?}"
    );
}

/// Security regression test for CRIT-02: Envelope signature verification omission.
/// Unsigned envelope MUST be rejected when public key is provided.
#[test]
fn sec_audit_crit_02_unsigned_envelope_rejected() {
    let now = 1_000_000;
    let signer = test_signer();
    let pubkey_hex = signer.verification_key_hex();

    let sigil = Sigil::new(Vocab::tiktoken("cl100k_base"), Policy::default())
        .expect("sigil")
        .with_receipt_signer(Arc::new(signer.clone()));
    let receipt = sigil.scan_text("instruction").expect("scan").receipt;

    let root = make_root(
        "agent://root",
        "agent://worker",
        BTreeSet::new(),
        AuthorityCeiling::Act,
        &receipt.canonical_digest,
        1,
        3600,
        now,
        1,
        Some(&signer),
    );

    let unsigned_envelope = AgentEnvelope {
        envelope_id: "env_unsigned".to_string(),
        lease: root,
        receipt,
        payload: "instruction".to_string(),
        signature: None,
    };

    let result = validate_envelope(&unsigned_envelope, now + 1, None, Some(&pubkey_hex));
    assert!(
        matches!(result, Err(DelegationError::Signature(_))),
        "unsigned envelope must be rejected when public_key is provided"
    );
}

/// Security regression test for CRIT-04: Grandparent revocation cascade.
/// Revoking root lease must revoke depth 2+ descendant leases when lineage is recorded.
#[test]
fn sec_audit_crit_04_grandparent_revocation_cascades() {
    let now = 1_000_000;
    let caps = BTreeSet::new();

    let root = make_root(
        "agent://root",
        "agent://tier1",
        caps.clone(),
        AuthorityCeiling::Act,
        "digest_0",
        3,
        3600,
        now,
        1,
        None,
    );

    let child = delegate(
        &root,
        &act_request("agent://tier2", &caps, "digest_1", 1800),
        now + 1,
        1,
        None,
    )
    .expect("tier 1 delegation");

    let grandchild = delegate(
        &child,
        &act_request("agent://tier3", &caps, "digest_2", 900),
        now + 2,
        1,
        None,
    )
    .expect("tier 2 delegation");
    assert_eq!(grandchild.depth, 2);

    let mut registry = RevocationRegistry::new();
    registry.record_lineage(&child.lease_id, &root.lease_id);
    registry.record_lineage(&grandchild.lease_id, &child.lease_id);

    // Revoke root (grandparent of grandchild)
    registry.revoke(&root.lease_id);

    let result = validate_lease(&grandchild, now + 5, Some(&registry), None);
    assert!(
        matches!(result, Err(DelegationError::LeaseRevoked { .. })),
        "revoking root lease must cascade and invalidate grandchild lease"
    );
}

/// Security regression test for HIGH-01: Capability pattern path traversal and command chaining.
#[test]
fn sec_audit_high_01_capability_path_traversal_and_chaining_blocked() {
    // 1. Path traversal escape rejected
    let parent_read = Capability::Read {
        path: "src/*".to_string(),
    };
    let child_traversal = Capability::Read {
        path: "src/../../etc/shadow".to_string(),
    };
    assert!(
        !child_traversal.is_covered_by(&parent_read),
        "path traversal component `..` must not be covered by directory wildcard"
    );

    let child_null_byte = Capability::Read {
        path: "src/\0etc/shadow".to_string(),
    };
    assert!(
        !child_null_byte.is_covered_by(&parent_read),
        "null byte in path must be rejected"
    );

    let child_legit = Capability::Read {
        path: "src/sub/lib.rs".to_string(),
    };
    assert!(
        child_legit.is_covered_by(&parent_read),
        "nested path within directory must be covered"
    );

    // 2. Command chaining escape rejected
    let parent_exec = Capability::Execute {
        command: "cargo test*".to_string(),
    };
    let child_chain = Capability::Execute {
        command: "cargo test; rm -rf /".to_string(),
    };
    assert!(
        !child_chain.is_covered_by(&parent_exec),
        "semicolon command chaining must not be covered"
    );

    let child_pipe = Capability::Execute {
        command: "cargo test | cat".to_string(),
    };
    assert!(
        !child_pipe.is_covered_by(&parent_exec),
        "pipe command chaining must not be covered"
    );

    // 3. Network domain fronting
    let parent_net = Capability::Network {
        host: "*.example.com".to_string(),
    };
    let child_sub = Capability::Network {
        host: "api.example.com".to_string(),
    };
    assert!(
        child_sub.is_covered_by(&parent_net),
        "valid subdomain must be covered"
    );

    let child_evil = Capability::Network {
        host: "example.com.evil.com".to_string(),
    };
    assert!(
        !child_evil.is_covered_by(&parent_net),
        "domain fronting suffix must not be covered"
    );
}

/// Security regression test for HIGH-05: Delegator continuity in delegation chain.
#[test]
fn sec_audit_high_05_delegator_continuity_enforced() {
    let now = 1_000_000;
    let root = make_root(
        "agent://root",
        "agent://authorized_worker",
        BTreeSet::new(),
        AuthorityCeiling::Act,
        "digest_0",
        2,
        3600,
        now,
        1,
        None,
    );

    // Fabricated child claims principal is agent://imposter instead of agent://authorized_worker
    let fabricated_child = CapabilityLease {
        lease_id: "lease_d1_fake".to_string(),
        parent_lease_id: Some(root.lease_id.clone()),
        principal: "agent://imposter".to_string(),
        delegatee: "agent://leaf".to_string(),
        depth: 1,
        max_depth: 2,
        capabilities: BTreeSet::new(),
        authority_ceiling: AuthorityCeiling::Act,
        representation_digest: "digest_1".to_string(),
        issued_at: now + 1,
        expires_at: now + 1800,
        revocation_epoch: 1,
        signature: None,
    };

    let chain = vec![root, fabricated_child];
    let result = validate_chain(&chain, now + 5, None, None);
    assert!(
        matches!(result, Err(DelegationError::BrokenChain { .. })),
        "broken delegator continuity in chain must be rejected"
    );
}

#[test]
fn per_hop_keys_envelope_chain_and_capability_escape_guards() {
    let now = 1_000_000;
    let root_signer = EcdsaP384Signer::from_private_key_bytes(&[1u8; 48]).unwrap();
    let hop1_signer = EcdsaP384Signer::from_private_key_bytes(&[2u8; 48]).unwrap();
    let env_signer = EcdsaP384Signer::from_private_key_bytes(&[3u8; 48]).unwrap();
    let receipt_signer = test_signer();

    let sigil = Sigil::new(Vocab::tiktoken("cl100k_base"), Policy::default())
        .expect("sigil")
        .with_receipt_signer(Arc::new(receipt_signer.clone()));
    let receipt = sigil.scan_text("admitted prompt").expect("scan").receipt;

    let mut caps = BTreeSet::new();
    caps.insert(Capability::Read {
        path: "src/app/*".to_string(),
    });
    let root = make_root(
        "agent://root",
        "agent://planner",
        caps.clone(),
        AuthorityCeiling::Act,
        &receipt.canonical_digest,
        2,
        3600,
        now,
        1,
        Some(&root_signer),
    );
    let child = delegate(
        &root,
        &act_request("agent://worker", &caps, &receipt.canonical_digest, 1800),
        now + 10,
        1,
        Some(&hop1_signer),
    )
    .unwrap();

    let chain = vec![root.clone(), child.clone()];
    let root_pk = root_signer.verification_key_hex();
    let hop1_pk = hop1_signer.verification_key_hex();
    let env_pk = env_signer.verification_key_hex();
    let rec_pk = receipt_signer.verification_key_hex();

    assert!(validate_chain_with_keys(&chain, now + 20, None, &[&root_pk, &hop1_pk]).is_ok());
    assert!(validate_chain_with_keys(&chain, now + 20, None, &[&root_pk, &root_pk]).is_err());

    let mut envelope = AgentEnvelope {
        envelope_id: "env_chain".to_string(),
        lease: child.clone(),
        receipt: receipt.clone(),
        payload: "admitted prompt".to_string(),
        signature: None,
    };
    let sig_bytes = env_signer.sign(envelope.canonical_message().as_bytes());
    envelope.signature = Some(ReceiptSignature {
        algorithm: env_signer.algorithm(),
        key_id: env_signer.key_id(),
        signature: sigil_core::signing::hex_digest(&sig_bytes),
    });

    assert!(
        validate_envelope_in_chain(
            &envelope,
            &chain,
            now + 20,
            None,
            &rec_pk,
            &[&root_pk, &hop1_pk],
            &env_pk,
        )
        .is_ok()
    );

    // Revoking root without parent_map still rejects via full chain.
    let mut reg = RevocationRegistry::new();
    reg.revoke(&root.lease_id);
    assert!(matches!(
        validate_envelope_in_chain(
            &envelope,
            &chain,
            now + 20,
            Some(&reg),
            &rec_pk,
            &[&root_pk, &hop1_pk],
            &env_pk,
        ),
        Err(DelegationError::LeaseRevoked { .. })
    ));

    // Unsigned receipt rejected even if envelope signature is valid.
    let mut unsigned_rec_env = envelope.clone();
    unsigned_rec_env.receipt.signature = None;
    let sig2 = env_signer.sign(unsigned_rec_env.canonical_message().as_bytes());
    unsigned_rec_env.signature = Some(ReceiptSignature {
        algorithm: env_signer.algorithm(),
        key_id: env_signer.key_id(),
        signature: sigil_core::signing::hex_digest(&sig2),
    });
    assert!(validate_envelope(&unsigned_rec_env, now + 20, None, Some(&env_pk)).is_err());

    // Mismatched payload rejected even when signed.
    let mut bad_payload_env = envelope.clone();
    bad_payload_env.payload = "unadmitted payload".to_string();
    let sig3 = env_signer.sign(bad_payload_env.canonical_message().as_bytes());
    bad_payload_env.signature = Some(ReceiptSignature {
        algorithm: env_signer.algorithm(),
        key_id: env_signer.key_id(),
        signature: sigil_core::signing::hex_digest(&sig3),
    });
    assert!(matches!(
        validate_envelope_in_chain(
            &bad_payload_env,
            &chain,
            now + 20,
            None,
            &rec_pk,
            &[&root_pk, &hop1_pk],
            &env_pk,
        ),
        Err(DelegationError::RepresentationMismatch { .. })
    ));

    // Capability attenuation escapes blocked.
    for (child, parent) in [
        (
            Capability::Execute {
                command: "cargo test\nrm -rf /".into(),
            },
            Capability::Execute {
                command: "cargo test*".into(),
            },
        ),
        (
            Capability::Execute {
                command: "cargo test > /tmp/x".into(),
            },
            Capability::Execute {
                command: "cargo test*".into(),
            },
        ),
        (
            Capability::Execute {
                command: "cargo test < /etc/passwd".into(),
            },
            Capability::Execute {
                command: "cargo test*".into(),
            },
        ),
        (
            Capability::Execute {
                command: "cargo test $SECRET".into(),
            },
            Capability::Execute {
                command: "cargo test*".into(),
            },
        ),
        (
            Capability::Execute {
                command: "git-evil status".into(),
            },
            Capability::Execute {
                command: "git*".into(),
            },
        ),
        (
            Capability::Network {
                host: "api.example.com.evil.com".into(),
            },
            Capability::Network {
                host: "api.example.com*".into(),
            },
        ),
        (
            Capability::Network {
                host: "https://evil.com?.example.com".into(),
            },
            Capability::Network {
                host: "*.example.com".into(),
            },
        ),
        (
            Capability::Read {
                path: "src/app_secret/key".into(),
            },
            Capability::Read {
                path: "src/app*".into(),
            },
        ),
        (
            Capability::Read {
                path: "src/../secret".into(),
            },
            Capability::Read {
                path: "src/../secret".into(),
            },
        ),
        (
            Capability::Execute {
                command: "echo ok; id".into(),
            },
            Capability::Execute {
                command: "echo ok; id".into(),
            },
        ),
        (
            Capability::Read {
                path: "src\\..\\..\\etc".into(),
            },
            Capability::Read {
                path: "src/*".into(),
            },
        ),
        (
            Capability::Read {
                path: "src/a\nb".into(),
            },
            Capability::Read {
                path: "src/*".into(),
            },
        ),
        (
            Capability::Network {
                host: "api.example.com:8443".into(),
            },
            Capability::Network {
                host: "*.example.com".into(),
            },
        ),
        (
            Capability::Execute {
                command: "cargo test $(id)".into(),
            },
            Capability::Execute {
                command: "cargo test*".into(),
            },
        ),
    ] {
        assert!(
            !child.is_covered_by(&parent),
            "{child:?} must NOT be covered by {parent:?}"
        );
    }

    // Valid wildcard reflexivity must still hold.
    for cap in [
        Capability::Read {
            path: "src*".into(),
        },
        Capability::Execute {
            command: "git*".into(),
        },
        Capability::Network {
            host: "*.example.com".into(),
        },
    ] {
        assert!(
            cap.is_covered_by(&cap),
            "{cap:?} must remain reflexive for delegation"
        );
    }
}

#[test]
fn strip_invisible_receipt_validates_in_envelope() {
    use sigil_core::policy::InvisibleCharPolicy;

    let now = 1_000_000;
    let signer = test_signer();
    let pk = signer.verification_key_hex();

    let mut policy = Policy::default();
    policy.intake.invisible_chars = InvisibleCharPolicy::Strip;
    let sigil = Sigil::new(Vocab::tiktoken("cl100k_base"), policy)
        .expect("sigil")
        .with_receipt_signer(Arc::new(signer.clone()));
    let payload = "hello\u{200B}world";
    let receipt = sigil.scan_text(payload).expect("scan").receipt;

    let root = make_root(
        "agent://root",
        "agent://worker",
        BTreeSet::new(),
        AuthorityCeiling::Act,
        &receipt.canonical_digest,
        2,
        3600,
        now,
        1,
        Some(&signer),
    );
    let mut env = AgentEnvelope {
        envelope_id: "env_strip".to_string(),
        lease: root,
        receipt,
        payload: payload.to_string(),
        signature: None,
    };
    let sig = signer.sign(env.canonical_message().as_bytes());
    env.signature = Some(ReceiptSignature {
        algorithm: signer.algorithm(),
        key_id: signer.key_id(),
        signature: sigil_core::signing::hex_digest(&sig),
    });
    assert!(validate_envelope(&env, now + 1, None, Some(&pk)).is_ok());
}

#[test]
fn lease_structural_and_epoch_invariants_fail_closed() {
    let now = 1_000_000;
    let signer = test_signer();
    let root = make_root(
        "agent://root",
        "agent://worker",
        BTreeSet::new(),
        AuthorityCeiling::Act,
        "rep_384",
        2,
        3600,
        now,
        1,
        Some(&signer),
    );

    let mut bad_depth = root.clone();
    bad_depth.depth = 3;
    bad_depth.max_depth = 2;
    assert!(matches!(
        validate_lease(&bad_depth, now + 1, None, None),
        Err(DelegationError::MaxDepthExceeded { .. })
    ));

    let mut bad_root_parent = root.clone();
    bad_root_parent.parent_lease_id = Some("orphan".to_string());
    assert!(matches!(
        validate_lease(&bad_root_parent, now + 1, None, None),
        Err(DelegationError::BrokenChain { .. })
    ));

    let mut bad_digest = root.clone();
    bad_digest.representation_digest = "   ".to_string();
    assert!(matches!(
        validate_lease(&bad_digest, now + 1, None, None),
        Err(DelegationError::RepresentationMismatch { .. })
    ));
}

#[test]
fn child_revocation_epoch_downgrade_is_rejected() {
    let now = 1_000_000;
    let signer = test_signer();
    let pk = signer.verification_key_hex();
    let root = make_root(
        "agent://root",
        "agent://worker",
        BTreeSet::new(),
        AuthorityCeiling::Act,
        "rep_384",
        2,
        3600,
        now,
        1,
        Some(&signer),
    );
    let err = delegate(
        &root,
        &act_request(
            "agent://sub",
            &BTreeSet::new(),
            &root.representation_digest,
            600,
        ),
        now + 5,
        0,
        Some(&signer),
    )
    .unwrap_err();
    assert!(matches!(
        err,
        DelegationError::RevocationEpochExpired { .. }
    ));

    let mut downgraded = delegate(
        &root,
        &act_request(
            "agent://sub",
            &BTreeSet::new(),
            &root.representation_digest,
            600,
        ),
        now + 5,
        1,
        Some(&signer),
    )
    .unwrap();
    downgraded.revocation_epoch = 0;
    assert!(matches!(
        validate_chain(&[root, downgraded], now + 6, None, Some(&pk)),
        Err(DelegationError::RevocationEpochExpired { .. })
    ));
}

#[test]
fn standalone_validate_envelope_rejects_delegated_lease_when_keyed() {
    let now = 1_000_000;
    let signer = test_signer();
    let pk = signer.verification_key_hex();
    let sigil = Sigil::new(Vocab::tiktoken("cl100k_base"), Policy::default())
        .expect("sigil")
        .with_receipt_signer(Arc::new(signer.clone()));
    let receipt = sigil.scan_text("admitted prompt").expect("scan").receipt;

    let root = make_root(
        "agent://root",
        "agent://planner",
        BTreeSet::new(),
        AuthorityCeiling::Act,
        &receipt.canonical_digest,
        2,
        3600,
        now,
        1,
        Some(&signer),
    );
    let child = delegate(
        &root,
        &act_request(
            "agent://worker",
            &BTreeSet::new(),
            &receipt.canonical_digest,
            600,
        ),
        now + 5,
        1,
        Some(&signer),
    )
    .unwrap();
    let mut env = AgentEnvelope {
        envelope_id: "env_delegated".to_string(),
        lease: child,
        receipt,
        payload: "admitted prompt".to_string(),
        signature: None,
    };
    let sig = signer.sign(env.canonical_message().as_bytes());
    env.signature = Some(ReceiptSignature {
        algorithm: signer.algorithm(),
        key_id: signer.key_id(),
        signature: sigil_core::signing::hex_digest(&sig),
    });
    assert!(matches!(
        validate_envelope(&env, now + 10, None, Some(&pk)),
        Err(DelegationError::BrokenChain { .. })
    ));
}
