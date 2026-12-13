use super::lease::{LeaseVerificationOutcome, require_key_present, require_root_lease_standalone};
use crate::cli::commands::verify::{
    CheckStatus, VerificationCheck, VerificationReason, push_check,
};
use crate::cli::types::LeaseVerifyCommand;

pub(super) fn lease_policy_error_code(err: &sigil_core::DelegationError) -> &'static str {
    use sigil_core::DelegationError;
    match err {
        DelegationError::BrokenChain { .. } => "broken_chain",
        DelegationError::LeaseExpired { .. } | DelegationError::LeasePremature { .. } => {
            "expired_lease"
        }
        DelegationError::LeaseRevoked { .. } | DelegationError::RevocationEpochExpired { .. } => {
            "revoked_lease"
        }
        DelegationError::CapabilityEscalation { .. }
        | DelegationError::AuthorityCeilingEscalation { .. } => "authority_escalation",
        DelegationError::MaxDepthExceeded { .. } => "depth_exceeded",
        DelegationError::Signature(_) | DelegationError::MissingSignature(_) => "signature_invalid",
        _ => "delegation_error",
    }
}

pub(super) fn envelope_receipt_error_code(err: &sigil_core::DelegationError) -> &'static str {
    use sigil_core::DelegationError;
    match err {
        DelegationError::Signature(_) | DelegationError::MissingSignature(_) => "signature_invalid",
        DelegationError::RepresentationMismatch { .. } => "representation_mismatch",
        DelegationError::EnvelopeReplayed { .. }
        | DelegationError::MissingEnvelopeNonce
        | DelegationError::AudienceMismatch { .. }
        | DelegationError::EnvelopeNotYetValid { .. }
        | DelegationError::EnvelopeExpired { .. } => "replay_or_window_error",
        _ => "delegation_error",
    }
}

pub(super) fn record_key_check(
    has_key: bool,
    missing_detail: &str,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) {
    if has_key {
        push_check(
            checks,
            reasons,
            "key_provided",
            CheckStatus::Pass,
            "verification key material provided",
            None,
        );
    } else {
        push_check(
            checks,
            reasons,
            "key_provided",
            CheckStatus::Fail,
            missing_detail,
            Some("missing_key"),
        );
    }
}

fn record_chain_policy_check(
    has_key: bool,
    pass_detail: &str,
    core_res: &std::result::Result<(), sigil_core::DelegationError>,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) {
    match core_res {
        Ok(()) if has_key => push_check(
            checks,
            reasons,
            "chain_and_policy",
            CheckStatus::Pass,
            pass_detail,
            None,
        ),
        Ok(()) => push_check(
            checks,
            reasons,
            "chain_and_policy",
            CheckStatus::Skip,
            "skipped: verification key not provided for signature verification",
            None,
        ),
        Err(err) => push_check(
            checks,
            reasons,
            "chain_and_policy",
            CheckStatus::Fail,
            err.to_string(),
            Some(lease_policy_error_code(err)),
        ),
    }
}

pub(super) fn verify_chain_outcome(
    command: &LeaseVerifyCommand,
    chain: &[sigil_core::CapabilityLease],
    now: u64,
    registry: Option<&sigil_core::RevocationRegistry>,
    resolved_key: Option<&str>,
) -> LeaseVerificationOutcome {
    use sigil_core::{validate_chain, validate_chain_with_keys};

    let (mut checks, mut reasons) = (Vec::new(), Vec::new());
    push_check(
        &mut checks,
        &mut reasons,
        "input_loaded",
        CheckStatus::Pass,
        format!("loaded delegation chain ({} lease(s))", chain.len()),
        None,
    );
    let has_key = !command.hop_keys.is_empty() || resolved_key.is_some();
    record_key_check(
        has_key,
        "verification key (--key, --key-file, or --hop-key) is required for authority-bearing verification",
        &mut checks,
        &mut reasons,
    );
    let core_res = if !command.hop_keys.is_empty() {
        let hops: Vec<&str> = command.hop_keys.iter().map(String::as_str).collect();
        validate_chain_with_keys(chain, now, registry, &hops)
    } else {
        validate_chain(chain, now, registry, resolved_key)
    };
    let verdict = if !command.hop_keys.is_empty() {
        core_res.clone()
    } else {
        require_key_present(resolved_key, core_res.clone())
    };
    record_chain_policy_check(
        has_key,
        "delegation chain and policy invariants verified",
        &core_res,
        &mut checks,
        &mut reasons,
    );
    push_check(
        &mut checks,
        &mut reasons,
        "standalone_root",
        CheckStatus::Skip,
        "skipped: --chain provides ancestor chain",
        None,
    );
    super::lease::lease_outcome(chain.last(), chain.len(), verdict, checks, reasons)
}

pub(super) fn verify_single_lease_outcome(
    lease: &sigil_core::CapabilityLease,
    now: u64,
    registry: Option<&sigil_core::RevocationRegistry>,
    resolved_key: Option<&str>,
) -> LeaseVerificationOutcome {
    let (mut checks, mut reasons) = (Vec::new(), Vec::new());
    push_check(
        &mut checks,
        &mut reasons,
        "input_loaded",
        CheckStatus::Pass,
        format!("loaded capability lease {}", lease.lease_id),
        None,
    );
    let has_key = resolved_key.is_some();
    record_key_check(
        has_key,
        "verification key (--key or --key-file) is required for authority-bearing verification",
        &mut checks,
        &mut reasons,
    );
    let core_res = sigil_core::validate_lease(lease, now, registry, resolved_key);
    let root_res = require_root_lease_standalone(lease);
    let verdict = require_key_present(resolved_key, core_res.clone()).and(root_res.clone());
    record_chain_policy_check(
        has_key,
        "lease policy and signature verified",
        &core_res,
        &mut checks,
        &mut reasons,
    );
    match root_res {
        Ok(()) => push_check(
            &mut checks,
            &mut reasons,
            "standalone_root",
            CheckStatus::Pass,
            "lease is a standalone root lease (depth 0)",
            None,
        ),
        Err(err) => push_check(
            &mut checks,
            &mut reasons,
            "standalone_root",
            CheckStatus::Fail,
            err.to_string(),
            Some("delegated_lease_requires_chain"),
        ),
    }
    super::lease::lease_outcome(Some(lease), 1, verdict, checks, reasons)
}
