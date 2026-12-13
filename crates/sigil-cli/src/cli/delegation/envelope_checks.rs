use super::envelope::EnvelopeVerificationOutcome;
use super::lease::require_root_lease_standalone;
use super::verify_checks::{
    envelope_receipt_error_code, lease_policy_error_code, record_key_check,
};
use crate::cli::commands::verify::{
    CheckStatus, VerificationCheck, VerificationReason, push_check,
};
use crate::cli::types::EnvelopeVerifyCommand;

fn check_chain_and_lease(
    envelope: &sigil_core::AgentEnvelope,
    chain: Option<&[sigil_core::CapabilityLease]>,
    now: u64,
    registry: Option<&sigil_core::RevocationRegistry>,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) -> bool {
    use sigil_core::{DelegationError, validate_chain, validate_lease};

    if let Some(chain) = chain {
        let res = validate_chain(chain, now, registry, None).and_then(|()| {
            if chain.last() == Some(&envelope.lease) {
                Ok(())
            } else {
                Err(DelegationError::BrokenChain {
                    expected: chain.last().map(|l| l.lease_id.clone()),
                    actual: envelope.lease.lease_id.clone(),
                })
            }
        });
        return record_chain_or_lease_result(
            res,
            format!(
                "delegation chain ({} lease(s)) and envelope lease verified",
                chain.len()
            ),
            checks,
            reasons,
            false,
        );
    }
    if let Err(err) = require_root_lease_standalone(&envelope.lease) {
        push_check(
            checks,
            reasons,
            "chain_and_lease",
            CheckStatus::Fail,
            err.to_string(),
            Some("delegated_lease_requires_chain"),
        );
        return false;
    }
    let res = validate_lease(&envelope.lease, now, registry, None);
    record_chain_or_lease_result(
        res,
        "standalone root lease verified".to_string(),
        checks,
        reasons,
        true,
    )
}

fn record_chain_or_lease_result(
    res: std::result::Result<(), sigil_core::DelegationError>,
    pass_detail: String,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
    standalone: bool,
) -> bool {
    match res {
        Ok(()) => {
            push_check(
                checks,
                reasons,
                "chain_and_lease",
                CheckStatus::Pass,
                pass_detail,
                None,
            );
            true
        }
        Err(err) => {
            let code =
                if standalone && matches!(err, sigil_core::DelegationError::BrokenChain { .. }) {
                    "broken_chain"
                } else {
                    lease_policy_error_code(&err)
                };
            push_check(
                checks,
                reasons,
                "chain_and_lease",
                CheckStatus::Fail,
                err.to_string(),
                Some(code),
            );
            false
        }
    }
}

fn check_envelope_window_and_binding(
    envelope: &sigil_core::AgentEnvelope,
    now: u64,
) -> std::result::Result<(), sigil_core::DelegationError> {
    use sigil_core::{DelegationError, payload_matches_receipt};

    if envelope.signing_version != 1 && envelope.signing_version != 2 {
        return Err(DelegationError::UnsupportedSigningVersion {
            version: envelope.signing_version,
        });
    }
    if let Some(not_before) = envelope.not_before
        && now < not_before
    {
        return Err(DelegationError::EnvelopeNotYetValid { now, not_before });
    }
    if let Some(expires_at) = envelope.expires_at
        && now > expires_at
    {
        return Err(DelegationError::EnvelopeExpired { now, expires_at });
    }
    if envelope.lease.representation_digest != envelope.receipt.canonical_digest {
        return Err(DelegationError::RepresentationMismatch {
            expected: envelope.lease.representation_digest.clone(),
            actual: envelope.receipt.canonical_digest.clone(),
        });
    }
    payload_matches_receipt(&envelope.payload, &envelope.receipt)
}

fn check_receipt_and_signature_keyless(
    envelope: &sigil_core::AgentEnvelope,
    now: u64,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) {
    match check_envelope_window_and_binding(envelope, now) {
        Err(err) => push_check(
            checks,
            reasons,
            "receipt_and_signature",
            CheckStatus::Fail,
            err.to_string(),
            Some(envelope_receipt_error_code(&err)),
        ),
        Ok(()) => push_check(
            checks,
            reasons,
            "receipt_and_signature",
            CheckStatus::Skip,
            "skipped: verification key not provided",
            None,
        ),
    }
}

#[allow(clippy::too_many_arguments)]
fn check_receipt_and_signature(
    command: &EnvelopeVerifyCommand,
    envelope: &sigil_core::AgentEnvelope,
    chain: Option<&[sigil_core::CapabilityLease]>,
    now: u64,
    registry: Option<&sigil_core::RevocationRegistry>,
    env_key: Option<&str>,
    receipt_key: Option<&str>,
    chain_ok: bool,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) {
    if !chain_ok {
        push_check(
            checks,
            reasons,
            "receipt_and_signature",
            CheckStatus::Skip,
            "skipped: prerequisite chain and lease check failed",
            None,
        );
        return;
    }
    let Some(ek) = env_key else {
        check_receipt_and_signature_keyless(envelope, now, checks, reasons);
        return;
    };
    let chain_slice = chain.unwrap_or_else(|| std::slice::from_ref(&envelope.lease));
    let rk = receipt_key.unwrap_or(ek);
    let hops: Vec<&str> = if command.hop_keys.is_empty() {
        vec![ek; chain_slice.len()]
    } else {
        command.hop_keys.iter().map(String::as_str).collect()
    };
    match sigil_core::validate_envelope_in_chain(
        envelope,
        chain_slice,
        now,
        registry,
        rk,
        &hops,
        ek,
    ) {
        Ok(()) => push_check(
            checks,
            reasons,
            "receipt_and_signature",
            CheckStatus::Pass,
            "envelope, lease, and bound receipt signatures verified",
            None,
        ),
        Err(err) => push_check(
            checks,
            reasons,
            "receipt_and_signature",
            CheckStatus::Fail,
            err.to_string(),
            Some(envelope_receipt_error_code(&err)),
        ),
    }
}

pub(super) fn verify_envelope_outcome(
    command: &EnvelopeVerifyCommand,
    envelope: &sigil_core::AgentEnvelope,
    chain: Option<&[sigil_core::CapabilityLease]>,
    now: u64,
    registry: Option<&sigil_core::RevocationRegistry>,
    env_key: Option<&str>,
    receipt_key: Option<&str>,
) -> EnvelopeVerificationOutcome {
    let (mut checks, mut reasons) = (Vec::new(), Vec::new());
    push_check(
        &mut checks,
        &mut reasons,
        "envelope_loaded",
        CheckStatus::Pass,
        format!("loaded agent envelope {}", envelope.envelope_id),
        None,
    );
    record_key_check(
        env_key.is_some(),
        "verification key (--key or --key-file) is required for authority-bearing verification",
        &mut checks,
        &mut reasons,
    );
    let chain_ok = check_chain_and_lease(envelope, chain, now, registry, &mut checks, &mut reasons);
    check_receipt_and_signature(
        command,
        envelope,
        chain,
        now,
        registry,
        env_key,
        receipt_key,
        chain_ok,
        &mut checks,
        &mut reasons,
    );

    let valid = reasons.is_empty();
    let error = reasons.first().map(|r| r.detail.clone());
    EnvelopeVerificationOutcome {
        valid,
        envelope_id: Some(envelope.envelope_id.clone()),
        lease_id: Some(envelope.lease.lease_id.clone()),
        delegatee: Some(envelope.lease.delegatee.clone()),
        representation_digest: Some(envelope.lease.representation_digest.clone()),
        error,
        checks,
        reasons,
    }
}
