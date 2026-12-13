//! Protobuf <-> domain mapping. An unspecified or unknown enum value has no
//! domain meaning, so it is a mapping error, not a default.

use crate::proto;
use sigil_session::{
    ArtifactRole, AttemptOutcome, Disposition, EvidenceClaim, EvidenceKind, ExpectedBinding,
    Freshness, ParentKind, ParentRef, Rejection, RevocationStatus, TerminalStatus, TrustTier,
    VerificationReport,
};

/// A request field that does not map to a domain value.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0} is unspecified or not a known value")]
pub struct MappingError(pub &'static str);

/// Map an issue request to the attempt outcome the domain validates.
///
/// # Errors
/// Returns [`MappingError`] for unspecified or unknown enum values.
pub fn outcome_from_request(
    request: &proto::IssueSessionReceiptRequest,
) -> Result<AttemptOutcome, MappingError> {
    let evidence_claims = request
        .evidence_claims
        .iter()
        .map(evidence_claim)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(AttemptOutcome {
        tenant_id: request.tenant_id.clone(),
        session_id: request.session_id.clone(),
        turn_id: request.turn_id.clone(),
        attempt_id: request.attempt_id.clone(),
        artifact_role: artifact_role(request.artifact_role)?,
        effective_input_digest: request.effective_input_digest.clone(),
        model_id: request.model_id.clone(),
        runtime_id: request.runtime_id.clone(),
        terminal_status: terminal_status(request.terminal_status)?,
        parent: request.parent.as_ref().map(parent_ref).transpose()?,
        representation_receipt_digest: request.representation_receipt_digest.clone(),
        evidence_claims,
    })
}

/// Map the optional expectations of a verify request.
#[must_use]
pub fn expected_from_request(request: &proto::VerifySessionReceiptRequest) -> ExpectedBinding {
    ExpectedBinding {
        tenant_id: request.expected_tenant_id.clone(),
        session_id: request.expected_session_id.clone(),
        turn_id: request.expected_turn_id.clone(),
        attempt_id: request.expected_attempt_id.clone(),
    }
}

/// Map a verification report to its wire form.
#[must_use]
pub fn response_from_report(report: &VerificationReport) -> proto::VerifySessionReceiptResponse {
    proto::VerifySessionReceiptResponse {
        disposition: disposition(report.disposition) as i32,
        reasons: report.reasons.iter().map(rejection).collect(),
        signature_valid: report.signature_valid,
        artifact_matches: report.artifact_matches,
        binding_mismatches: report
            .binding_mismatches
            .iter()
            .map(ToString::to_string)
            .collect(),
        key_id: report.key_id.clone(),
        revocation: revocation(report.revocation) as i32,
        trust_snapshot_id: report.trust_snapshot_id.clone(),
        trust_freshness: freshness(report.freshness) as i32,
        receipt_digest: report.receipt_digest.clone().unwrap_or_default(),
        spki_key_id: report.spki_key_id.clone(),
        trust_snapshot_version: report.trust_snapshot_version,
    }
}

fn rejection(reason: &Rejection) -> proto::Rejection {
    let detail = reason.to_detail();
    proto::Rejection {
        code: detail.code.to_string(),
        detail: detail.detail,
    }
}

fn artifact_role(raw: i32) -> Result<ArtifactRole, MappingError> {
    match proto::ArtifactRole::try_from(raw) {
        Ok(proto::ArtifactRole::Original) => Ok(ArtifactRole::Original),
        Ok(proto::ArtifactRole::Derivative) => Ok(ArtifactRole::Derivative),
        _ => Err(MappingError("artifact_role")),
    }
}

fn terminal_status(raw: i32) -> Result<TerminalStatus, MappingError> {
    match proto::TerminalStatus::try_from(raw) {
        Ok(proto::TerminalStatus::Completed) => Ok(TerminalStatus::Completed),
        Ok(proto::TerminalStatus::Interrupted) => Ok(TerminalStatus::Interrupted),
        Ok(proto::TerminalStatus::CompletionUnknown) => Ok(TerminalStatus::CompletionUnknown),
        Ok(proto::TerminalStatus::Failed) => Ok(TerminalStatus::Failed),
        Ok(proto::TerminalStatus::Cancelled) => Ok(TerminalStatus::Cancelled),
        _ => Err(MappingError("terminal_status")),
    }
}

fn parent_ref(parent: &proto::ParentRef) -> Result<ParentRef, MappingError> {
    let kind = match proto::ParentKind::try_from(parent.kind) {
        Ok(proto::ParentKind::Receipt) => ParentKind::Receipt,
        Ok(proto::ParentKind::Artifact) => ParentKind::Artifact,
        _ => return Err(MappingError("parent.kind")),
    };
    Ok(ParentRef {
        kind,
        digest: parent.digest.clone(),
    })
}

fn evidence_claim(claim: &proto::EvidenceClaim) -> Result<EvidenceClaim, MappingError> {
    Ok(EvidenceClaim {
        kind: evidence_kind(claim.kind)?,
        verifier_id: claim.verifier_id.clone(),
        result_digest: claim.result_digest.clone(),
        tier: trust_tier(claim.tier)?,
    })
}

fn evidence_kind(raw: i32) -> Result<EvidenceKind, MappingError> {
    match proto::EvidenceKind::try_from(raw) {
        Ok(proto::EvidenceKind::ProviderSignatureVerified) => {
            Ok(EvidenceKind::ProviderSignatureVerified)
        }
        Ok(proto::EvidenceKind::GatewayObserved) => Ok(EvidenceKind::GatewayObserved),
        Ok(proto::EvidenceKind::LocalRuntimeAttested) => Ok(EvidenceKind::LocalRuntimeAttested),
        Ok(proto::EvidenceKind::WatermarkSignalOnly) => Ok(EvidenceKind::WatermarkSignalOnly),
        _ => Err(MappingError("evidence_claims.kind")),
    }
}

fn trust_tier(raw: i32) -> Result<TrustTier, MappingError> {
    match proto::TrustTier::try_from(raw) {
        Ok(proto::TrustTier::Affirming) => Ok(TrustTier::Affirming),
        Ok(proto::TrustTier::Warning) => Ok(TrustTier::Warning),
        Ok(proto::TrustTier::Contraindicated) => Ok(TrustTier::Contraindicated),
        Ok(proto::TrustTier::None) => Ok(TrustTier::None),
        _ => Err(MappingError("evidence_claims.tier")),
    }
}

fn disposition(value: Disposition) -> proto::Disposition {
    match value {
        Disposition::Accept => proto::Disposition::Accept,
        Disposition::Reject => proto::Disposition::Reject,
    }
}

fn revocation(value: Option<RevocationStatus>) -> proto::RevocationStatus {
    match value {
        None => proto::RevocationStatus::Unspecified,
        Some(RevocationStatus::Good) => proto::RevocationStatus::Good,
        Some(RevocationStatus::Revoked) => proto::RevocationStatus::Revoked,
        Some(RevocationStatus::Unknown) => proto::RevocationStatus::Unknown,
    }
}

fn freshness(value: Freshness) -> proto::TrustFreshness {
    match value {
        Freshness::Current => proto::TrustFreshness::Current,
        Freshness::Stale => proto::TrustFreshness::Stale,
        Freshness::NotYetValid => proto::TrustFreshness::NotYetValid,
        Freshness::Expired => proto::TrustFreshness::Expired,
    }
}
