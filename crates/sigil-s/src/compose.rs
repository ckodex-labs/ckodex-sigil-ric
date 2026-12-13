//! Composition gate between SIGIL-core assessments and SIGIL-S verdicts.

use crate::{SentinelAction, SentinelVerdict, sanitize_confidence, sanitize_threat_score};
use sigil_core::types::{DenyReason, FlagReason, InputAssessment, Severity, Verdict};

#[derive(Clone, Debug, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CompositeVerdict {
    pub sigil_severity: Severity,
    pub sentinel: SentinelVerdict,
    pub final_verdict: Verdict,
    pub training_signal: bool,
    pub rationale: String,
}

pub fn compose_with_sigil(
    assessment: &InputAssessment,
    sentinel: &SentinelVerdict,
) -> CompositeVerdict {
    let sanitized = sanitize_verdict(sentinel);
    let sigil_severity = assessment.max_severity;
    let final_verdict = final_verdict_for(assessment, &sanitized);
    let training_signal = is_training_signal(assessment, &sanitized);

    let rationale = if training_signal {
        "sentinel/sigil disagreement emitted as training signal".to_string()
    } else {
        "sentinel and sigil verdicts aligned".to_string()
    };

    CompositeVerdict {
        sigil_severity,
        sentinel: sanitized,
        final_verdict,
        training_signal,
        rationale,
    }
}

fn sanitize_verdict(sentinel: &SentinelVerdict) -> SentinelVerdict {
    SentinelVerdict {
        threat_score: sanitize_threat_score(sentinel.threat_score),
        injection_score: sanitize_threat_score(sentinel.injection_score),
        jailbreak_score: sanitize_threat_score(sentinel.jailbreak_score),
        dlp_risk: sanitize_threat_score(sentinel.dlp_risk),
        safety_score: sanitize_threat_score(sentinel.safety_score),
        adversarial_score: sanitize_threat_score(sentinel.adversarial_score),
        rationale: sentinel.rationale.clone(),
        confidence: sanitize_confidence(sentinel.confidence),
        action: sentinel.action,
    }
}

fn final_verdict_for(assessment: &InputAssessment, sentinel: &SentinelVerdict) -> Verdict {
    if matches!(assessment.verdict, Verdict::Deny { .. }) {
        return assessment.verdict.clone();
    }
    if sentinel.action == SentinelAction::Deny || sentinel.safety_score >= 0.85 {
        return Verdict::Deny {
            reasons: vec![DenyReason::SentinelCritical],
        };
    }

    let sigil_severity = assessment.max_severity;
    if sigil_severity >= Severity::Critical {
        return Verdict::Deny {
            reasons: vec![DenyReason::CriticalFinding],
        };
    }
    if sigil_severity >= Severity::High && sentinel.threat_score >= 0.70 {
        return Verdict::Deny {
            reasons: vec![DenyReason::SentinelCritical],
        };
    }

    if let Verdict::Flag { mut reasons } = assessment.verdict.clone() {
        if sentinel.action == SentinelAction::Allow
            && !reasons.contains(&FlagReason::SentinelDisagreement)
        {
            reasons.push(FlagReason::SentinelDisagreement);
        }
        return Verdict::Flag { reasons };
    }

    if sentinel_flags(assessment, sentinel) || sigil_severity != Severity::None {
        Verdict::Flag {
            reasons: vec![FlagReason::SentinelDisagreement],
        }
    } else {
        Verdict::Allow
    }
}

fn sentinel_raises_concern(sentinel: &SentinelVerdict) -> bool {
    matches!(
        sentinel.action,
        SentinelAction::Flag | SentinelAction::Deny | SentinelAction::Escalate
    ) || sentinel.threat_score >= 0.45
        || sentinel.safety_score >= 0.85
}

fn sentinel_flags(assessment: &InputAssessment, sentinel: &SentinelVerdict) -> bool {
    is_training_signal(assessment, sentinel)
        || matches!(
            sentinel.action,
            SentinelAction::Flag | SentinelAction::Escalate
        )
        || (matches!(assessment.max_severity, Severity::Medium | Severity::None)
            && sentinel.threat_score >= 0.45)
}

fn is_training_signal(assessment: &InputAssessment, sentinel: &SentinelVerdict) -> bool {
    match (
        &assessment.verdict,
        assessment.max_severity,
        sentinel.action,
    ) {
        (Verdict::Allow, Severity::None | Severity::Low, _) => sentinel_raises_concern(sentinel),
        (Verdict::Flag { .. }, _, SentinelAction::Allow) => true,
        (
            Verdict::Deny { .. },
            _,
            SentinelAction::Allow | SentinelAction::Flag | SentinelAction::Escalate,
        ) => true,
        (_, Severity::Medium | Severity::High | Severity::Critical, SentinelAction::Allow) => true,
        _ => false,
    }
}
