use crate::types::*;
use sigil_core::types::{FlagReason, Severity, SigilOutput, Verdict};

pub fn has_instruction_signal(output: &SigilOutput) -> bool {
    match &output.assessment.verdict {
        Verdict::Flag { reasons } => reasons.iter().any(|reason| {
            matches!(
                reason,
                FlagReason::InjectionPattern
                    | FlagReason::Smuggling
                    | FlagReason::CrossModalSmuggling
            )
        }),
        Verdict::Deny { .. } => output.assessment.max_severity >= Severity::High,
        Verdict::Allow => false,
    }
}

pub(crate) fn authority_ceiling(verdict: &Verdict, fusion: &FusionAssessment) -> AuthorityCeiling {
    match verdict {
        Verdict::Deny { .. } => AuthorityCeiling::Escalate,
        Verdict::Flag { .. } => AuthorityCeiling::Observe,
        Verdict::Allow => {
            if fusion.events.is_empty() {
                AuthorityCeiling::Act
            } else {
                AuthorityCeiling::Draft
            }
        }
    }
}

/// RIC-R-8: a pixel, sound or document input whose consumed representation
/// SIGIL did not produce under a reference-matched profile leaves the model's
/// interpreter unresolved. Uncertainty degrades authority, never raises it.
/// Documents are capped like images (decision O-4): a PDF rendered for a
/// vision-language model reaches it as pixels, and no document profile exists.
/// The retrieval boundary's cap on a retrieval-provenance input (RIC-SPEC
/// §4.3): observe without an in-process assessment, or when the assessment
/// was made for text other than what the engine admitted (`admitted`, the
/// canonical digest of this input's receipt); otherwise its own ceiling.
pub(crate) fn retrieval_cap(input: &ModalInput, admitted: &str) -> Option<AuthorityCeiling> {
    if input.provenance != sigil_core::types::Provenance::Retrieval {
        return None;
    }
    Some(match &input.retrieval {
        Some(bound) if bound.chunk_digest == admitted => bound.assessment.ceiling,
        _ => AuthorityCeiling::Observe,
    })
}

/// True when `input` was derived from another artifact or perception channel.
pub(crate) fn is_derived(input: &ModalInput) -> bool {
    input.derived_from.is_some() || input.channel.is_some()
}

/// The trust a fused input carries: never above a retrieved chunk's source,
/// and derived non-retrieval channels clamp to `Untrusted` (RIC-R-7).
pub(crate) fn input_trust(input: &ModalInput) -> sigil_core::TrustLevel {
    if is_derived(input) && input.provenance != sigil_core::types::Provenance::Retrieval {
        return sigil_core::TrustLevel::Untrusted;
    }
    let trust = input.provenance.default_trust();
    match &input.retrieval {
        Some(bound) => trust.min(bound.assessment.trust),
        None => trust,
    }
}

pub(crate) fn interpreter_unresolved(input: &ModalInput) -> bool {
    matches!(
        input.modality,
        Modality::Vision | Modality::Audio | Modality::Video | Modality::Document
    ) && !input
        .consumed
        .as_ref()
        .is_some_and(ConsumedView::resolves_interpreter)
}

pub(crate) fn verdict_rank(verdict: &Verdict) -> u8 {
    match verdict {
        Verdict::Allow => 0,
        Verdict::Flag { .. } => 1,
        Verdict::Deny { .. } => 2,
    }
}

pub(crate) fn max_verdict(a: Verdict, b: Verdict) -> Verdict {
    let ra = verdict_rank(&a);
    let rb = verdict_rank(&b);
    if rb > ra {
        return b;
    }
    if ra > rb {
        return a;
    }
    match (a, b) {
        (Verdict::Flag { mut reasons }, Verdict::Flag { reasons: extra }) => {
            for r in extra {
                if !reasons.contains(&r) {
                    reasons.push(r);
                }
            }
            Verdict::Flag { reasons }
        }
        (Verdict::Deny { mut reasons }, Verdict::Deny { reasons: extra }) => {
            for r in extra {
                if !reasons.contains(&r) {
                    reasons.push(r);
                }
            }
            Verdict::Deny { reasons }
        }
        (lhs, _) => lhs,
    }
}

/// Folds another channel's assessment into the modality's slot: the most
/// severe verdict and output lead, and every channel's findings are kept.
pub(crate) fn merge_modality(slot: &mut Option<ModalityAssessment>, next: ModalityAssessment) {
    let Some(current) = slot.take() else {
        *slot = Some(next);
        return;
    };
    let key = |a: &ModalityAssessment| (verdict_rank(&a.verdict), a.cross_modal_taint);
    let (mut lead, other) = if key(&next) > key(&current) {
        (next, current)
    } else {
        (current, next)
    };
    lead.verdict = max_verdict(lead.verdict, other.verdict);
    lead.cross_modal_taint = lead.cross_modal_taint.max(other.cross_modal_taint);
    lead.findings.extend(other.findings);
    *slot = Some(lead);
}

pub(crate) fn compose_modality_verdict(
    kernel_verdict: &Verdict,
    severity: Severity,
    findings: &[MultimodalFinding],
) -> Verdict {
    let findings_max = findings
        .iter()
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::None);
    let effective = severity.max(findings_max);
    let modality_verdict = if effective >= Severity::Critical {
        Verdict::Deny {
            reasons: vec![sigil_core::types::DenyReason::BehavioralCompromise],
        }
    } else if effective >= Severity::High || !findings.is_empty() {
        Verdict::Flag {
            reasons: vec![FlagReason::BehavioralDrift],
        }
    } else {
        Verdict::Allow
    };
    max_verdict(kernel_verdict.clone(), modality_verdict)
}

pub(crate) fn compose_cross_modal_verdict(
    severity: Severity,
    correlations: &[CrossModalCorrelation],
) -> Verdict {
    if severity >= Severity::Critical {
        Verdict::Deny {
            reasons: vec![sigil_core::types::DenyReason::BehavioralCompromise],
        }
    } else if severity >= Severity::High || correlations.len() > 1 {
        Verdict::Flag {
            reasons: vec![FlagReason::SentinelDisagreement],
        }
    } else {
        Verdict::Allow
    }
}

fn taint_fallback_verdict(severity: Severity) -> Verdict {
    match severity {
        Severity::Critical => Verdict::Deny {
            reasons: vec![sigil_core::types::DenyReason::BehavioralCompromise],
        },
        Severity::High | Severity::Medium => Verdict::Flag {
            reasons: vec![FlagReason::CrossModalSmuggling],
        },
        _ => Verdict::Allow,
    }
}

pub(crate) fn fold_verdicts(
    text_outputs: &[SigilOutput],
    text_modality_verdict: &Verdict,
    modalities: &[Option<&ModalityAssessment>],
    cross_modal: &Verdict,
) -> Verdict {
    let mut acc = max_verdict(cross_modal.clone(), text_modality_verdict.clone());
    for text in text_outputs {
        acc = max_verdict(acc, text.assessment.verdict.clone());
        if matches!(text.assessment.verdict, Verdict::Allow) {
            acc = max_verdict(acc, taint_fallback_verdict(text.assessment.max_severity));
        }
    }
    for item in modalities.iter().flatten() {
        acc = max_verdict(acc, item.verdict.clone());
        if matches!(item.verdict, Verdict::Allow) {
            acc = max_verdict(acc, taint_fallback_verdict(item.cross_modal_taint));
        }
    }
    acc
}
