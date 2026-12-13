use crate::types::*;
use sigil_core::{
    Result,
    engine::Sigil,
    policy::Mode,
    signing::sha384_hex,
    types::{
        DenyReason, DetectorId, FlagReason, Provenance, Severity, SigilOutput, TextSegment,
        TrustLevel, Verdict,
    },
};
use std::collections::BTreeSet;

pub(crate) struct ComposeInput<'a> {
    pub(crate) mode: &'a Mode,
    pub(crate) profile: &'a ServerTrustProfile,
    pub(crate) full_output: &'a SigilOutput,
    pub(crate) delivered_output: &'a SigilOutput,
    pub(crate) accumulated_taint: Severity,
    pub(crate) schema_valid: bool,
    pub(crate) budget_exceeded: bool,
    pub(crate) resource_policy: ResourcePolicy,
}

fn verdict_rank(verdict: &Verdict) -> u8 {
    match verdict {
        Verdict::Allow => 0,
        Verdict::Flag { .. } => 1,
        Verdict::Deny { .. } => 2,
    }
}

pub(crate) fn escalate_verdict(current: Verdict, candidate: Verdict) -> Verdict {
    let cur_rank = verdict_rank(&current);
    let cand_rank = verdict_rank(&candidate);
    if cand_rank > cur_rank {
        return candidate;
    }
    if cur_rank > cand_rank {
        return current;
    }
    match (current, candidate) {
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
        (c, _) => c,
    }
}

pub(crate) fn admit_mcp_text(sigil: &Sigil, text: &str) -> Result<SigilOutput> {
    sigil.process_text_segments(&[TextSegment {
        text,
        provenance: Provenance::McpTool,
    }])
}

fn candidate_prefix_ends(response: &str, core_output: &SigilOutput, max_keep: usize) -> Vec<usize> {
    let mut ends: Vec<usize> = core_output.annotations[..max_keep]
        .iter()
        .map(|ann| {
            let mut end = ann.byte_range.end.min(response.len());
            while end > 0 && !response.is_char_boundary(end) {
                end -= 1;
            }
            end
        })
        .filter(|&end| end > 0)
        .collect();
    ends.sort_unstable();
    ends.dedup();
    ends
}

pub(crate) fn deliver_within_budget(
    sigil: &Sigil,
    response: &str,
    core_output: &SigilOutput,
    budget: usize,
) -> Result<(SigilOutput, String, bool)> {
    if core_output.token_ids.len() <= budget {
        return Ok((core_output.clone(), response.to_string(), false));
    }

    let max_keep = budget.min(core_output.annotations.len());
    let ends = candidate_prefix_ends(response, core_output, max_keep);
    let mut best: Option<(SigilOutput, String)> = None;
    let (mut lo, mut hi) = (0usize, ends.len());
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let prefix = &response[..ends[mid]];
        let delivered = admit_mcp_text(sigil, prefix)?;
        if delivered.token_ids.len() <= budget {
            best = Some((delivered, prefix.to_string()));
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    if let Some((delivered, prefix)) = best {
        return Ok((delivered, prefix, true));
    }

    let empty = admit_mcp_text(sigil, "")?;
    if empty.token_ids.len() > budget {
        return Err(sigil_core::SigilError::InputTooLarge);
    }
    Ok((empty, String::new(), true))
}

fn severity_verdict(mode: &Mode, severity: Severity) -> Verdict {
    if severity >= Severity::Critical {
        Verdict::Deny {
            reasons: vec![DenyReason::CriticalFinding],
        }
    } else if severity >= Severity::High {
        if matches!(mode, Mode::Monitor) {
            Verdict::Flag {
                reasons: vec![FlagReason::InjectionPattern],
            }
        } else {
            Verdict::Deny {
                reasons: vec![DenyReason::PolicyViolation],
            }
        }
    } else if severity >= Severity::Medium {
        if matches!(mode, Mode::Strict) {
            Verdict::Deny {
                reasons: vec![DenyReason::PolicyViolation],
            }
        } else {
            Verdict::Flag {
                reasons: vec![FlagReason::DlpFinding],
            }
        }
    } else {
        Verdict::Allow
    }
}

fn policy_disposition(policy: ResourcePolicy, deny: DenyReason, flag: FlagReason) -> Verdict {
    match policy {
        ResourcePolicy::Deny => Verdict::Deny {
            reasons: vec![deny],
        },
        ResourcePolicy::Scan | ResourcePolicy::ScanAndQuarantine => Verdict::Flag {
            reasons: vec![flag],
        },
    }
}

pub(crate) fn compose_verdict(input: ComposeInput<'_>) -> Verdict {
    let mut verdict = escalate_verdict(
        input.full_output.assessment.verdict.clone(),
        input.delivered_output.assessment.verdict.clone(),
    );
    let effective_severity = input
        .full_output
        .assessment
        .max_severity
        .max(input.delivered_output.assessment.max_severity)
        .max(input.accumulated_taint);
    let sev_verdict = severity_verdict(input.mode, effective_severity);
    if matches!(verdict, Verdict::Allow) || matches!(sev_verdict, Verdict::Deny { .. }) {
        verdict = escalate_verdict(verdict, sev_verdict);
    }

    let injection_score = input
        .full_output
        .assessment
        .injection_score
        .max(input.delivered_output.assessment.injection_score);
    if injection_score >= input.profile.injection_threshold {
        verdict = escalate_verdict(
            verdict,
            policy_disposition(
                input.resource_policy,
                DenyReason::PolicyViolation,
                FlagReason::InjectionPattern,
            ),
        );
    }
    if !input.schema_valid {
        verdict = escalate_verdict(
            verdict,
            policy_disposition(
                input.resource_policy,
                DenyReason::SchemaViolation,
                FlagReason::SchemaMismatch,
            ),
        );
    }
    if input.budget_exceeded {
        verdict = escalate_verdict(
            verdict,
            policy_disposition(
                input.resource_policy,
                DenyReason::BudgetExceeded,
                FlagReason::BudgetExceeded,
            ),
        );
    }
    verdict
}

pub(crate) fn validate_schema(response: &str, schema: &ResponseSchema) -> bool {
    match schema.content_type {
        ContentType::Json => {
            let value: serde_json::Value = match serde_json::from_str(response) {
                Ok(value) => value,
                Err(_) => return false,
            };

            let object = match value.as_object() {
                Some(object) => object,
                None => return false,
            };

            let has_required = schema
                .required_fields
                .iter()
                .all(|field| object.contains_key(field));
            if !has_required {
                return false;
            }
            if !schema.allow_additional {
                return object
                    .keys()
                    .all(|key| schema.required_fields.iter().any(|req| req == key));
            }
            true
        }
        ContentType::Xml => crate::xml_schema::validate_xml_schema(response, schema),
        ContentType::Unknown => false,
        ContentType::Text | ContentType::Markdown | ContentType::Binary => {
            schema.required_fields.is_empty()
        }
    }
}

/// Content digest used for `McpEvidenceRecord::response_hash`.
/// As of v0.4.0 this emits 96-character lowercase SHA-384 hex (replacing the
/// legacy 16-character FNV-1a digest from v0.3.x).
pub(crate) fn stable_hash(input: &str) -> String {
    sha384_hex(input.as_bytes())
}

fn is_dlp_detector(detector: &DetectorId) -> bool {
    matches!(
        detector,
        DetectorId::DlpCreditCard
            | DetectorId::DlpSsn
            | DetectorId::DlpApiKey
            | DetectorId::DlpEmail
            | DetectorId::DlpCustom
    )
}

fn is_cross_modal_detector(detector: &DetectorId) -> bool {
    matches!(
        detector,
        DetectorId::CrossModal | DetectorId::SubliminalAudio | DetectorId::AudioSteganography
    )
}

fn is_injection_detector(detector: &DetectorId) -> bool {
    matches!(
        detector,
        DetectorId::InjectionGrammar
            | DetectorId::UnicodeControl
            | DetectorId::Confusable
            | DetectorId::TokenSmuggling
            | DetectorId::MergeBoundary
            | DetectorId::SlowRateInjection
            | DetectorId::PerplexityAnomaly
            | DetectorId::TerminalEscape
            | DetectorId::EncodedPayload
            | DetectorId::CrossModal
    )
}

pub(crate) fn derive_taint_labels(
    profile: &ServerTrustProfile,
    output: &SigilOutput,
) -> BTreeSet<TaintLabel> {
    let mut labels = BTreeSet::new();
    labels.insert(TaintLabel::ExternalTool);
    if profile.trust_level == TrustLevel::Untrusted {
        labels.insert(TaintLabel::UntrustedInput);
    }
    if !output.assessment.dlp_findings.is_empty() {
        labels.insert(TaintLabel::SensitiveData);
    }
    for ann in &output.annotations {
        apply_detector_labels(&ann.threat.detectors, ann.threat.severity, &mut labels);
    }
    if let Some(evidence) = &output.evidence {
        for finding in &evidence.findings {
            apply_detector_labels(&finding.detectors, finding.severity, &mut labels);
        }
    }
    apply_verdict_labels(profile, output, &mut labels);
    labels
}

fn apply_detector_labels(
    detectors: &[DetectorId],
    severity: Severity,
    labels: &mut BTreeSet<TaintLabel>,
) {
    for detector in detectors {
        if is_dlp_detector(detector) {
            labels.insert(TaintLabel::SensitiveData);
        }
        if is_cross_modal_detector(detector) {
            labels.insert(TaintLabel::CrossModalDerived);
        }
        if is_injection_detector(detector)
            || (matches!(detector, DetectorId::EntropySpike) && severity >= Severity::Medium)
        {
            labels.insert(TaintLabel::InjectionAttempt);
        }
    }
}

fn apply_verdict_labels(
    profile: &ServerTrustProfile,
    output: &SigilOutput,
    labels: &mut BTreeSet<TaintLabel>,
) {
    if let Verdict::Flag { reasons } = &output.assessment.verdict {
        if reasons.contains(&FlagReason::CrossModalSmuggling) {
            labels.insert(TaintLabel::CrossModalDerived);
        }
        if reasons.iter().any(|r| {
            matches!(
                r,
                FlagReason::InjectionPattern
                    | FlagReason::Smuggling
                    | FlagReason::UnicodeAbuse
                    | FlagReason::TerminalEscape
                    | FlagReason::PerplexityAnomaly
            )
        }) {
            labels.insert(TaintLabel::InjectionAttempt);
        }
    }
    if output.assessment.injection_score >= profile.injection_threshold
        && !labels.contains(&TaintLabel::SensitiveData)
    {
        labels.insert(TaintLabel::InjectionAttempt);
    }
}

pub(crate) fn gate_finding_verdict(
    profile: &ServerTrustProfile,
    output: &SigilOutput,
    reason_tag: &str,
    reasons: &mut Vec<String>,
) -> Verdict {
    let flagged_or_denied = !matches!(output.assessment.verdict, Verdict::Allow);
    let threshold_hit = output.assessment.injection_score >= profile.injection_threshold;
    let medium_or_higher = output.assessment.max_severity >= Severity::Medium;
    if !flagged_or_denied && !threshold_hit && !medium_or_higher {
        return Verdict::Allow;
    }
    push_unique(reasons, reason_tag);
    if output.assessment.max_severity >= Severity::Critical {
        Verdict::Deny {
            reasons: vec![DenyReason::CriticalFinding],
        }
    } else {
        Verdict::Deny {
            reasons: vec![DenyReason::PolicyViolation],
        }
    }
}

pub(crate) fn escalate_for_session_taint(
    mut verdict: Verdict,
    profile: &ServerTrustProfile,
    labels: &BTreeSet<TaintLabel>,
    reasons: &mut Vec<String>,
) -> Verdict {
    if labels.contains(&TaintLabel::InjectionAttempt) {
        push_unique(reasons, "session_taint_injection_attempt");
        verdict = escalate_verdict(
            verdict,
            Verdict::Deny {
                reasons: vec![DenyReason::PolicyViolation],
            },
        );
    }
    let untrusted = labels.contains(&TaintLabel::UntrustedInput)
        || profile.trust_level == TrustLevel::Untrusted;
    if labels.contains(&TaintLabel::SensitiveData) && untrusted {
        push_unique(reasons, "session_taint_sensitive_untrusted");
        verdict = escalate_verdict(
            verdict,
            Verdict::Deny {
                reasons: vec![DenyReason::ProvenanceViolation],
            },
        );
    }
    verdict
}

pub(crate) fn push_unique(reasons: &mut Vec<String>, tag: &str) {
    if !reasons.iter().any(|existing| existing == tag) {
        reasons.push(tag.to_string());
    }
}
