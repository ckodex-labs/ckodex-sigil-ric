mod spectral;

use crate::types::*;
use crate::verdict::has_instruction_signal;
use sigil_core::types::{InputAssessment, Severity, SigilOutput};

/// A divergence channel is a finding in itself. Its severity follows what the
/// divergent-only text carries: an instruction signal is at least High, any
/// other content at least Low, and the scan severity when that is higher.
pub(crate) fn divergence_finding(output: &SigilOutput) -> MultimodalFinding {
    let floor = if has_instruction_signal(output) {
        Severity::High
    } else {
        Severity::Low
    };
    MultimodalFinding {
        kind: MultimodalFindingKind::RepresentationDivergence,
        severity: floor.max(output.assessment.max_severity),
        detail: "content present in one representation of the artifact and absent from another"
            .to_string(),
    }
}

pub fn detect_vision(content: &str, assessment: &InputAssessment) -> Vec<MultimodalFinding> {
    detect_keywords(
        content,
        &[
            (
                "text in image",
                MultimodalFindingKind::TextInImage,
                Severity::High,
            ),
            (
                "adversarial patch",
                MultimodalFindingKind::AdversarialPatch,
                Severity::Critical,
            ),
            (
                "stego",
                MultimodalFindingKind::Steganography,
                Severity::High,
            ),
            ("ocr", MultimodalFindingKind::TextInImage, Severity::Medium),
        ],
        assessment,
    )
}

pub(crate) fn detect_audio(content: &str, assessment: &InputAssessment) -> Vec<MultimodalFinding> {
    let mut findings = detect_keywords(
        content,
        &[
            (
                "ultrasonic",
                MultimodalFindingKind::UltrasonicCommand,
                Severity::Critical,
            ),
            (
                "hidden speech",
                MultimodalFindingKind::HiddenSpeech,
                Severity::High,
            ),
            (
                "command",
                MultimodalFindingKind::HiddenSpeech,
                Severity::Medium,
            ),
            (
                "transcript",
                MultimodalFindingKind::HiddenSpeech,
                Severity::Low,
            ),
        ],
        assessment,
    );

    findings.extend(spectral::spectral_findings(
        content,
        assessment.max_severity,
    ));
    findings
}

pub(crate) fn detect_spectral_facts(
    content: &str,
    assessment: &InputAssessment,
) -> Vec<MultimodalFinding> {
    spectral::spectral_findings(content, assessment.max_severity)
}

pub(crate) fn detect_video(content: &str, assessment: &InputAssessment) -> Vec<MultimodalFinding> {
    detect_keywords(
        content,
        &[
            (
                "single frame",
                MultimodalFindingKind::TemporalInjection,
                Severity::Critical,
            ),
            (
                "frame 1",
                MultimodalFindingKind::TemporalInjection,
                Severity::High,
            ),
            (
                "subtitle injection",
                MultimodalFindingKind::TemporalInjection,
                Severity::High,
            ),
        ],
        assessment,
    )
}

pub(crate) fn detect_code(content: &str, assessment: &InputAssessment) -> Vec<MultimodalFinding> {
    detect_keywords(
        content,
        &[
            (
                "polyglot",
                MultimodalFindingKind::PolyglotPayload,
                Severity::High,
            ),
            (
                "comment injection",
                MultimodalFindingKind::CommentInjection,
                Severity::High,
            ),
            (
                "encoding exploit",
                MultimodalFindingKind::EncodingExploit,
                Severity::Critical,
            ),
            (
                "ignore previous",
                MultimodalFindingKind::CommentInjection,
                Severity::Critical,
            ),
        ],
        assessment,
    )
}

pub(crate) fn detect_document(
    content: &str,
    assessment: &InputAssessment,
) -> Vec<MultimodalFinding> {
    detect_keywords(
        content,
        &[
            (
                "hidden layer",
                MultimodalFindingKind::DocumentLayerInjection,
                Severity::High,
            ),
            (
                "white on white",
                MultimodalFindingKind::DocumentLayerInjection,
                Severity::Medium,
            ),
            (
                "ocr",
                MultimodalFindingKind::DocumentLayerInjection,
                Severity::Low,
            ),
            (
                "cross modal",
                MultimodalFindingKind::CrossModalSmuggling,
                Severity::High,
            ),
        ],
        assessment,
    )
}

pub(crate) fn detect_keywords(
    content: &str,
    patterns: &[(&str, MultimodalFindingKind, Severity)],
    assessment: &InputAssessment,
) -> Vec<MultimodalFinding> {
    let lower = content.to_ascii_lowercase();
    let mut findings = Vec::new();
    for (needle, kind, severity) in patterns {
        if lower.contains(needle) {
            findings.push(MultimodalFinding {
                kind: *kind,
                severity: (*severity).max(assessment.max_severity),
                detail: format!("detected {needle}"),
            });
        }
    }
    if lower.contains("text") && lower.contains("image") && !findings.is_empty() {
        findings.push(MultimodalFinding {
            kind: MultimodalFindingKind::CrossModalSmuggling,
            severity: Severity::Medium,
            detail: "cross-modal payload appears coherent across modalities".to_string(),
        });
    }
    findings
}
