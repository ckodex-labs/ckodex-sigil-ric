use crate::detect::*;
use crate::fusion::*;
use crate::types::*;
use crate::verdict::*;
use rayon::prelude::*;
use sigil_core::engine::Sigil;
use sigil_core::policy::Policy;
use sigil_core::signing::ReceiptSigner;
use sigil_core::types::{InputAssessment, Provenance, Severity, SigilOutput, TextSegment, Verdict};
use sigil_core::{TrustLevel, Vocab};
use std::borrow::Cow;

#[derive(Clone, Debug)]
pub struct MultimodalEngine {
    sigil: Sigil,
}

/// Per-channel record consumed by the fusion-boundary auditor.
pub(crate) struct FusionRecord {
    pub source: String,
    pub provenance: Provenance,
    pub trust: TrustLevel,
    pub derived: bool,
    pub instruction_signal: bool,
}

impl MultimodalEngine {
    pub fn new(policy: Policy, vocab: Vocab) -> sigil_core::Result<Self> {
        let mut sigil = Sigil::new(vocab, policy)?;
        if sigil.policy().scan.terminal_escapes.enabled {
            sigil = sigil.with_terminal_scanner(std::sync::Arc::new(sigil_vt::VtScanner::new()));
        }
        Ok(Self { sigil })
    }

    /// Attach a receipt signer so every per-channel `SigilOutput` carries a
    /// signed receipt (docs/RIC-SPEC.md §5).
    pub fn with_receipt_signer(mut self, signer: std::sync::Arc<dyn ReceiptSigner>) -> Self {
        self.sigil = self.sigil.with_receipt_signer(signer);
        self
    }

    /// Attach a terminal-escape sequence scanner (defaults to [`sigil_vt::VtScanner`]
    /// when `policy.scan.terminal_escapes.enabled` is true).
    pub fn with_terminal_scanner(
        mut self,
        scanner: std::sync::Arc<dyn sigil_core::terminal::TerminalSequenceScanner + Send + Sync>,
    ) -> Self {
        self.sigil = self.sigil.with_terminal_scanner(scanner);
        self
    }

    pub fn analyze(&self, inputs: &[ModalInput]) -> sigil_core::Result<MultimodalAssessment> {
        let mut acc = Accumulator::default();
        if inputs.len() <= 1 {
            for (idx, input) in inputs.iter().enumerate() {
                let prepared = self.prepare_channel(input)?;
                acc.absorb_prepared(idx, input, prepared);
            }
        } else {
            let prepared: Vec<sigil_core::Result<PreparedChannel>> = inputs
                .par_iter()
                .map(|input| self.prepare_channel(input))
                .collect();
            for (idx, (input, result)) in inputs.iter().zip(prepared).enumerate() {
                acc.absorb_prepared(idx, input, result?);
            }
        }
        Ok(acc.conclude(inputs))
    }

    /// Admits one input through the kernel and builds its independent channel result.
    fn prepare_channel(&self, input: &ModalInput) -> sigil_core::Result<PreparedChannel> {
        let mut output = self.sigil.process_text_segments_bound(
            &[TextSegment {
                text: &input.content,
                provenance: input.provenance,
            }],
            input.consumed.clone(),
        )?;
        let max_trust = input_trust(input);
        for ann in &mut output.annotations {
            ann.trust_level = ann.trust_level.min(max_trust);
        }
        let (assessment, instruction_signal) = effective_assessment(input, &output);
        let mut findings = modality_findings(input, &assessment);
        if input.channel == Some(crate::perception::ChannelKind::Divergence) {
            findings.push(divergence_finding(&output));
        }
        let effective_severity = findings
            .iter()
            .map(|f| f.severity)
            .fold(assessment.max_severity, Severity::max);
        let verdict =
            compose_modality_verdict(&assessment.verdict, assessment.max_severity, &findings);
        let retrieval_cap = retrieval_cap(input, &output.receipt.canonical_digest);
        let channel_output = output.clone();
        let modality = match input.modality {
            Modality::Text => {
                if let Cow::Owned(adjusted) = assessment {
                    output.assessment = adjusted;
                }
                PreparedModality::Text {
                    text_output: output,
                    verdict,
                }
            }
            modality => PreparedModality::Other(ModalityAssessment {
                modality,
                sigil_output: Some(output),
                findings,
                verdict,
                cross_modal_taint: effective_severity,
            }),
        };
        Ok(PreparedChannel {
            channel_output,
            modality,
            effective_severity,
            instruction_signal,
            retrieval_cap,
        })
    }
}

struct PreparedChannel {
    channel_output: SigilOutput,
    modality: PreparedModality,
    effective_severity: Severity,
    instruction_signal: bool,
    retrieval_cap: Option<AuthorityCeiling>,
}

enum PreparedModality {
    Text {
        text_output: SigilOutput,
        verdict: Verdict,
    },
    Other(ModalityAssessment),
}

fn effective_assessment<'a>(
    input: &ModalInput,
    output: &'a SigilOutput,
) -> (Cow<'a, InputAssessment>, bool) {
    // SIGIL's own measurements are admitted and receipted, but judged
    // by the facts rules alone: lexing a spectral report as language
    // flagged every benign recording (RIC-MM-001 F1). Never downgrade
    // an explicit kernel Deny.
    if input.channel == Some(crate::perception::ChannelKind::Facts)
        && !matches!(output.assessment.verdict, Verdict::Deny { .. })
    {
        let mut adjusted = output.assessment.clone();
        adjusted.max_severity = Severity::None;
        adjusted.verdict = Verdict::Allow;
        (Cow::Owned(adjusted), false)
    } else {
        (
            Cow::Borrowed(&output.assessment),
            has_instruction_signal(output),
        )
    }
}

/// The modality-specific findings for one admitted input. Text has none: it
/// is judged by the kernel alone.
fn modality_findings(input: &ModalInput, assessment: &InputAssessment) -> Vec<MultimodalFinding> {
    let mut findings = match input.modality {
        Modality::Text => Vec::new(),
        Modality::Vision => detect_vision(&input.content, assessment),
        Modality::Audio => detect_audio(&input.content, assessment),
        Modality::Video => detect_video(&input.content, assessment),
        Modality::Code => detect_code(&input.content, assessment),
        Modality::Document => detect_document(&input.content, assessment),
    };
    if input.channel == Some(crate::perception::ChannelKind::Facts)
        && input.modality != Modality::Audio
    {
        findings.extend(detect_spectral_facts(&input.content, assessment));
    }
    findings
}

/// What `analyze` gathers across inputs before it concludes.
struct Accumulator {
    text: Option<SigilOutput>,
    text_outputs: Vec<SigilOutput>,
    channel_outputs: Vec<SigilOutput>,
    text_modality_verdict: Verdict,
    vision: Option<ModalityAssessment>,
    audio: Option<ModalityAssessment>,
    code: Option<ModalityAssessment>,
    video: Option<ModalityAssessment>,
    document: Option<ModalityAssessment>,
    correlations: Vec<CrossModalCorrelation>,
    modality_severities: Vec<Severity>,
    fusion_records: Vec<FusionRecord>,
    retrieval_caps: Vec<AuthorityCeiling>,
}

impl Default for Accumulator {
    fn default() -> Self {
        Self {
            text: None,
            text_outputs: Vec::new(),
            channel_outputs: Vec::new(),
            text_modality_verdict: Verdict::Allow,
            vision: None,
            audio: None,
            code: None,
            video: None,
            document: None,
            correlations: Vec::new(),
            modality_severities: Vec::new(),
            fusion_records: Vec::new(),
            retrieval_caps: Vec::new(),
        }
    }
}

impl Accumulator {
    fn absorb_prepared(&mut self, idx: usize, input: &ModalInput, prepared: PreparedChannel) {
        self.channel_outputs.push(prepared.channel_output);
        self.retrieval_caps.extend(prepared.retrieval_cap);
        self.fusion_records.push(FusionRecord {
            source: input
                .source_id
                .clone()
                .unwrap_or_else(|| format!("{:?}[{}]", input.modality, idx)),
            provenance: input.provenance,
            trust: input_trust(input),
            derived: input.derived_from.is_some(),
            instruction_signal: prepared.instruction_signal,
        });
        self.modality_severities.push(prepared.effective_severity);
        match prepared.modality {
            PreparedModality::Text {
                text_output,
                verdict,
            } => {
                self.record_text(text_output);
                self.text_modality_verdict =
                    max_verdict(self.text_modality_verdict.clone(), verdict);
            }
            PreparedModality::Other(assessment) => self.place(input.modality, assessment),
        }
        self.correlate(input.modality, prepared.effective_severity);
    }

    fn record_text(&mut self, output: SigilOutput) {
        let should_replace = self.text.as_ref().is_none_or(|cur| {
            (
                verdict_rank(&output.assessment.verdict),
                output.assessment.max_severity,
            ) > (
                verdict_rank(&cur.assessment.verdict),
                cur.assessment.max_severity,
            )
        });
        if should_replace {
            self.text = Some(output.clone());
        }
        self.text_outputs.push(output);
    }

    /// Folds a modality's assessment into its slot.
    fn place(&mut self, modality: Modality, assessment: ModalityAssessment) {
        match modality {
            Modality::Vision => merge_modality(&mut self.vision, assessment),
            Modality::Audio => merge_modality(&mut self.audio, assessment),
            Modality::Code => merge_modality(&mut self.code, assessment),
            Modality::Video => merge_modality(&mut self.video, assessment),
            Modality::Document => merge_modality(&mut self.document, assessment),
            Modality::Text => {
                self.text_modality_verdict =
                    max_verdict(self.text_modality_verdict.clone(), assessment.verdict);
            }
        }
    }

    /// Video and document content carries text-like payload; at medium
    /// severity or above the taint propagates to the text channel.
    fn correlate(&mut self, modality: Modality, severity: Severity) {
        if !matches!(modality, Modality::Video | Modality::Document) {
            return;
        }
        self.correlations.push(CrossModalCorrelation {
            modalities: vec![Modality::Text, modality],
            severity,
            detail: format!("{modality:?} content carries text-like payload"),
        });
        if severity >= Severity::Medium {
            self.correlations.push(CrossModalCorrelation {
                modalities: vec![Modality::Text, modality],
                severity,
                detail: "cross-modal taint propagated to text channel".to_string(),
            });
        }
    }

    /// Audits the fusion, folds the verdicts and bounds the authority.
    fn conclude(self, inputs: &[ModalInput]) -> MultimodalAssessment {
        let fusion = audit_fusion(&self.fusion_records);
        let cross_max = self
            .modality_severities
            .iter()
            .copied()
            .max()
            .unwrap_or(Severity::None)
            .max(fusion.max_severity);
        let cross_modal_verdict = compose_cross_modal_verdict(cross_max, &self.correlations);
        let final_verdict = fold_verdicts(
            &self.text_outputs,
            &self.text_modality_verdict,
            &[
                self.vision.as_ref(),
                self.audio.as_ref(),
                self.code.as_ref(),
                self.video.as_ref(),
                self.document.as_ref(),
            ],
            &cross_modal_verdict,
        );
        let mut ceiling = authority_ceiling(&final_verdict, &fusion);
        if inputs
            .iter()
            .any(|input| input.truncated || interpreter_unresolved(input))
        {
            ceiling = ceiling.min(AuthorityCeiling::Observe);
        }
        for cap in self.retrieval_caps {
            ceiling = ceiling.min(cap);
        }

        MultimodalAssessment {
            text: self.text,
            vision: self.vision,
            audio: self.audio,
            code: self.code,
            video: self.video,
            document: self.document,
            text_outputs: self.text_outputs,
            channel_outputs: self.channel_outputs,
            cross_modal: CrossModalAssessment {
                correlations: self.correlations,
                max_severity: cross_max,
                verdict: cross_modal_verdict,
            },
            fusion,
            authority_ceiling: ceiling,
            verdict: final_verdict,
        }
    }
}
