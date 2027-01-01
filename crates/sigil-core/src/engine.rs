use crate::{
    emit::emit_output,
    error::{Result, SigilError},
    intake::{intake_bytes_segment, intake_text_segment},
    merge::try_security_aware_merge,
    policy::Policy,
    receipt::{ConsumedView, RECEIPT_VERSION, v4_message},
    scan::run_scan_with_compiled_dlp,
    signing::{ReceiptSignature, ReceiptSigner},
    sink::EvidenceSink,
    taint::apply_provenance,
    types::{
        ByteSegment, EvidenceBundle, Provenance, RepresentationReceipt, SigilOutput, TextSegment,
    },
    vocab::Vocab,
};
use regex::Regex;
use sha2::{Digest, Sha384};
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct Sigil {
    vocab: Vocab,
    policy: Policy,
    compiled_custom_dlp: Arc<Vec<(String, Regex)>>,
    receipt_signer: Option<Arc<dyn ReceiptSigner>>,
    evidence_sink: Option<Arc<Mutex<dyn EvidenceSink<EvidenceBundle> + Send>>>,
    surprisal_scorer: Option<Arc<dyn crate::perplexity::SurprisalScorer + Send + Sync>>,
    terminal_scanner: Option<Arc<dyn crate::terminal::TerminalSequenceScanner + Send + Sync>>,
}

impl std::fmt::Debug for Sigil {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sigil")
            .field("vocab", &self.vocab)
            .field("policy", &self.policy)
            .field("receipt_signer", &self.receipt_signer.is_some())
            .field("evidence_sink", &self.evidence_sink.is_some())
            .finish()
    }
}

impl Sigil {
    pub fn new(vocab: Vocab, policy: Policy) -> Result<Self> {
        let compiled_custom_dlp = Arc::new(policy.scan.dlp.compile_custom_patterns()?);
        Ok(Self {
            vocab,
            policy,
            compiled_custom_dlp,
            receipt_signer: None,
            evidence_sink: None,
            surprisal_scorer: None,
            terminal_scanner: None,
        })
    }

    /// Inject an external [`crate::perplexity::SurprisalScorer`] for the perplexity-anomaly
    /// detector. Used only when `policy.scan.perplexity.enabled`; without
    /// it the built-in `SelfSurprisalScorer` applies. The scorer supplies
    /// signal — verdicts remain owned by kernel policy.
    pub fn with_surprisal_scorer(
        mut self,
        scorer: Arc<dyn crate::perplexity::SurprisalScorer + Send + Sync>,
    ) -> Self {
        self.surprisal_scorer = Some(scorer);
        self
    }

    /// Inject a [`crate::terminal::TerminalSequenceScanner`] for the terminal-escape
    /// detector. Used only when `policy.scan.terminal_escapes.enabled`;
    /// enabled-without-scanner reports `Skipped` in the assessment's
    /// `terminal` evidence. The scanner extracts/classifies sequences —
    /// severity mapping and verdicts remain owned by kernel policy.
    pub fn with_terminal_scanner(
        mut self,
        scanner: Arc<dyn crate::terminal::TerminalSequenceScanner + Send + Sync>,
    ) -> Self {
        self.terminal_scanner = Some(scanner);
        self
    }

    /// Attach a receipt signer. When present, every emitted receipt carries
    /// a signature over its content (docs/RIC-CONTRACT.md DEV-3). Key
    /// material lives in the signer, never in `Policy`.
    pub fn with_receipt_signer(mut self, signer: Arc<dyn ReceiptSigner>) -> Self {
        self.receipt_signer = Some(signer);
        self
    }

    /// Attach an evidence sink. When present, every emitted
    /// `EvidenceBundle` is written through it before the output is
    /// returned — a sink error fails the call rather than emitting a
    /// bundle whose `persisted` flag would be false (LIVE-003).
    pub fn with_evidence_sink(
        mut self,
        sink: Arc<Mutex<dyn EvidenceSink<EvidenceBundle> + Send>>,
    ) -> Self {
        self.evidence_sink = Some(sink);
        self
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn vocab(&self) -> &Vocab {
        &self.vocab
    }

    pub fn process_text_segments(&self, segments: &[TextSegment<'_>]) -> Result<SigilOutput> {
        self.process_text_segments_bound(segments, None)
    }

    /// Process text read from a media artifact, binding the representation
    /// SIGIL produced for the model (`consumed`) into the signed receipt.
    pub fn process_text_segments_bound(
        &self,
        segments: &[TextSegment<'_>],
        consumed: Option<ConsumedView>,
    ) -> Result<SigilOutput> {
        let mut base_offset = 0usize;
        let mut raw_hasher = Sha384::new();
        let mut graphemes = Vec::new();

        for segment in segments {
            let next_offset = base_offset
                .checked_add(segment.text.len())
                .ok_or(SigilError::InputTooLarge)?;
            if next_offset > self.policy.intake.max_input_bytes {
                return Err(SigilError::InputTooLarge);
            }
            raw_hasher.update(segment.text.as_bytes());
            let intake = intake_text_segment(segment.text, base_offset, &self.policy)?;
            graphemes.extend(apply_provenance(intake, segment.provenance));
            base_offset = next_offset;
        }

        self.process_graphemes(graphemes, raw_hasher, consumed)
    }

    pub fn process_bytes_segments(&self, segments: &[ByteSegment<'_>]) -> Result<SigilOutput> {
        let mut base_offset = 0usize;
        let mut raw_hasher = Sha384::new();
        let mut graphemes = Vec::new();

        for segment in segments {
            let next_offset = base_offset
                .checked_add(segment.bytes.len())
                .ok_or(SigilError::InputTooLarge)?;
            if next_offset > self.policy.intake.max_input_bytes {
                return Err(SigilError::InputTooLarge);
            }
            raw_hasher.update(segment.bytes);
            let intake = intake_bytes_segment(segment.bytes, base_offset, &self.policy)?;
            graphemes.extend(apply_provenance(intake, segment.provenance));
            base_offset = next_offset;
        }

        self.process_graphemes(graphemes, raw_hasher, None)
    }

    pub fn scan_text(&self, text: &str) -> Result<SigilOutput> {
        self.process_text_segments(&[TextSegment {
            text,
            provenance: Provenance::User,
        }])
    }

    fn process_graphemes(
        &self,
        mut graphemes: Vec<crate::types::TaintedGrapheme>,
        raw_hasher: Sha384,
        consumed: Option<ConsumedView>,
    ) -> Result<SigilOutput> {
        let mut report = run_scan_with_compiled_dlp(
            &self.policy,
            &mut graphemes,
            self.surprisal_scorer
                .as_deref()
                .map(|s| s as &dyn crate::perplexity::SurprisalScorer),
            self.terminal_scanner
                .as_deref()
                .map(|s| s as &dyn crate::terminal::TerminalSequenceScanner),
            Some(self.compiled_custom_dlp.as_slice()),
        );
        let (merged, merge_findings) = try_security_aware_merge(
            &self.vocab,
            &graphemes,
            self.policy.merge.suppress_cross_boundary,
        )?;

        // Merge-boundary records participate in the same evidence stream as
        // scan findings so tokenization-level boundary events are auditable.
        report.absorb(merge_findings);

        let mut canonical_hasher = Sha384::new();
        for grapheme in &graphemes {
            canonical_hasher.update(grapheme.grapheme.text.as_bytes());
        }
        let mut receipt = RepresentationReceipt {
            receipt_version: RECEIPT_VERSION,
            raw_digest: hex_digest(&raw_hasher.finalize()),
            canonical_digest: hex_digest(&canonical_hasher.finalize()),
            digest_algorithm: "sha384".to_string(),
            normalization: self.policy.intake.normalization.to_string(),
            vocab: self.vocab.name.clone(),
            token_count: merged.len(),
            consumed,
            signature: None,
        };
        if let Some(signer) = &self.receipt_signer {
            let message = v4_message(&receipt);
            receipt.signature = Some(ReceiptSignature {
                algorithm: signer.algorithm(),
                key_id: signer.key_id(),
                signature: hex_digest(&signer.sign(&message)),
            });
        }

        let mut output = emit_output(&self.policy, merged, report, receipt);
        if let (Some(bundle), Some(sink)) = (&mut output.evidence, &self.evidence_sink) {
            bundle.persisted = true;
            sink.lock()
                .map_err(|_| {
                    crate::error::SigilError::Io(std::io::Error::other("evidence sink poisoned"))
                })?
                .record(bundle)?;
        }
        Ok(output)
    }
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::{IntakePolicy, InvisibleCharPolicy};

    #[test]
    fn cumulative_segment_length_respects_max_input_bytes() {
        let policy = Policy {
            intake: IntakePolicy {
                max_input_bytes: 8,
                ..Default::default()
            },
            ..Default::default()
        };
        let engine = Sigil::new(Vocab::tiktoken("cl100k_base"), policy).expect("engine");
        let err = engine
            .process_text_segments(&[
                TextSegment {
                    text: "12345",
                    provenance: Provenance::User,
                },
                TextSegment {
                    text: "67890",
                    provenance: Provenance::User,
                },
            ])
            .expect_err("cumulative segments > max_input_bytes must fail");
        assert!(matches!(err, SigilError::InputTooLarge));

        let byte_err = engine
            .process_bytes_segments(&[
                ByteSegment {
                    bytes: b"12345",
                    provenance: Provenance::User,
                },
                ByteSegment {
                    bytes: b"67890",
                    provenance: Provenance::User,
                },
            ])
            .expect_err("cumulative byte segments > max_input_bytes must fail");
        assert!(matches!(byte_err, SigilError::InputTooLarge));
    }

    #[test]
    fn stripped_invisible_char_preserves_raw_token_offsets() {
        let policy = Policy {
            intake: IntakePolicy {
                invisible_chars: InvisibleCharPolicy::Strip,
                ..Default::default()
            },
            ..Default::default()
        };
        let engine = Sigil::new(Vocab::tiktoken("cl100k_base"), policy).expect("engine");
        // "alpha" (0..5), "\u{200B}" (5..8, stripped), " beta" (8..13)
        let raw = "alpha\u{200B} beta";
        let out = engine.scan_text(raw).expect("scan");
        let last = out.annotations.last().expect("last token");
        assert_eq!(&raw[last.byte_range.start..last.byte_range.end], " beta");
    }
}
