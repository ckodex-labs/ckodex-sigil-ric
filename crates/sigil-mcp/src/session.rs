use crate::helpers::{
    ComposeInput, compose_verdict, deliver_within_budget, escalate_verdict, validate_schema,
};
use crate::sink::EvidenceSink;
use crate::types::*;
use sigil_core::{
    Vocab,
    engine::Sigil,
    policy::{Policy, TaintPolicy},
    signing::ReceiptSigner,
    types::{FlagReason, Provenance, Severity, SigilOutput, TextSegment, TrustLevel, Verdict},
};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug)]
pub struct McpGate {
    sigil: Sigil,
    config: McpScanConfig,
}

impl McpGate {
    pub fn new(policy: Policy, config: McpScanConfig, vocab: Vocab) -> Result<Self> {
        let mut sigil = Sigil::new(vocab, policy)?;
        if sigil.policy().scan.terminal_escapes.enabled {
            sigil = sigil.with_terminal_scanner(Arc::new(sigil_vt::VtScanner::new()));
        }
        Ok(Self { sigil, config })
    }

    pub fn with_receipt_signer(mut self, signer: Arc<dyn ReceiptSigner>) -> Self {
        self.sigil = self.sigil.with_receipt_signer(signer);
        self
    }

    pub fn with_terminal_scanner(
        mut self,
        scanner: Arc<dyn sigil_core::terminal::TerminalSequenceScanner + Send + Sync>,
    ) -> Self {
        self.sigil = self.sigil.with_terminal_scanner(scanner);
        self
    }

    pub fn config(&self) -> &McpScanConfig {
        &self.config
    }
}

#[derive(Clone)]
pub struct McpSession {
    gate: McpGate,
    combined_taint: Severity,
    evidence_sink: Option<Arc<Mutex<dyn EvidenceSink<McpEvidenceRecord> + Send>>>,
}

impl std::fmt::Debug for McpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpSession")
            .field("gate", &self.gate)
            .field("combined_taint", &self.combined_taint)
            .field("evidence_sink", &self.evidence_sink.is_some())
            .finish()
    }
}

impl McpSession {
    pub fn new(gate: McpGate) -> Self {
        Self {
            gate,
            combined_taint: Severity::None,
            evidence_sink: None,
        }
    }

    /// A session whose evidence records are persisted to `sink` — every
    /// `inspect_response` writes one record before returning.
    pub fn with_evidence_sink(
        gate: McpGate,
        sink: Arc<Mutex<dyn EvidenceSink<McpEvidenceRecord> + Send>>,
    ) -> Self {
        Self {
            evidence_sink: Some(sink),
            ..Self::new(gate)
        }
    }

    pub fn gate(&self) -> &McpGate {
        &self.gate
    }

    pub fn inspect_response(
        &mut self,
        server_id: &str,
        request_hash: &str,
        response: &str,
        declared_schema: Option<&ResponseSchema>,
    ) -> Result<McpInspection> {
        let profile = self.profile_for(server_id);
        let core_output = self.gate.sigil.process_text_segments(&[TextSegment {
            text: response,
            provenance: Provenance::McpTool,
        }])?;
        let budget = profile
            .token_budget
            .min(self.gate.config.max_response_tokens);
        let (context_output, _delivered_text, budget_exceeded) =
            deliver_within_budget(&self.gate.sigil, response, &core_output, budget)?;
        let schema_valid = self.schema_is_valid(&profile, response, declared_schema);
        let final_verdict = self.final_verdict(
            &profile,
            &core_output,
            &context_output,
            schema_valid,
            budget_exceeded,
        );
        let tokens_consumed = context_output.token_ids.len();
        let next_taint = self.next_taint(
            core_output
                .assessment
                .max_severity
                .max(context_output.assessment.max_severity),
        );
        let evidence = McpEvidenceRecord::new(McpEvidenceRecordInput {
            server_id,
            request_hash,
            response,
            context_output: &context_output,
            full_scan_result: budget_exceeded.then_some(&core_output),
            final_verdict: final_verdict.clone(),
            schema_valid,
            tokens_consumed,
            sigil_version: self.gate.sigil.policy().sigil.version.clone(),
        });
        self.commit_inspection(&profile, &final_verdict, next_taint, &evidence)?;

        Ok(McpInspection {
            server_id: server_id.to_string(),
            request_hash: request_hash.to_string(),
            response_hash: evidence.response_hash.clone(),
            trust_profile: profile,
            schema_valid,
            token_budget_used: tokens_consumed,
            accumulated_taint: self.combined_taint,
            context_output,
            verdict: final_verdict,
            evidence,
        })
    }

    fn commit_inspection(
        &mut self,
        profile: &ServerTrustProfile,
        verdict: &Verdict,
        next_taint: Severity,
        evidence: &McpEvidenceRecord,
    ) -> Result<()> {
        self.persist_evidence(evidence)?;
        self.update_history(profile, verdict);
        self.combined_taint = next_taint;
        Ok(())
    }

    fn profile_for(&self, server_id: &str) -> ServerTrustProfile {
        self.gate
            .config
            .server_profiles
            .get(server_id)
            .cloned()
            .unwrap_or_else(|| ServerTrustProfile::default_for(server_id))
    }

    fn schema_is_valid(
        &self,
        profile: &ServerTrustProfile,
        response: &str,
        declared_schema: Option<&ResponseSchema>,
    ) -> bool {
        if self.gate.config.schema_validation {
            match declared_schema {
                Some(schema) => {
                    profile.allowed_content_types.contains(&schema.content_type)
                        && validate_schema(response, schema)
                }
                None => profile.allowed_content_types.contains(&ContentType::Text),
            }
        } else {
            true
        }
    }

    fn final_verdict(
        &self,
        profile: &ServerTrustProfile,
        full_output: &SigilOutput,
        delivered_output: &SigilOutput,
        schema_valid: bool,
        budget_exceeded: bool,
    ) -> Verdict {
        let verdict = compose_verdict(ComposeInput {
            mode: &self.gate.sigil.policy().sigil.mode,
            profile,
            full_output,
            delivered_output,
            accumulated_taint: self.prior_taint(),
            schema_valid,
            budget_exceeded,
            resource_policy: self.gate.config.resource_policy,
        });

        if profile.trust_level <= TrustLevel::Bounded
            && matches!(
                full_output
                    .assessment
                    .max_severity
                    .max(delivered_output.assessment.max_severity),
                Severity::Low | Severity::Medium
            )
            && matches!(verdict, Verdict::Allow)
        {
            escalate_verdict(
                verdict,
                Verdict::Flag {
                    reasons: vec![FlagReason::DlpFinding],
                },
            )
        } else {
            verdict
        }
    }

    fn persist_evidence(&self, evidence: &McpEvidenceRecord) -> Result<()> {
        if let Some(sink) = &self.evidence_sink {
            // Fail closed: an inspection whose evidence cannot be persisted
            // is an error, not a verdict without a record.
            sink.lock()
                .map_err(|_| {
                    sigil_core::error::SigilError::Io(std::io::Error::other(
                        "evidence sink poisoned",
                    ))
                })?
                .record(evidence)?;
        }
        Ok(())
    }

    fn update_history(&mut self, profile: &ServerTrustProfile, verdict: &Verdict) {
        let Some(entry) = self.gate.config.server_profiles.get_mut(&profile.server_id) else {
            return;
        };
        entry.history.seen_responses += 1;
        match verdict {
            Verdict::Allow => entry.history.allowed += 1,
            Verdict::Flag { .. } => entry.history.flagged += 1,
            Verdict::Deny { .. } => entry.history.denied += 1,
        }
    }

    fn prior_taint(&self) -> Severity {
        match self.gate.config.cross_tool_taint {
            TaintPolicy::Reset => Severity::None,
            TaintPolicy::Accumulate | TaintPolicy::Inherit => self.combined_taint,
        }
    }

    fn next_taint(&self, severity: Severity) -> Severity {
        match self.gate.config.cross_tool_taint {
            TaintPolicy::Accumulate => self.combined_taint.max(severity),
            TaintPolicy::Reset => Severity::None,
            TaintPolicy::Inherit => severity,
        }
    }
}
