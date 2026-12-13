mod gate;
mod tools;

pub use gate::McpGate;

use crate::helpers::{deliver_within_budget, derive_taint_labels};
use crate::sink::EvidenceSink;
use crate::tools::ToolPinStore;
use crate::types::*;
use sigil_core::types::{Provenance, Severity, SigilOutput, TextSegment, Verdict};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct McpSession {
    gate: McpGate,
    combined_taint: Severity,
    taint_labels: BTreeSet<TaintLabel>,
    tool_pins: ToolPinStore,
    evidence_sink: Option<Arc<Mutex<dyn EvidenceSink<McpEvidenceRecord> + Send>>>,
}

impl std::fmt::Debug for McpSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("McpSession")
            .field("gate", &self.gate)
            .field("combined_taint", &self.combined_taint)
            .field("taint_labels", &self.taint_labels)
            .field("tool_pins", &self.tool_pins.len())
            .field("evidence_sink", &self.evidence_sink.is_some())
            .finish()
    }
}

impl McpSession {
    pub fn new(gate: McpGate) -> Self {
        Self {
            gate,
            combined_taint: Severity::None,
            taint_labels: BTreeSet::new(),
            tool_pins: ToolPinStore::new(),
            evidence_sink: None,
        }
    }

    /// A session whose evidence records are persisted to `sink` — every
    /// `inspect_response`, `register_tool`, and `inspect_tool_call` writes
    /// one record before returning.
    pub fn with_evidence_sink(
        gate: McpGate,
        sink: Arc<Mutex<dyn EvidenceSink<McpEvidenceRecord> + Send>>,
    ) -> Self {
        Self {
            evidence_sink: Some(sink),
            ..Self::new(gate)
        }
    }

    pub fn with_tool_pins(mut self, tool_pins: ToolPinStore) -> Self {
        self.tool_pins = tool_pins;
        self
    }

    pub fn gate(&self) -> &McpGate {
        &self.gate
    }

    pub fn taint_labels(&self) -> &BTreeSet<TaintLabel> {
        &self.taint_labels
    }

    pub fn tool_pins(&self) -> &ToolPinStore {
        &self.tool_pins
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
        let (next_taint, turn_labels) =
            self.response_taint(&profile, &core_output, &context_output);
        let evidence = self.build_response_evidence(
            server_id,
            request_hash,
            response,
            &context_output,
            budget_exceeded.then_some(&core_output),
            &final_verdict,
            schema_valid,
            tokens_consumed,
        );
        self.commit_inspection(&profile, &final_verdict, next_taint, turn_labels, &evidence)?;
        Ok(self.build_response_inspection(
            server_id,
            request_hash,
            profile,
            schema_valid,
            tokens_consumed,
            context_output,
            final_verdict,
            evidence,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn build_response_inspection(
        &self,
        server_id: &str,
        request_hash: &str,
        trust_profile: ServerTrustProfile,
        schema_valid: bool,
        token_budget_used: usize,
        context_output: SigilOutput,
        verdict: Verdict,
        evidence: McpEvidenceRecord,
    ) -> McpInspection {
        McpInspection {
            server_id: server_id.to_string(),
            request_hash: request_hash.to_string(),
            response_hash: evidence.response_hash.clone(),
            trust_profile,
            schema_valid,
            token_budget_used,
            accumulated_taint: self.combined_taint,
            taint_labels: self.taint_labels.clone(),
            context_output,
            verdict,
            evidence,
        }
    }

    fn response_taint(
        &self,
        profile: &ServerTrustProfile,
        core_output: &SigilOutput,
        context_output: &SigilOutput,
    ) -> (Severity, BTreeSet<TaintLabel>) {
        let max_sev = core_output
            .assessment
            .max_severity
            .max(context_output.assessment.max_severity);
        let mut labels = derive_taint_labels(profile, core_output);
        labels.extend(derive_taint_labels(profile, context_output));
        (self.next_taint(max_sev), labels)
    }

    fn commit_inspection(
        &mut self,
        profile: &ServerTrustProfile,
        verdict: &Verdict,
        next_taint: Severity,
        turn_labels: BTreeSet<TaintLabel>,
        evidence: &McpEvidenceRecord,
    ) -> Result<()> {
        self.persist_evidence(evidence)?;
        self.update_history(profile, verdict);
        self.combined_taint = next_taint;
        self.taint_labels.extend(turn_labels);
        Ok(())
    }
}
