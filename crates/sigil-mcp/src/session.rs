use crate::helpers::{
    ComposeInput, admit_mcp_text, compose_verdict, deliver_within_budget, derive_taint_labels,
    escalate_for_session_taint, escalate_verdict, gate_finding_verdict, push_unique,
    validate_schema,
};
use crate::sink::EvidenceSink;
use crate::tools::{
    McpToolCallInspection, ToolDefinition, ToolPinCheck, ToolPinRecord, ToolPinStore,
    ToolRegistrationOutcome, canonical_json, collect_json_string_leaves,
    collect_tool_definition_text, validate_arguments_against_schema,
};
use crate::types::*;
use sigil_core::{
    Vocab,
    engine::Sigil,
    policy::{Policy, TaintPolicy},
    signing::ReceiptSigner,
    types::{
        DenyReason, FlagReason, Provenance, Severity, SigilOutput, TextSegment, TrustLevel, Verdict,
    },
};
use std::collections::BTreeSet;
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
        Ok(McpInspection {
            server_id: server_id.to_string(),
            request_hash: request_hash.to_string(),
            response_hash: evidence.response_hash.clone(),
            trust_profile: profile,
            schema_valid,
            token_budget_used: tokens_consumed,
            accumulated_taint: self.combined_taint,
            taint_labels: self.taint_labels.clone(),
            context_output,
            verdict: final_verdict,
            evidence,
        })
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

    pub fn register_tool(
        &mut self,
        server_id: &str,
        def: &ToolDefinition,
    ) -> Result<ToolRegistrationOutcome> {
        let profile = self.profile_for(server_id);
        let canonical = def.canonical_json();
        let canonical_digest = def.canonical_digest();
        let text = collect_tool_definition_text(def)?;
        let scan_output = admit_mcp_text(&self.gate.sigil, &text)?;
        let (verdict, pinned, drift_detected, expected_digest, reasons) =
            self.evaluate_registration(server_id, def, &profile, &scan_output);
        let req_tag = format!("register_tool:{}", def.name);
        let evidence = self.build_gate_evidence(
            server_id,
            &req_tag,
            &canonical,
            &scan_output,
            &verdict,
            !drift_detected,
            reasons.clone(),
        );
        self.persist_evidence(&evidence)?;
        let pin_record = self.commit_registration(
            server_id,
            def,
            pinned && !drift_detected,
            drift_detected,
            &profile,
            &scan_output,
        );
        Ok(ToolRegistrationOutcome {
            server_id: server_id.to_string(),
            tool_name: def.name.clone(),
            canonical_digest,
            pinned,
            drift_detected,
            pin_record,
            expected_digest,
            reasons,
            verdict,
            scan_output,
            taint_labels: self.taint_labels.clone(),
            evidence,
        })
    }

    pub fn inspect_tool_call(
        &mut self,
        server_id: &str,
        tool_name: &str,
        request_hash: &str,
        arguments: &serde_json::Value,
        tool_def: Option<&ToolDefinition>,
    ) -> Result<McpToolCallInspection> {
        let profile = self.profile_for(server_id);
        let mut reasons = Vec::new();
        let mut pin =
            self.check_tool_call_pin(server_id, tool_name, tool_def, &profile, &mut reasons)?;
        let (schema_valid, schema_errors) = validate_call_schema(
            arguments,
            pin.schema.as_ref(),
            &mut pin.verdict,
            &mut reasons,
        );
        let arg_text = collect_json_string_leaves(arguments)?;
        let scan_output = admit_mcp_text(&self.gate.sigil, &arg_text)?;
        let mut verdict = escalate_verdict(
            pin.verdict,
            gate_finding_verdict(&profile, &scan_output, "argument_injection", &mut reasons),
        );
        verdict = escalate_for_session_taint(verdict, &profile, &self.taint_labels, &mut reasons);
        pin.extra_labels
            .extend(derive_taint_labels(&profile, &scan_output));
        let canon_args = canonical_json(arguments);
        let evidence = self.build_gate_evidence(
            server_id,
            request_hash,
            &canon_args,
            &scan_output,
            &verdict,
            schema_valid,
            reasons.clone(),
        );
        self.persist_evidence(&evidence)?;
        self.commit_tool_call(pin.extra_labels, scan_output.assessment.max_severity);
        Ok(McpToolCallInspection {
            server_id: server_id.to_string(),
            tool_name: tool_name.to_string(),
            request_hash: request_hash.to_string(),
            arguments_hash: evidence.response_hash.clone(),
            trust_profile: profile,
            pin_verified: pin.pin_verified,
            drift_detected: pin.drift_detected,
            schema_valid,
            schema_errors,
            reasons,
            accumulated_taint: self.combined_taint,
            taint_labels: self.taint_labels.clone(),
            scan_output,
            verdict,
            evidence,
        })
    }

    fn evaluate_registration(
        &self,
        server_id: &str,
        def: &ToolDefinition,
        profile: &ServerTrustProfile,
        scan_output: &SigilOutput,
    ) -> (Verdict, bool, bool, Option<String>, Vec<String>) {
        let mut reasons = Vec::new();
        let scan_verdict = gate_finding_verdict(
            profile,
            scan_output,
            "poisoned_tool_definition",
            &mut reasons,
        );
        match self.tool_pins.check(server_id, def) {
            ToolPinCheck::Drift {
                expected_digest, ..
            } => {
                push_unique(&mut reasons, "tool_definition_drift");
                let drift_deny = Verdict::Deny {
                    reasons: vec![DenyReason::PolicyViolation],
                };
                let verdict = escalate_verdict(drift_deny, scan_verdict);
                (verdict, false, true, Some(expected_digest), reasons)
            }
            ToolPinCheck::Matched(_) | ToolPinCheck::Unpinned => {
                let pinned = matches!(scan_verdict, Verdict::Allow);
                (scan_verdict, pinned, false, None, reasons)
            }
        }
    }

    fn commit_registration(
        &mut self,
        server_id: &str,
        def: &ToolDefinition,
        should_pin: bool,
        drift_detected: bool,
        profile: &ServerTrustProfile,
        scan_output: &SigilOutput,
    ) -> Option<ToolPinRecord> {
        let mut labels = derive_taint_labels(profile, scan_output);
        if should_pin && !drift_detected {
            labels.remove(&TaintLabel::UntrustedInput);
        }
        self.taint_labels.extend(labels);
        if !matches!(self.gate.config.cross_tool_taint, TaintPolicy::Reset) {
            self.combined_taint = self.combined_taint.max(scan_output.assessment.max_severity);
        }
        if should_pin {
            self.tool_pins.pin_if_unpinned(server_id, def).ok()
        } else {
            None
        }
    }

    fn check_tool_call_pin(
        &self,
        server_id: &str,
        tool_name: &str,
        tool_def: Option<&ToolDefinition>,
        profile: &ServerTrustProfile,
        reasons: &mut Vec<String>,
    ) -> Result<PinCallCheck> {
        let existing_pin = self.tool_pins.get(server_id, tool_name);
        let existing_schema = self.tool_pins.input_schema(server_id, tool_name).cloned();
        let mut extra_labels = BTreeSet::new();
        let Some(def) = tool_def else {
            return Ok(PinCallCheck {
                pin_verified: existing_pin.is_some(),
                drift_detected: false,
                verdict: Verdict::Allow,
                extra_labels,
                schema: existing_schema,
            });
        };
        if def.name != tool_name
            || existing_pin.is_some_and(|p| p.canonical_digest != def.canonical_digest())
        {
            push_unique(reasons, "tool_definition_drift");
            return Ok(PinCallCheck {
                pin_verified: false,
                drift_detected: true,
                verdict: Verdict::Deny {
                    reasons: vec![DenyReason::PolicyViolation],
                },
                extra_labels,
                schema: existing_schema.or_else(|| Some(def.input_schema.clone())),
            });
        }
        let mut verdict = Verdict::Allow;
        let schema = if let Some(pinned_schema) = existing_schema {
            pinned_schema
        } else {
            let def_text = collect_tool_definition_text(def)?;
            let def_scan = admit_mcp_text(&self.gate.sigil, &def_text)?;
            extra_labels.extend(derive_taint_labels(profile, &def_scan));
            verdict = gate_finding_verdict(profile, &def_scan, "poisoned_tool_definition", reasons);
            def.input_schema.clone()
        };
        Ok(PinCallCheck {
            pin_verified: existing_pin.is_some(),
            drift_detected: false,
            verdict,
            extra_labels,
            schema: Some(schema),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_response_evidence(
        &self,
        server_id: &str,
        request_hash: &str,
        response: &str,
        context_output: &SigilOutput,
        full_scan_result: Option<&SigilOutput>,
        final_verdict: &Verdict,
        schema_valid: bool,
        tokens_consumed: usize,
    ) -> McpEvidenceRecord {
        McpEvidenceRecord::new(McpEvidenceRecordInput {
            server_id,
            request_hash,
            response,
            context_output,
            full_scan_result,
            final_verdict: final_verdict.clone(),
            schema_valid,
            tokens_consumed,
            reasons: Vec::new(),
            sigil_version: self.gate.sigil.policy().sigil.version.clone(),
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_gate_evidence(
        &self,
        server_id: &str,
        request_hash: &str,
        payload: &str,
        scan_output: &SigilOutput,
        verdict: &Verdict,
        schema_valid: bool,
        reasons: Vec<String>,
    ) -> McpEvidenceRecord {
        McpEvidenceRecord::new(McpEvidenceRecordInput {
            server_id,
            request_hash,
            response: payload,
            context_output: scan_output,
            full_scan_result: None,
            final_verdict: verdict.clone(),
            schema_valid,
            tokens_consumed: scan_output.token_ids.len(),
            reasons,
            sigil_version: self.gate.sigil.policy().sigil.version.clone(),
        })
    }

    fn commit_tool_call(&mut self, labels: BTreeSet<TaintLabel>, severity: Severity) {
        self.taint_labels.extend(labels);
        if !matches!(self.gate.config.cross_tool_taint, TaintPolicy::Reset) {
            self.combined_taint = self.combined_taint.max(severity);
        }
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
            TaintPolicy::Inherit => {
                if self.combined_taint >= Severity::Critical {
                    self.combined_taint
                } else {
                    severity
                }
            }
        }
    }
}

struct PinCallCheck {
    pin_verified: bool,
    drift_detected: bool,
    verdict: Verdict,
    extra_labels: BTreeSet<TaintLabel>,
    schema: Option<serde_json::Value>,
}

fn validate_call_schema(
    arguments: &serde_json::Value,
    schema: Option<&serde_json::Value>,
    verdict: &mut Verdict,
    reasons: &mut Vec<String>,
) -> (bool, Vec<String>) {
    let Some(schema) = schema else {
        return (true, Vec::new());
    };
    let errors = validate_arguments_against_schema(arguments, schema);
    if errors.is_empty() {
        return (true, errors);
    }
    push_unique(reasons, "schema_violation");
    *verdict = escalate_verdict(
        verdict.clone(),
        Verdict::Deny {
            reasons: vec![DenyReason::SchemaViolation],
        },
    );
    (false, errors)
}
