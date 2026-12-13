use super::McpSession;
use crate::helpers::{
    admit_mcp_text, derive_taint_labels, escalate_for_session_taint, escalate_verdict,
    gate_finding_verdict, push_unique,
};
use crate::tools::{
    McpToolCallInspection, ToolDefinition, ToolPinCheck, ToolPinRecord, ToolRegistrationOutcome,
    canonical_json, collect_json_string_leaves, collect_tool_definition_text,
    validate_arguments_against_schema,
};
use crate::types::*;
use sigil_core::{
    policy::TaintPolicy,
    types::{DenyReason, Severity, SigilOutput, Verdict},
};
use std::collections::BTreeSet;

impl McpSession {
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
        let arg_text = collect_json_string_leaves(arguments)?;
        let (schema_valid, schema_errors) = validate_call_schema(
            arguments,
            pin.schema.as_ref(),
            &mut pin.verdict,
            &mut reasons,
        );
        let scan_output = admit_mcp_text(&self.gate.sigil, &arg_text)?;
        let mut verdict = escalate_verdict(
            pin.verdict,
            gate_finding_verdict(&profile, &scan_output, "argument_injection", &mut reasons),
        );
        verdict = escalate_for_session_taint(verdict, &profile, &self.taint_labels, &mut reasons);
        pin.extra_labels
            .extend(derive_taint_labels(&profile, &scan_output));
        self.finalize_tool_call(ToolCallFinalizeInput {
            server_id,
            tool_name,
            request_hash,
            arguments,
            profile,
            pin_verified: pin.pin_verified,
            drift_detected: pin.drift_detected,
            extra_labels: pin.extra_labels,
            schema_valid,
            schema_errors,
            reasons,
            scan_output,
            verdict,
        })
    }

    fn finalize_tool_call(
        &mut self,
        input: ToolCallFinalizeInput<'_>,
    ) -> Result<McpToolCallInspection> {
        let canon_args = canonical_json(input.arguments);
        let evidence = self.build_gate_evidence(
            input.server_id,
            input.request_hash,
            &canon_args,
            &input.scan_output,
            &input.verdict,
            input.schema_valid,
            input.reasons.clone(),
        );
        self.persist_evidence(&evidence)?;
        self.commit_tool_call(
            input.extra_labels,
            input.scan_output.assessment.max_severity,
        );
        Ok(McpToolCallInspection {
            server_id: input.server_id.to_string(),
            tool_name: input.tool_name.to_string(),
            request_hash: input.request_hash.to_string(),
            arguments_hash: evidence.response_hash.clone(),
            trust_profile: input.profile,
            pin_verified: input.pin_verified,
            drift_detected: input.drift_detected,
            schema_valid: input.schema_valid,
            schema_errors: input.schema_errors,
            reasons: input.reasons,
            accumulated_taint: self.combined_taint,
            taint_labels: self.taint_labels.clone(),
            scan_output: input.scan_output,
            verdict: input.verdict,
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
        let (verdict, schema) = match existing_schema {
            Some(pinned_schema) => (Verdict::Allow, pinned_schema),
            None => self.scan_unpinned_tool_def(def, profile, reasons, &mut extra_labels)?,
        };
        Ok(PinCallCheck {
            pin_verified: existing_pin.is_some(),
            drift_detected: false,
            verdict,
            extra_labels,
            schema: Some(schema),
        })
    }

    fn scan_unpinned_tool_def(
        &self,
        def: &ToolDefinition,
        profile: &ServerTrustProfile,
        reasons: &mut Vec<String>,
        extra_labels: &mut BTreeSet<TaintLabel>,
    ) -> Result<(Verdict, serde_json::Value)> {
        let def_text = collect_tool_definition_text(def)?;
        let def_scan = admit_mcp_text(&self.gate.sigil, &def_text)?;
        extra_labels.extend(derive_taint_labels(profile, &def_scan));
        let verdict = gate_finding_verdict(profile, &def_scan, "poisoned_tool_definition", reasons);
        Ok((verdict, def.input_schema.clone()))
    }

    fn commit_tool_call(&mut self, labels: BTreeSet<TaintLabel>, severity: Severity) {
        self.taint_labels.extend(labels);
        if !matches!(self.gate.config.cross_tool_taint, TaintPolicy::Reset) {
            self.combined_taint = self.combined_taint.max(severity);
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

struct ToolCallFinalizeInput<'a> {
    server_id: &'a str,
    tool_name: &'a str,
    request_hash: &'a str,
    arguments: &'a serde_json::Value,
    profile: ServerTrustProfile,
    pin_verified: bool,
    drift_detected: bool,
    extra_labels: BTreeSet<TaintLabel>,
    schema_valid: bool,
    schema_errors: Vec<String>,
    reasons: Vec<String>,
    scan_output: SigilOutput,
    verdict: Verdict,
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
