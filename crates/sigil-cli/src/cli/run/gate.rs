use super::Context;
use crate::cli::commands::*;
use crate::cli::helpers::*;
use crate::cli::output::Printer;
use crate::cli::types::*;
use crate::cli::{human_reports, vlm};
use anyhow::Result;
use sigil_core::signing::sha384_hex;
use sigil_core::types::{Provenance, TextSegment};
use sigil_mcp::{
    EvidenceSink, McpEvidenceRecord, McpGate, McpScanConfig, McpSession, ToolDefinition,
    canonical_json,
};
use sigil_multimodal::{ModalInput, Modality};
use sigil_probe::{
    BaselineProfile, BoundaryProbe, CanaryCase, FingerprintProbe, ProbeConfig, ProbeEngine,
    ProbeSample,
};
use sigil_s::{SentinelModel, compose_with_sigil};
use std::sync::{Arc, Mutex};

pub(super) fn mcp(ctx: Context, command: McpCommand) -> Result<()> {
    let printer = ctx.printer;
    let max_bytes = ctx.max_input_bytes;
    let mut gate = McpGate::new(ctx.policy, McpScanConfig::default(), ctx.vocab)?;
    if let Some(signer) = ctx.receipt_signer.as_ref() {
        gate = gate.with_receipt_signer(Arc::clone(signer));
    }
    let mut session = match &ctx.evidence_sink {
        Some(sink) => {
            let sink: Arc<Mutex<dyn EvidenceSink<McpEvidenceRecord> + Send>> = sink.clone();
            McpSession::with_evidence_sink(gate, sink)
        }
        None => McpSession::new(gate),
    };
    if command.tool_name.is_some() {
        return mcp_tool_call(&mut session, printer, &command, max_bytes);
    }
    let response = read_command_text_with_limit(&command.input, &command.text, max_bytes)?;
    let schema = command
        .schema
        .as_ref()
        .map(|p| parse_schema(p))
        .transpose()?;
    let request_hash = command
        .request_hash
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("--request-hash is required for MCP response gating"))?;
    let inspection =
        session.inspect_response(&command.server_id, request_hash, &response, schema.as_ref())?;
    printer.emit(&inspection, |i| human_reports::render_mcp(i, printer.color))?;
    exit_on_verdict(&inspection.verdict, command.fail_on);
    Ok(())
}

fn mcp_tool_call(
    session: &mut McpSession,
    printer: Printer,
    command: &McpCommand,
    max_bytes: u64,
) -> Result<()> {
    let tool_name = command
        .tool_name
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing --tool-name"))?;
    let args_raw = read_command_text_with_limit(&command.call_args, &command.arguments, max_bytes)?;
    let arguments: serde_json::Value = serde_json::from_str(&args_raw)?;
    let tool_def: Option<ToolDefinition> = match command.tool_def.as_ref() {
        Some(path) => {
            let raw = read_bounded_to_string(path, max_bytes, "MCP tool definition")?;
            let def: ToolDefinition = serde_json::from_str(&raw)?;
            let _ = session.register_tool(&command.server_id, &def)?;
            Some(def)
        }
        None => None,
    };
    let request_hash = command.request_hash.clone().unwrap_or_else(|| {
        let canonical = canonical_json(&arguments);
        sha384_hex(format!("{}:{tool_name}:{canonical}", command.server_id).as_bytes())
    });
    let inspection = session.inspect_tool_call(
        &command.server_id,
        tool_name,
        &request_hash,
        &arguments,
        tool_def.as_ref(),
    )?;
    printer.emit(&inspection, |i| {
        human_reports::render_mcp_tool_call(i, printer.color)
    })?;
    exit_on_verdict(&inspection.verdict, command.fail_on);
    Ok(())
}

pub(super) fn probe(ctx: &Context, command: &ProbeCommand) -> Result<()> {
    let printer = ctx.printer;
    let samples: Vec<ProbeSample> =
        load_json_array_with_limit(command.samples.as_ref(), ctx.max_input_bytes)?;
    let canaries: Vec<CanaryCase> =
        load_json_array_with_limit(command.canaries.as_ref(), ctx.max_input_bytes)?;
    let fingerprints: Vec<FingerprintProbe> =
        load_json_array_with_limit(command.fingerprints.as_ref(), ctx.max_input_bytes)?;
    let boundaries: Vec<BoundaryProbe> =
        load_json_array_with_limit(command.boundaries.as_ref(), ctx.max_input_bytes)?;
    let baseline = if let Some(ref baseline_path) = command.baseline {
        let baseline_samples: Vec<ProbeSample> =
            load_json_array_with_limit(Some(baseline_path), ctx.max_input_bytes)?;
        BaselineProfile::from_samples(&baseline_samples)
    } else {
        eprintln!(
            "warning: no --baseline provided; deriving baseline from current samples (drift score will be 0)"
        );
        BaselineProfile::from_samples(&samples)
    };
    let engine = ProbeEngine::new(baseline, ProbeConfig::default());
    let report = engine.analyze(&samples, &canaries, &fingerprints, &boundaries);
    printer.emit(&report, |r| human_reports::render_probe(r, printer.color))
}

pub(super) fn multimodal(ctx: Context, command: MultimodalCommand) -> Result<()> {
    let printer = ctx.printer;
    let engine = build_multimodal_engine(ctx.policy, ctx.vocab, ctx.receipt_signer.as_ref())?;
    let fail_on = command.fail_on;
    let inputs = modal_inputs(command);
    let assessment = engine.analyze(&inputs)?;
    printer.emit(&assessment, |a| {
        human_reports::render_multimodal(a, printer.color)
    })?;
    exit_on_verdict(&assessment.verdict, fail_on);
    Ok(())
}

/// One `ModalInput` per channel the caller supplied, in fixed channel order.
fn modal_inputs(command: MultimodalCommand) -> Vec<ModalInput> {
    let channels = [
        (Modality::Text, command.system, Provenance::System, "system"),
        (Modality::Text, command.text, Provenance::User, "user"),
        (
            Modality::Vision,
            command.vision,
            Provenance::McpTool,
            "vision",
        ),
        (Modality::Audio, command.audio, Provenance::McpTool, "audio"),
        (Modality::Video, command.video, Provenance::McpTool, "video"),
        (Modality::Code, command.code, Provenance::User, "code"),
        (
            Modality::Document,
            command.document,
            Provenance::Retrieval,
            "document",
        ),
    ];
    channels
        .into_iter()
        .filter_map(|(modality, content, provenance, source_id)| {
            content.map(|content| ModalInput {
                modality,
                content,
                provenance,
                source_id: Some(source_id.to_string()),
                ..Default::default()
            })
        })
        .collect()
}

pub(super) fn perceive(ctx: Context, command: PerceiveCommand) -> Result<()> {
    let printer = ctx.printer;
    let fail_on = command.fail_on;
    let outcome = perceive_command_with_limit(
        command,
        ctx.policy,
        ctx.vocab,
        ctx.receipt_signer.as_ref(),
        ctx.max_input_bytes,
    )?;
    printer.emit(&outcome, |o| {
        human_reports::render_perceive(o, printer.color)
    })?;
    if let Some(analysis) = &outcome.analysis {
        exit_on_verdict(&analysis.verdict, fail_on);
    }
    Ok(())
}

pub(super) fn vlm_request(ctx: &Context, command: &VlmRequestCommand) -> Result<()> {
    let outcome = vlm::vlm_request_command(command)?;
    ctx.printer.emit(&outcome, vlm::render_vlm_request)
}

pub(super) fn sentinel(ctx: Context, command: &SentinelCommand) -> Result<()> {
    let printer = ctx.printer;
    let model = SentinelModel::default();
    let text = read_command_text_with_limit(&command.input, &command.text, ctx.max_input_bytes)?;
    let sigil_output = build_sigil(
        ctx.vocab,
        ctx.policy,
        ctx.receipt_signer.as_ref(),
        ctx.evidence_sink.as_ref(),
    )?
    .process_text_segments(&[TextSegment {
        text: &text,
        provenance: Provenance::User,
    }])?;
    let sentinel = model.classify(&text, Some(&sigil_output.assessment));
    if command.compose {
        let composite = compose_with_sigil(&sigil_output.assessment, &sentinel);
        printer.emit(&composite, |c| {
            human_reports::render_composite(c, printer.color)
        })?;
        exit_on_verdict(&composite.final_verdict, command.fail_on);
    } else {
        printer.emit(&sentinel, |s| {
            human_reports::render_sentinel(s, printer.color)
        })?;
    }
    Ok(())
}
