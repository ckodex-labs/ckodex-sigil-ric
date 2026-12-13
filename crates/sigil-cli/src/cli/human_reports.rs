//! Human renderers for the non-pipeline commands. Same discipline as
//! `human.rs`: render the kernel/command outcome; never recompute it.

use crate::cli::commands::{
    AttestationVerificationOutcome, CheckStatus, EnvelopeVerificationOutcome, KeygenOutcome,
    LeaseVerificationOutcome, PerceiveOutcome, ReceiptVerificationOutcome, VerificationCheck,
    VerificationReason,
};
use crate::cli::human::{esc, sev};
use crate::cli::output::{paint, style};
use crate::cli::results::{BatchDecodeResult, BatchTokenizeResult, DecodeResult};
use sigil_core::attestation::DsseEnvelope;
use sigil_core::types::Verdict;
use sigil_core::{AgentEnvelope, CapabilityLease, RevocationRegistry};
use sigil_mcp::McpInspection;
use sigil_multimodal::MultimodalAssessment;
use sigil_probe::{HealthAction, HealthReport};
use sigil_s::{CompositeVerdict, SentinelVerdict};

pub fn render_decode(r: &DecodeResult, color: bool) -> String {
    format!(
        "  {} id{} → \"{}\"\n",
        paint(color, style::BOLD, "DECODE"),
        r.ids.len(),
        esc(&r.text)
    )
}

pub fn render_batch_tokenize(r: &BatchTokenizeResult, color: bool) -> String {
    let mut out = format!(
        "  {}  {} input{}\n",
        paint(color, style::BOLD, "BATCH TOKENIZE"),
        r.inputs.len(),
        plural(r.inputs.len())
    );
    for (input, ids) in r.inputs.iter().zip(&r.token_ids).take(10) {
        out.push_str(&format!(
            "    \"{}\" → {} token{}\n",
            esc(&truncate(input, 40)),
            ids.len(),
            plural(ids.len())
        ));
    }
    if r.inputs.len() > 10 {
        out.push_str("    … more — --format json for the full list\n");
    }
    out
}

pub fn render_batch_decode(r: &BatchDecodeResult, color: bool) -> String {
    let mut out = format!(
        "  {}  {} batch{}\n",
        paint(color, style::BOLD, "BATCH DECODE"),
        r.batches.len(),
        plural(r.batches.len())
    );
    for (ids, text) in r.batches.iter().zip(&r.texts).take(10) {
        out.push_str(&format!(
            "    {} id{} → \"{}\"\n",
            ids.len(),
            plural(ids.len()),
            esc(&truncate(text, 60))
        ));
    }
    if r.batches.len() > 10 {
        out.push_str("    … more — --format json for the full list\n");
    }
    out
}

pub fn render_keygen(r: &KeygenOutcome, color: bool) -> String {
    format!(
        "  {}  ecdsa-p384 signing key\n  key id      {}\n  private     {}\n  public      {}\n  verify      {}\n",
        paint(color, style::BOLD, "KEYGEN"),
        r.key_id,
        r.private_key_path,
        r.public_key_path,
        paint(color, style::DIM, "keep the private key out of VCS"),
    )
}

pub fn render_verification(valid: bool, detail: &str, error: Option<&str>, color: bool) -> String {
    let (label, code) = if valid {
        ("VALID", style::GREEN)
    } else {
        ("INVALID", style::RED)
    };
    let mut out = format!(
        "  {}\n{detail}",
        paint(color, &format!("{};{}", style::BOLD, code), label)
    );
    if let Some(err) = error {
        out.push_str(&format!("  error       {err}\n"));
    }
    out
}

pub fn render_receipt_verification(
    o: &ReceiptVerificationOutcome,
    explain: bool,
    color: bool,
) -> String {
    let detail = format!(
        "  algorithm   {}\n  key id      {}\n",
        o.algorithm.as_deref().unwrap_or("-"),
        o.key_id.as_deref().unwrap_or("-")
    );
    let mut out = render_verification(o.valid, &detail, o.error.as_deref(), color);
    if explain {
        out.push_str(&render_verification_explain(
            &o.checks,
            &o.reasons,
            o.hint.as_deref(),
            color,
        ));
    }
    out
}

pub fn render_attestation_verification(
    o: &AttestationVerificationOutcome,
    explain: bool,
    color: bool,
) -> String {
    let detail = format!(
        "  payload     {}\n",
        o.payload_type.as_deref().unwrap_or("-")
    );
    let mut out = render_verification(o.valid, &detail, o.error.as_deref(), color);
    if explain {
        out.push_str(&render_verification_explain(
            &o.checks,
            &o.reasons,
            o.hint.as_deref(),
            color,
        ));
    }
    out
}

fn check_badge(status: CheckStatus, color: bool) -> String {
    match status {
        CheckStatus::Pass => paint(color, style::GREEN, "[PASS]"),
        CheckStatus::Fail => paint(color, style::RED, "[FAIL]"),
        CheckStatus::Skip => paint(color, style::DIM, "[SKIP]"),
    }
}

fn remediation_for_code(code: &str) -> &'static str {
    match code {
        "unsigned_receipt" => "Sign the receipt with `--signing-key <key.pem>` when generating it.",
        "unsupported_algorithm" => "Re-sign using the mandated `ecdsa-p384-sha384` algorithm.",
        "invalid_key" => {
            "Pass a valid ECDSA P-384 public key (194-hex SEC1 point or SPKI PEM), or use `--key-file <path>` for a key on disk."
        }
        "invalid_signature_encoding" => {
            "Ensure `receipt.signature.signature` is 192 hex characters (96 raw r||s bytes)."
        }
        "invalid_receipt_version" => {
            "Regenerate the receipt under a supported schema version (v2 without consumed block, or v4)."
        }
        "key_id_mismatch" => {
            "Supply the public key matching the receipt signature's `key_id` (check key rotation or `--key-file`)."
        }
        "unexpected_payload_type" => {
            "Provide an in-toto DSSE envelope with `payloadType` set to `application/vnd.in-toto+json`."
        }
        "missing_signature" => {
            "Sign the attestation with `sigil-cli attest --receipt <receipt.json> --signing-key <key.pem>`."
        }
        "invalid_payload" => "Ensure the DSSE `payload` field is valid standard base64 encoding.",
        "signature_invalid" => {
            "Verify against the original unmodified artifact/envelope and the matching signer public key."
        }
        _ => "Inspect the failed check detail and re-verify with matching key and artifact.",
    }
}

fn render_verification_explain(
    checks: &[VerificationCheck],
    reasons: &[VerificationReason],
    hint: Option<&str>,
    color: bool,
) -> String {
    let mut out = String::from("  checks:\n");
    for c in checks {
        out.push_str(&format!(
            "    {} {}  {}\n",
            check_badge(c.status, color),
            c.name,
            c.detail
        ));
    }
    if reasons.is_empty() {
        out.push_str("  remediation: none required (all verification checks passed)\n");
        return out;
    }
    out.push_str("  reasons:\n");
    for r in reasons {
        out.push_str(&format!("    {}  {}\n", r.code, r.detail));
    }
    out.push_str("  remediation:\n");
    for r in reasons {
        out.push_str(&format!("    - {}\n", remediation_for_code(&r.code)));
    }
    if let Some(h) = hint {
        out.push_str(&format!("    - {h}\n"));
    }
    out
}

pub fn render_attest(env: &DsseEnvelope, color: bool) -> String {
    format!(
        "  {}  dsse envelope\n  payload     {}\n  signatures  {}\n",
        paint(color, style::BOLD, "ATTEST"),
        env.payload_type,
        env.signatures
            .iter()
            .map(|s| s.keyid.clone())
            .collect::<Vec<_>>()
            .join(", ")
    )
}

pub fn render_mcp(r: &McpInspection, color: bool) -> String {
    let mut out = verdict_line(&r.verdict, color);
    out.push_str(&format!(
        "  server      {} (trust {:?})\n  schema      {} · tokens {} · taint {}\n",
        r.trust_profile.server_id,
        r.trust_profile.trust_level,
        r.schema_valid,
        r.token_budget_used,
        sev(r.accumulated_taint, color)
    ));
    out.push_str(&format!(
        "  evidence    request {}… response {}…\n",
        truncate(&r.evidence.request_hash, 12),
        truncate(&r.evidence.response_hash, 12)
    ));
    out
}

pub fn render_probe(r: &HealthReport, color: bool) -> String {
    let mut out = format!(
        "  {}  score {:.2} · identity {:.2}\n  action      {}\n  drift       {:.2} ({}) triggered {}\n",
        paint(color, style::BOLD, "PROBE"),
        r.score,
        r.identity_confidence,
        health_action(&r.action),
        r.drift.score,
        format!("{:?}", r.drift.category).to_lowercase(),
        r.drift.triggered
    );
    for s in &r.signals {
        out.push_str(&format!(
            "    {:<8} {:<32} {:.2}  {}\n",
            sev(s.severity, color),
            format!("{:?}", s.kind).to_lowercase(),
            s.score,
            truncate(&s.detail, 48)
        ));
    }
    out
}

fn health_action(action: &HealthAction) -> String {
    match action {
        HealthAction::Nominal => "nominal".to_string(),
        HealthAction::IncreasedMonitoring { reason } => format!("monitor ({reason})"),
        HealthAction::Alert { severity, reason } => {
            format!("alert {severity} ({reason})")
        }
        HealthAction::TriggerShieldAudit { .. } => "shield audit".to_string(),
        HealthAction::IdentityVerification { confidence } => {
            format!("verify identity ({confidence:.2})")
        }
        HealthAction::Failover { reason } => format!("failover ({reason})"),
    }
}

pub fn render_multimodal(r: &MultimodalAssessment, color: bool) -> String {
    let mut out = verdict_line(&r.verdict, color);
    out.push_str(&format!(
        "  authority ceiling   {}\n  cross-modal         {} · fusion max {}\n",
        format!("{:?}", r.authority_ceiling).to_lowercase(),
        sev(r.cross_modal.max_severity, color),
        sev(r.fusion.max_severity, color)
    ));
    for (name, m) in [
        ("vision", &r.vision),
        ("audio", &r.audio),
        ("code", &r.code),
        ("video", &r.video),
        ("document", &r.document),
    ]
    .into_iter()
    .filter_map(|(n, m)| m.as_ref().map(|m| (n, m)))
    {
        out.push_str(&format!(
            "    {:<8} {} · {} finding{} · taint {}\n",
            name,
            verdict_word(&m.verdict, color),
            m.findings.len(),
            plural(m.findings.len()),
            sev(m.cross_modal_taint, color)
        ));
    }
    for c in &r.cross_modal.correlations {
        out.push_str(&format!(
            "    {:<8} {}  {}\n",
            sev(c.severity, color),
            c.modalities
                .iter()
                .map(|m| format!("{m:?}").to_lowercase())
                .collect::<Vec<_>>()
                .join("+"),
            truncate(&c.detail, 48)
        ));
    }
    out
}

pub fn render_sentinel(r: &SentinelVerdict, color: bool) -> String {
    format!(
        "  {}  {:?} · confidence {:.2}\n  threat {:.2}  injection {:.2}  jailbreak {:.2}\n  dlp {:.2}  safety {:.2}  adversarial {:.2}\n  {}\n",
        paint(color, style::BOLD, "SENTINEL"),
        r.action,
        r.confidence,
        r.threat_score,
        r.injection_score,
        r.jailbreak_score,
        r.dlp_risk,
        r.safety_score,
        r.adversarial_score,
        paint(color, style::DIM, &r.rationale)
    )
}

pub fn render_composite(r: &CompositeVerdict, color: bool) -> String {
    let mut out = verdict_line(&r.final_verdict, color);
    out.push_str(&format!(
        "  sigil severity {} · sentinel {:?}\n  {}\n",
        sev(r.sigil_severity, color),
        r.sentinel.action,
        paint(color, style::DIM, &r.rationale)
    ));
    out
}

pub fn render_perceive(r: &PerceiveOutcome, color: bool) -> String {
    let report = &r.report;
    let mut out = format!(
        "  {}  {} via {}\n  artifact    sha384 {}…\n",
        paint(color, style::BOLD, "PERCEIVE"),
        report.media_type,
        r.adapter_id,
        truncate(&report.artifact_digest, 16)
    );
    for ch in &report.channels {
        out.push_str(&format!(
            "    {:?}  \"{}\"{}{}\n",
            ch.channel_kind,
            esc(&truncate(&ch.content, 56)),
            if ch.truncated { " [truncated]" } else { "" },
            ch.confidence
                .map(|c| format!("  conf {c:.2}"))
                .unwrap_or_default()
        ));
    }
    if let Some(analysis) = &r.analysis {
        out.push_str(&verdict_line(&analysis.verdict, color));
    }
    out
}

pub fn render_lease(lease: &CapabilityLease, color: bool) -> String {
    let mut out = format!(
        "  {}  {}\n  principal   {}\n  delegatee   {}\n  depth       {} of max {}\n  ceiling     {}\n  rep digest  {}\n  expires at  {}\n",
        paint(color, style::BOLD, "CAPABILITY LEASE"),
        lease.lease_id,
        lease.principal,
        lease.delegatee,
        lease.depth,
        lease.max_depth,
        lease.authority_ceiling,
        truncate(&lease.representation_digest, 24),
        lease.expires_at,
    );
    if let Some(parent) = &lease.parent_lease_id {
        out.push_str(&format!("  parent      {parent}\n"));
    }
    out.push_str(&format!(
        "  capabilities count {}:\n",
        lease.capabilities.len()
    ));
    for cap in &lease.capabilities {
        out.push_str(&format!("    • {cap}\n"));
    }
    if let Some(sig) = &lease.signature {
        out.push_str(&format!(
            "  signature   {} key {}\n",
            sig.algorithm, sig.key_id
        ));
    }
    out
}

pub fn render_envelope(envelope: &AgentEnvelope, color: bool) -> String {
    let mut out = format!(
        "  {}  {}\n  lease id    {}\n  delegatee   {}\n  receipt     {}\n  payload len {}\n",
        paint(color, style::BOLD, "AGENT ENVELOPE"),
        envelope.envelope_id,
        envelope.lease.lease_id,
        envelope.lease.delegatee,
        truncate(&envelope.receipt.canonical_digest, 24),
        envelope.payload.len(),
    );
    if let Some(sig) = &envelope.signature {
        out.push_str(&format!(
            "  signature   {} key {}\n",
            sig.algorithm, sig.key_id
        ));
    }
    out
}

pub fn render_lease_verification(o: &LeaseVerificationOutcome, color: bool) -> String {
    let detail = format!(
        "  lease id    {}\n  delegatee   {}\n  depth       {}\n  ceiling     {}\n",
        o.lease_id.as_deref().unwrap_or("-"),
        o.delegatee.as_deref().unwrap_or("-"),
        o.depth
            .map(|d| d.to_string())
            .unwrap_or_else(|| "-".to_string()),
        o.authority_ceiling.as_deref().unwrap_or("-"),
    );
    render_verification(o.valid, &detail, o.error.as_deref(), color)
}

pub fn render_envelope_verification(o: &EnvelopeVerificationOutcome, color: bool) -> String {
    let detail = format!(
        "  envelope id {}\n  lease id    {}\n  delegatee   {}\n  rep digest  {}\n",
        o.envelope_id.as_deref().unwrap_or("-"),
        o.lease_id.as_deref().unwrap_or("-"),
        o.delegatee.as_deref().unwrap_or("-"),
        o.representation_digest.as_deref().unwrap_or("-"),
    );
    render_verification(o.valid, &detail, o.error.as_deref(), color)
}

pub fn render_lease_revoke(r: &RevocationRegistry, color: bool) -> String {
    format!(
        "  {}  epoch {}\n  revoked     {} lease{}\n  lineage     {} mapping{}\n",
        paint(color, style::BOLD, "REVOCATION REGISTRY"),
        r.current_epoch,
        r.revoked_lease_ids.len(),
        plural(r.revoked_lease_ids.len()),
        r.parent_map.len(),
        plural(r.parent_map.len())
    )
}

// ── shared ──────────────────────────────────────────────────────────

fn verdict_line(verdict: &Verdict, color: bool) -> String {
    format!("  {}\n", verdict_word(verdict, color))
}

fn verdict_word(verdict: &Verdict, color: bool) -> String {
    let (word, code) = match verdict {
        Verdict::Allow => ("ALLOW", style::GREEN),
        Verdict::Flag { .. } => ("FLAG", style::YELLOW),
        Verdict::Deny { .. } => ("DENY", style::RED),
    };
    paint(color, &format!("{};{}", style::BOLD, code), word)
}

fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}
