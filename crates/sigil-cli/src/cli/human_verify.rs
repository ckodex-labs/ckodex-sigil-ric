//! Human renderers for verification outcomes and `--explain` diagnostics.

use crate::cli::commands::{
    AttestationVerificationOutcome, CheckStatus, EnvelopeVerificationOutcome,
    LeaseVerificationOutcome, ReceiptVerificationOutcome, VerificationCheck, VerificationReason,
};
use crate::cli::output::{paint, style};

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

pub fn render_lease_verification(
    o: &LeaseVerificationOutcome,
    explain: bool,
    color: bool,
) -> String {
    let detail = format!(
        "  lease id    {}\n  delegatee   {}\n  depth       {}\n  ceiling     {}\n",
        o.lease_id.as_deref().unwrap_or("-"),
        o.delegatee.as_deref().unwrap_or("-"),
        o.depth
            .map(|d| d.to_string())
            .unwrap_or_else(|| "-".to_string()),
        o.authority_ceiling.as_deref().unwrap_or("-"),
    );
    let mut out = render_verification(o.valid, &detail, o.error.as_deref(), color);
    if explain {
        out.push_str(&render_verification_explain(
            &o.checks, &o.reasons, None, color,
        ));
    }
    out
}

pub fn render_envelope_verification(
    o: &EnvelopeVerificationOutcome,
    explain: bool,
    color: bool,
) -> String {
    let detail = format!(
        "  envelope id {}\n  lease id    {}\n  delegatee   {}\n  rep digest  {}\n",
        o.envelope_id.as_deref().unwrap_or("-"),
        o.lease_id.as_deref().unwrap_or("-"),
        o.delegatee.as_deref().unwrap_or("-"),
        o.representation_digest.as_deref().unwrap_or("-"),
    );
    let mut out = render_verification(o.valid, &detail, o.error.as_deref(), color);
    if explain {
        out.push_str(&render_verification_explain(
            &o.checks, &o.reasons, None, color,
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

const REMEDIATION_TABLE: &[(&str, &str)] = &[
    (
        "unsigned_receipt",
        "Sign the receipt with `--signing-key <key.pem>` when generating it.",
    ),
    (
        "unsupported_algorithm",
        "Re-sign using the mandated `ecdsa-p384-sha384` algorithm.",
    ),
    (
        "invalid_key",
        "Pass a valid ECDSA P-384 public key (194-hex SEC1 point or SPKI PEM), or use `--key-file <path>` for a key on disk.",
    ),
    (
        "invalid_signature_encoding",
        "Ensure `receipt.signature.signature` is 192 hex characters (96 raw r||s bytes).",
    ),
    (
        "invalid_receipt_version",
        "Regenerate the receipt under a supported schema version (v2 without consumed block, or v4).",
    ),
    (
        "key_id_mismatch",
        "Supply the public key matching the receipt signature's `key_id` (check key rotation or `--key-file`).",
    ),
    (
        "unexpected_payload_type",
        "Provide an in-toto DSSE envelope with `payloadType` set to `application/vnd.in-toto+json`.",
    ),
    (
        "missing_signature",
        "Sign the attestation with `sigil-cli attest --receipt <receipt.json> --signing-key <key.pem>`.",
    ),
    (
        "invalid_payload",
        "Ensure the DSSE `payload` field is valid standard base64 encoding.",
    ),
    (
        "signature_invalid",
        "Verify against the original unmodified artifact/envelope and the matching signer public key.",
    ),
    (
        "missing_key",
        "Pass a verification key via `--key`, `--key-file`, or `--hop-key`.",
    ),
    (
        "broken_chain",
        "Provide a continuous delegation chain from root (depth 0) to leaf with matching parent_lease_id and principal.",
    ),
    (
        "expired_lease",
        "Re-issue the lease with a valid `--validity` window or verify against an earlier `--now` timestamp.",
    ),
    (
        "revoked_lease",
        "Re-issue a fresh lease under the current revocation epoch; revoked leases cannot be reinstated.",
    ),
    (
        "authority_escalation",
        "Attenuate child capabilities and authority ceiling so they remain within the parent lease.",
    ),
    (
        "depth_exceeded",
        "Increase `--max-depth` on the root lease or shorten the delegation chain.",
    ),
    (
        "delegated_lease_requires_chain",
        "Pass `--chain <chain.json>` with the full ancestor chain from root to this delegated lease.",
    ),
    (
        "representation_mismatch",
        "Ensure envelope payload, receipt canonical digest, and lease representation digest all match.",
    ),
    (
        "replay_or_window_error",
        "Supply a fresh envelope nonce, matching audience, and valid not_before/expires_at window.",
    ),
    (
        "delegation_error",
        "Inspect the failed check detail and verify lease/envelope fields and signing versions.",
    ),
];

fn remediation_for_code(code: &str) -> &'static str {
    REMEDIATION_TABLE
        .iter()
        .find_map(|(k, msg)| (*k == code).then_some(*msg))
        .unwrap_or("Inspect the failed check detail and re-verify with matching key and artifact.")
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
