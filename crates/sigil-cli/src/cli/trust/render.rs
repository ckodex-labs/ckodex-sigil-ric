use super::args::{
    SessionReceiptVerificationOutcome, TrustInspectOutcome, TrustSignOutcome, TrustSnapshotOutcome,
    TrustVerifyOutcome,
};

pub fn render_trust_snapshot(o: &TrustSnapshotOutcome) -> String {
    format!(
        "  TRUST SNAPSHOT  {}\n  version     {}\n  keys        {}\n  path        {}\n",
        o.snapshot_id, o.version, o.keys_count, o.path
    )
}

pub fn render_trust_sign(o: &TrustSignOutcome) -> String {
    format!(
        "  TRUST SIGN  {}\n  version     {}\n  signatures  {} ({})\n  out         {}\n",
        o.snapshot_id,
        o.version,
        o.signatures_count,
        o.signer_key_ids.join(", "),
        o.out_path
    )
}

pub fn render_trust_inspect(o: &TrustInspectOutcome) -> String {
    format!(
        "  TRUST INSPECT  {} ({})\n  snapshot    {} v{}\n  keys        {}\n  signatures  {}\n",
        o.snapshot.snapshot_id,
        o.kind,
        o.snapshot.snapshot_id,
        o.snapshot.version,
        o.snapshot.keys.len(),
        o.signature_key_ids.len()
    )
}

pub fn render_trust_verify(o: &TrustVerifyOutcome) -> String {
    let status = if o.valid { "VALID" } else { "INVALID" };
    let mut out = format!(
        "  TRUST VERIFY  {status}\n  snapshot    {} v{}\n  threshold   {} (sigs {})\n  freshness   {}\n",
        o.snapshot_id.as_deref().unwrap_or("-"),
        o.version.map_or_else(|| "-".into(), |v| v.to_string()),
        o.threshold,
        o.signatures_count,
        o.freshness.unwrap_or("-")
    );
    if let Some(err) = o.error.as_deref() {
        out.push_str(&format!("  error       {err}\n"));
    }
    out
}

pub fn render_session_receipt_verification(o: &SessionReceiptVerificationOutcome) -> String {
    render_session_receipt_verification_explained(o, false)
}

pub fn render_session_receipt_verification_explained(
    o: &SessionReceiptVerificationOutcome,
    explain: bool,
) -> String {
    let mut out = format!(
        "  SESSION RECEIPT  {}\n  snapshot    {} v{}\n  key id      {}\n  signature   {}\n  artifact    {}\n  freshness   {}\n",
        o.disposition.to_uppercase(),
        o.trust_snapshot_id,
        o.trust_snapshot_version,
        o.key_id,
        o.signature_valid,
        o.artifact_matches,
        o.freshness
    );
    for r in &o.reasons {
        out.push_str(&format!("  reason      {}: {}\n", r.code, r.detail));
    }
    if explain {
        append_explained_checks(&mut out, o);
    }
    out
}

fn append_explained_checks(out: &mut String, o: &SessionReceiptVerificationOutcome) {
    let rev = o
        .revocation
        .map(|s| format!("{s:?}").to_lowercase())
        .unwrap_or_else(|| "unknown".to_string());
    out.push_str(&format!(
        "  checks\n    - signature: {}\n    - artifact: {}\n    - bindings: {}\n    - revocation: {}\n    - freshness: {}\n",
        pass_fail(o.signature_valid),
        pass_fail(o.artifact_matches),
        if o.binding_mismatches.is_empty() {
            "pass".to_string()
        } else {
            format!("fail ({})", o.binding_mismatches.join(", "))
        },
        rev,
        o.freshness
    ));
    if !o.valid {
        out.push_str(
            "  hint        Re-check the trust snapshot (--trust-snapshot / --trust-root), retained artifact bytes, and expected --tenant/--session/--turn/--attempt bindings.\n",
        );
    }
}

fn pass_fail(ok: bool) -> &'static str {
    if ok { "pass" } else { "fail" }
}
