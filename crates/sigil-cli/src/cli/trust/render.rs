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
    out
}
