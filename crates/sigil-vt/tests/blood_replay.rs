//! Row-level E2 replay of `sigil_vt` (100 rows) from
//! `crates/sigil-tokenizer/tests/fixtures/blood-sigil-vt-scanner.jsonl`.

use std::fs;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha384};
use sigil_core::terminal::{TerminalSequenceKind, TerminalSequenceScanner};
use sigil_vt::VtScanner;

fn fixtures_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../sigil-tokenizer/tests/fixtures")
}

fn verify_sha384(suite: &str) -> String {
    let dir = fixtures_dir();
    let manifest: Value = serde_json::from_str(
        &fs::read_to_string(dir.join("blood-manifest.sha384.json")).expect("read manifest"),
    )
    .expect("parse manifest");
    let entry = manifest["suites"]
        .as_array()
        .expect("suites")
        .iter()
        .find(|s| s["suite"].as_str() == Some(suite))
        .expect("suite entry");
    let file = entry["file"].as_str().expect("file");
    let want_sha = entry["sha384"].as_str().expect("sha384");
    let want_rows = entry["rows"].as_u64().expect("rows") as usize;

    let body = fs::read(dir.join(format!("blood-{file}"))).expect("read fixture");
    let got_sha: String = Sha384::digest(&body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    assert_eq!(got_sha, want_sha, "{suite} SHA-384 mismatch");

    let text = String::from_utf8(body).expect("utf8");
    assert_eq!(
        text.lines().filter(|l| !l.trim().is_empty()).count(),
        want_rows
    );
    text
}

fn sgr_params(kind: &str) -> &'static [u8] {
    match kind {
        "Plain" => b"1;31",
        "Conceal8" => b"1;08;31",
        "ExtColor256" => b"38;5;8",
        "ExtColorRgb" => b"38;2;8;8;8",
        "ColonSubparam" => b"38:5:8",
        other => panic!("unexpected sgr kind: {other}"),
    }
}

fn terminator_bytes(kind: &str) -> &'static [u8] {
    match kind {
        "Bel" => b"\x07",
        "EscSt" => b"\x1b\\",
        "Utf8St" => b"\xc2\x9c",
        "C1St" => b"\x9c",
        "Unterminated" => b"",
        other => panic!("unexpected term kind: {other}"),
    }
}

fn build_osc8(has_id: bool, has_uri: bool, term: &str) -> (Vec<u8>, Vec<u8>) {
    let mut payload = b"8;".to_vec();
    if has_id {
        payload.extend_from_slice(b"id=tok1");
    }
    payload.push(b';');
    if has_uri {
        payload.extend_from_slice(b"https://example.com");
    }
    let mut osc = b"\x1b]".to_vec();
    osc.extend_from_slice(&payload);
    osc.extend_from_slice(terminator_bytes(term));
    (payload, osc)
}

fn replay_row(scanner: &VtScanner, row: &Value) {
    let sgr = row["sgr"].as_str().expect("sgr");
    let want_conceal = row["is_conceal"].as_bool().expect("is_conceal");
    let want_opens = row["osc8_opens"].as_bool().expect("osc8_opens");
    let want_clamped = row["term_clamped"].as_bool().expect("term_clamped");

    let mut csi = b"\x1b[".to_vec();
    csi.extend_from_slice(sgr_params(sgr));
    csi.push(b'm');
    let got_conceal = scanner.scan(&csi).expect("scan csi").iter().any(
        |s| matches!(&s.kind, TerminalSequenceKind::Csi { command } if command == "sgr_conceal"),
    );
    assert_eq!(got_conceal, want_conceal, "sgr conceal mismatch on {row}");

    let (_osc_payload, osc) = build_osc8(
        row["osc8_has_id"].as_bool().expect("osc8_has_id"),
        row["osc8_has_uri"].as_bool().expect("osc8_has_uri"),
        row["term"].as_str().expect("term"),
    );
    let seqs = scanner.scan(&osc).expect("scan osc");
    let osc_seq = seqs
        .iter()
        .find(|s| matches!(&s.kind, TerminalSequenceKind::Osc { .. }))
        .expect("OSC sequence emitted");
    let TerminalSequenceKind::Osc { command } = &osc_seq.kind else {
        unreachable!();
    };
    assert_eq!(
        command == "hyperlink_start",
        want_opens,
        "osc8 open mismatch on {row}"
    );
    assert_eq!(
        osc_seq.byte_range.end <= osc.len(),
        want_clamped,
        "terminator bound mismatch on {row}"
    );

    #[cfg(feature = "blood-backend")]
    {
        use sigil_vt::blood_backend::{classify_osc, find_terminator, sgr_conceals};
        assert_eq!(sgr_conceals(sgr_params(sgr)), want_conceal);
        assert_eq!(
            classify_osc(&_osc_payload).expect("blood classify_osc") == "hyperlink_start",
            want_opens
        );
        let span = find_terminator(&osc, 2, true).expect("blood find_terminator");
        assert_eq!(span.seq_end <= osc.len() as u64, want_clamped);
    }
}

#[test]
fn blood_replay_vt_all_100_rows() {
    let text = verify_sha384("sigil_vt");
    let scanner = VtScanner::new();
    let mut replayed = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).expect("parse row");
        replay_row(&scanner, &row);
        replayed += 1;
    }
    assert_eq!(replayed, 100);
}
