//! Row-level E2 replay of `sigil_token_trajectory` (64 rows) from
//! `crates/sigil-tokenizer/tests/fixtures/blood-sigil-token-trajectory.jsonl`.

use std::fs;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha384};

const VIOL_TRUST_ESCALATION: u8 = 1;
const VIOL_TAINT_DECAY: u8 = 2;
const VIOL_CEILING_RAISE: u8 = 4;
const VIOL_STAGE_REGRESSION: u8 = 8;
const VIOL_SPAN_EXPANDED: u8 = 16;

fn verify_sha384(suite: &str) -> String {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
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

fn eval_transition(
    stage_reg: bool,
    trust_up: bool,
    taint_down: bool,
    ceiling_up: bool,
    span_exp: bool,
    diverged: bool,
) -> (u8, bool, u8) {
    let mut mask = 0u8;
    if trust_up {
        mask |= VIOL_TRUST_ESCALATION;
    }
    if taint_down {
        mask |= VIOL_TAINT_DECAY;
    }
    if ceiling_up {
        mask |= VIOL_CEILING_RAISE;
    }
    if stage_reg {
        mask |= VIOL_STAGE_REGRESSION;
    }
    if span_exp {
        mask |= VIOL_SPAN_EXPANDED;
    }
    let ceil = if diverged { 1 } else { 3 };
    (mask, mask == 0, ceil)
}

#[test]
fn blood_replay_token_trajectory_all_64_rows() {
    let text = verify_sha384("sigil_token_trajectory");
    let mut replayed = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).expect("parse row");
        let (mask, valid, ceil) = eval_transition(
            row["stage_reg"].as_bool().expect("stage_reg"),
            row["trust_up"].as_bool().expect("trust_up"),
            row["taint_down"].as_bool().expect("taint_down"),
            row["ceiling_up"].as_bool().expect("ceiling_up"),
            row["span_exp"].as_bool().expect("span_exp"),
            row["diverged"].as_bool().expect("diverged"),
        );
        assert_eq!(
            mask,
            row["violation_mask"].as_u64().expect("violation_mask") as u8,
            "mask mismatch on {row}"
        );
        assert_eq!(
            valid,
            row["valid"].as_bool().expect("valid"),
            "valid mismatch on {row}"
        );
        assert_eq!(
            ceil,
            row["suggested_ceiling"]
                .as_u64()
                .expect("suggested_ceiling") as u8,
            "ceiling mismatch on {row}"
        );
        replayed += 1;
    }
    assert_eq!(replayed, 64);
}
