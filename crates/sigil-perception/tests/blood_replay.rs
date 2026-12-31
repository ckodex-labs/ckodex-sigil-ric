//! Row-level E2 replay of `sigil_vlm` (32 rows) from
//! `crates/sigil-tokenizer/tests/fixtures/blood-sigil-vlm-grid.jsonl`.

use std::fs;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha384};
const MAX_IMAGE_PLACEHOLDERS: u64 = 1_048_576;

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

fn pick_grid(
    merge_nonzero: bool,
    cells_nonzero: bool,
    divisible: bool,
    no_overflow: bool,
    within_cap: bool,
) -> (u64, [u64; 3]) {
    if !merge_nonzero {
        return (0, [1, 4, 4]);
    }
    if !cells_nonzero {
        return (2, [0, 4, 4]);
    }
    if !no_overflow {
        return (2, [u64::MAX, 2, 2]);
    }
    if !divisible {
        return (2, [1, 3, 3]);
    }
    if !within_cap {
        return (1, [1, 1025, 1024]);
    }
    (2, [1, 4, 4])
}

fn eval_rust_placeholders(merge_size: u64, grid: [u64; 3]) -> Option<u64> {
    let merge = merge_size.checked_mul(merge_size).filter(|&m| m > 0)?;
    let cells = grid.iter().try_fold(1u64, |acc, &d| acc.checked_mul(d))?;
    if cells == 0 || !cells.is_multiple_of(merge) {
        return None;
    }
    let count = cells / merge;
    (count <= MAX_IMAGE_PLACEHOLDERS).then_some(count)
}

#[cfg(feature = "blood-backend")]
fn check_blood_vlm(merge: u64, grid: [u64; 3], want_ok: bool, row: &Value) {
    use sigil_perception::blood_backend::{
        BloodGridThw, BloodQwen2VlIds, image_stream, placeholders,
    };
    let bg = BloodGridThw {
        t: grid[0],
        h: grid[1],
        w: grid[2],
    };
    assert_eq!(
        placeholders(merge, bg).is_ok(),
        want_ok,
        "blood grid mismatch on {row}"
    );
    if want_ok {
        let cfg = BloodQwen2VlIds {
            vision_start: 151652,
            image_pad: 151655,
            vision_end: 151653,
            patch_size: 14,
            merge_size: merge,
        };
        let ids = image_stream(&cfg, bg).expect("stream");
        assert_eq!(ids.len(), 6);
        assert_eq!((ids[0], ids[5]), (151652, 151653));
    }
}

#[test]
fn blood_replay_vlm_all_32_rows() {
    let text = verify_sha384("sigil_vlm");
    let mut replayed = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).expect("parse row");
        let (merge, grid) = pick_grid(
            row["merge_nonzero"].as_bool().expect("merge_nonzero"),
            row["cells_nonzero"].as_bool().expect("cells_nonzero"),
            row["divisible"].as_bool().expect("divisible"),
            row["no_overflow"].as_bool().expect("no_overflow"),
            row["within_cap"].as_bool().expect("within_cap"),
        );
        let want_ok = row["accepted"].as_bool().expect("accepted");
        let want_framed = row["framed"].as_bool().expect("framed");

        let rust_res = eval_rust_placeholders(merge, grid);
        assert_eq!(rust_res.is_some(), want_ok, "rust grid mismatch on {row}");
        if let Some(count) = rust_res {
            assert!(want_framed);
            assert_eq!(count, 4);
        } else {
            assert!(!want_framed);
        }

        #[cfg(feature = "blood-backend")]
        check_blood_vlm(merge, grid, want_ok, &row);
        replayed += 1;
    }
    assert_eq!(replayed, 32);
}
