//! Differential E2 replay of the SHA-384-pinned `sigil_tiktoken` formal
//! verification vectors exported by `ckodex-blood-verify`.
//!
//! Fixture source: `tests/fixtures/blood-sigil-tiktoken-abi.jsonl`
//! Manifest pin:   `tests/fixtures/blood-manifest.sha384.json`

use std::fs;
use std::path::Path;

use serde_json::Value;
use sha2::{Digest, Sha384};
use sigil_tokenizer::{ZigTokenizer, ZigTokenizerError};

fn hex_sha384(bytes: &[u8]) -> String {
    let digest = Sha384::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn verify_fixture_manifest() -> String {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let manifest_raw =
        fs::read_to_string(fixtures.join("blood-manifest.sha384.json")).expect("read manifest");
    let manifest: Value = serde_json::from_str(&manifest_raw).expect("parse manifest");
    assert_eq!(manifest["schema_version"].as_u64(), Some(1));
    assert_eq!(manifest["hash_alg"].as_str(), Some("sha384"));
    assert_eq!(manifest["toolchain"].as_str(), Some("0.0.27"));

    let entry = manifest["suites"]
        .as_array()
        .expect("suites array")
        .iter()
        .find(|s| s["suite"].as_str() == Some("sigil_tiktoken"))
        .expect("sigil_tiktoken suite entry");
    let expected_sha = entry["sha384"].as_str().expect("sha384 field");
    let expected_rows = entry["rows"].as_u64().expect("rows field") as usize;

    let body = fs::read(fixtures.join("blood-sigil-tiktoken-abi.jsonl")).expect("read fixture");
    assert_eq!(hex_sha384(&body), expected_sha, "fixture SHA-384 mismatch");

    let text = String::from_utf8(body).expect("utf8 fixture");
    let line_count = text.lines().filter(|l| !l.trim().is_empty()).count();
    assert_eq!(line_count, expected_rows, "fixture row count mismatch");
    text
}

fn expected_outcome(label: &str) -> Result<(), ZigTokenizerError> {
    match label {
        "Ok" => Ok(()),
        "UnknownEncoding" => Err(ZigTokenizerError::UnknownEncoding),
        "InvalidUtf8" => Err(ZigTokenizerError::InvalidUtf8),
        "TokenNotFound" => Err(ZigTokenizerError::TokenNotFound),
        "AllocFailed" => Err(ZigTokenizerError::AllocFailed),
        "InvalidInput" => Err(ZigTokenizerError::InvalidInput),
        other => panic!("unexpected outcome label: {other}"),
    }
}

#[cfg(feature = "blood-backend")]
#[allow(
    unsafe_code,
    reason = "integration test directly exercises the Blood C ABI vectors; every unsafe block documents its invariant"
)]
mod raw_abi {
    use super::ZigTokenizerError;
    use sigil_tokenizer::ZigTokenSpan;

    unsafe extern "C" {
        fn blood_tiktoken_open(name_ptr: *const u8, name_len: usize, out_handle: *mut u64) -> i32;
        fn blood_tiktoken_close(handle: u64);
        fn blood_tiktoken_encode_ordinary(
            handle: u64,
            text_ptr: *const u8,
            text_len: usize,
            out_buf: *mut u64,
            out_len: *mut u64,
        ) -> i32;
        fn blood_tiktoken_encode_piece(
            handle: u64,
            text_ptr: *const u8,
            text_len: usize,
            out_buf: *mut u64,
            out_len: *mut u64,
        ) -> i32;
        fn blood_tiktoken_free_tokens(buf: u64);
        fn blood_tiktoken_encode_single_token(
            handle: u64,
            text_ptr: *const u8,
            text_len: usize,
            out_id: *mut u32,
        ) -> i32;
        fn blood_tiktoken_decode_bytes(
            handle: u64,
            ids_ptr: *const u32,
            ids_len: usize,
            out_buf: *mut u64,
            out_len: *mut u64,
        ) -> i32;
        fn blood_tiktoken_free_bytes(buf: u64);
        fn blood_tiktoken_special_token_id(
            handle: u64,
            name_ptr: *const u8,
            name_len: usize,
            out_id: *mut u32,
        ) -> i32;
        fn blood_tiktoken_rt_last_trap_code() -> i32;
    }

    const _: () = assert!(std::mem::size_of::<ZigTokenSpan>() == 24);

    fn map_rc(rc: i32) -> Result<(), ZigTokenizerError> {
        if rc == 0 {
            // SAFETY: queries this thread's trap code right after a Blood `@export` call.
            if unsafe { blood_tiktoken_rt_last_trap_code() } != 0 {
                return Err(ZigTokenizerError::InvalidInput);
            }
            return Ok(());
        }
        Err(match rc {
            1 => ZigTokenizerError::UnknownEncoding,
            2 => ZigTokenizerError::InvalidUtf8,
            3 => ZigTokenizerError::TokenNotFound,
            4 => ZigTokenizerError::AllocFailed,
            _ => ZigTokenizerError::InvalidInput,
        })
    }

    fn open_live() -> u64 {
        let enc = b"cl100k_base";
        let mut handle = 0u64;
        // SAFETY: valid slice and live out-pointer.
        let rc = unsafe { blood_tiktoken_open(enc.as_ptr(), enc.len(), &mut handle) };
        assert_eq!(map_rc(rc), Ok(()));
        assert_ne!(handle, 0);
        handle
    }

    fn replay_buf_op(
        is_piece: bool,
        handle: u64,
        ptr: *const u8,
        len: usize,
    ) -> Result<(), ZigTokenizerError> {
        let (mut buf, mut out_len) = (0u64, 0u64);
        // SAFETY: live out-pointers; invalid handle/slice inputs intentionally exercise ABI checks.
        let rc = unsafe {
            if is_piece {
                blood_tiktoken_encode_piece(handle, ptr, len, &mut buf, &mut out_len)
            } else {
                blood_tiktoken_encode_ordinary(handle, ptr, len, &mut buf, &mut out_len)
            }
        };
        let res = map_rc(rc);
        if buf != 0 {
            // SAFETY: frees the handle returned by this call exactly once.
            unsafe { blood_tiktoken_free_tokens(buf) };
        }
        res
    }

    fn replay_decode(
        handle: u64,
        slice_valid: bool,
        input_ok: bool,
    ) -> Result<(), ZigTokenizerError> {
        let bad_id = [u32::MAX];
        let good_id = [15339u32]; // "hello" in cl100k_base
        let (ptr, len) = if !slice_valid {
            (std::ptr::null(), 1)
        } else if input_ok {
            (good_id.as_ptr(), good_id.len())
        } else {
            (bad_id.as_ptr(), bad_id.len())
        };
        let (mut buf, mut out_len) = (0u64, 0u64);
        // SAFETY: live out-pointers; invalid inputs intentionally exercise ABI checks.
        let rc = unsafe { blood_tiktoken_decode_bytes(handle, ptr, len, &mut buf, &mut out_len) };
        let res = map_rc(rc);
        if buf != 0 {
            // SAFETY: frees the handle returned by this call exactly once.
            unsafe { blood_tiktoken_free_bytes(buf) };
        }
        res
    }

    fn pick_slice(
        slice_valid: bool,
        input_ok: bool,
        good: &[u8],
        bad: &[u8],
    ) -> (*const u8, usize) {
        if !slice_valid {
            (std::ptr::null(), 1)
        } else if input_ok {
            (good.as_ptr(), good.len())
        } else {
            (bad.as_ptr(), bad.len())
        }
    }

    pub fn replay_row(
        op: &str,
        live: bool,
        slice_valid: bool,
        input_ok: bool,
    ) -> Result<(), ZigTokenizerError> {
        let handle = if live { open_live() } else { 0 };
        let res = match op {
            "Open" => {
                let (ptr, len) = pick_slice(slice_valid, input_ok, b"cl100k_base", b"unknown_enc");
                let mut h = 0u64;
                // SAFETY: live out-pointer; invalid inputs intentionally exercise ABI checks.
                let rc = unsafe { blood_tiktoken_open(ptr, len, &mut h) };
                if h != 0 {
                    // SAFETY: frees the opened handle once.
                    unsafe { blood_tiktoken_close(h) };
                }
                map_rc(rc)
            }
            "EncodeOrdinary" | "EncodePiece" => {
                let (ptr, len) = pick_slice(slice_valid, input_ok, b"hello", b"\xff");
                replay_buf_op(op == "EncodePiece", handle, ptr, len)
            }
            "EncodeSingleToken" => {
                let (ptr, len) =
                    pick_slice(slice_valid, input_ok, b"hello", b"__not_a_single_tok__");
                let mut id = 0u32;
                // SAFETY: live out-pointer; invalid inputs intentionally exercise ABI checks.
                map_rc(unsafe { blood_tiktoken_encode_single_token(handle, ptr, len, &mut id) })
            }
            "DecodeBytes" => replay_decode(handle, slice_valid, input_ok),
            "SpecialTokenId" => {
                let (ptr, len) = pick_slice(
                    slice_valid,
                    input_ok,
                    b"<|endoftext|>",
                    b"<|missing_special|>",
                );
                let mut id = 0u32;
                // SAFETY: live out-pointer; invalid inputs intentionally exercise ABI checks.
                map_rc(unsafe { blood_tiktoken_special_token_id(handle, ptr, len, &mut id) })
            }
            other => panic!("unexpected op: {other}"),
        };
        if handle != 0 {
            // SAFETY: frees the handle created by `open_live` once.
            unsafe { blood_tiktoken_close(handle) };
        }
        res
    }
}

#[test]
fn blood_conformance_all_synced_suite_digests() {
    let fixtures = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let manifest_raw =
        fs::read_to_string(fixtures.join("blood-manifest.sha384.json")).expect("read manifest");
    let manifest: Value = serde_json::from_str(&manifest_raw).expect("parse manifest");
    let suites = manifest["suites"].as_array().expect("suites array");
    assert_eq!(suites.len(), 5, "expected 5 synced sigil suites");
    for entry in suites {
        let name = entry["suite"].as_str().expect("suite name");
        let file = entry["file"].as_str().expect("file name");
        let expected_sha = entry["sha384"].as_str().expect("sha384");
        let expected_rows = entry["rows"].as_u64().expect("rows") as usize;
        let body = fs::read(fixtures.join(format!("blood-{file}"))).expect("read fixture");
        assert_eq!(hex_sha384(&body), expected_sha, "{name} SHA-384 mismatch");
        let text = String::from_utf8(body).expect("utf8 fixture");
        let rows = text.lines().filter(|l| !l.trim().is_empty()).count();
        assert_eq!(rows, expected_rows, "{name} row count mismatch");
    }
}

#[test]
fn blood_conformance_manifest_and_safe_api_replay() {
    let text = verify_fixture_manifest();
    let tok = ZigTokenizer::open("cl100k_base").expect("open cl100k_base");
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).expect("parse row");
        let want = expected_outcome(row["outcome"].as_str().expect("outcome"));
        let live = row["handle"].as_str() == Some("Live");
        let slice_valid = row["slice_valid"].as_bool().expect("slice_valid");
        let input_ok = row["input_ok"].as_bool().expect("input_ok");
        let op = row["op"].as_str().expect("op");

        if live && slice_valid {
            let got = match op {
                "Open" if input_ok => ZigTokenizer::open("cl100k_base").map(|_| ()),
                "Open" => ZigTokenizer::open("unknown_enc").map(|_| ()),
                "EncodeSingleToken" if input_ok => tok.encode_single_token("hello").map(|_| ()),
                "EncodeSingleToken" => tok.encode_single_token("__not_a_single_tok__").map(|_| ()),
                "DecodeBytes" if input_ok => tok.decode_bytes(&[15339]).map(|_| ()),
                "DecodeBytes" => tok.decode_bytes(&[u32::MAX]).map(|_| ()),
                "SpecialTokenId" if input_ok => tok
                    .special_token_id("<|endoftext|>")
                    .and_then(|o| o.ok_or(ZigTokenizerError::TokenNotFound))
                    .map(|_| ()),
                "SpecialTokenId" => tok
                    .special_token_id("<|missing_special|>")
                    .and_then(|o| o.ok_or(ZigTokenizerError::TokenNotFound))
                    .map(|_| ()),
                _ => continue,
            };
            assert_eq!(got, want, "safe API mismatch on row: {line}");
        }
    }
}

#[cfg(feature = "blood-backend")]
#[test]
fn blood_conformance_raw_c_abi_all_48_rows() {
    let text = verify_fixture_manifest();
    let mut replayed = 0usize;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let row: Value = serde_json::from_str(line).expect("parse row");
        let want = expected_outcome(row["outcome"].as_str().expect("outcome"));
        let got = raw_abi::replay_row(
            row["op"].as_str().expect("op"),
            row["handle"].as_str() == Some("Live"),
            row["slice_valid"].as_bool().expect("slice_valid"),
            row["input_ok"].as_bool().expect("input_ok"),
        );
        assert_eq!(got, want, "raw Blood ABI mismatch on row: {line}");
        replayed += 1;
    }
    assert_eq!(replayed, 48);
}
