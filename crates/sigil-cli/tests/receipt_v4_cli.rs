//! RIC-MM-001 WP5 at the CLI surface: `verify-receipt` picks the signing
//! message by receipt version, so receipts the binary signed before v4 still
//! verify, and a v4 media receipt fails once its consumed block is changed.

use std::path::{Path, PathBuf};
use std::process::Command;

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/receipts")
        .join(name)
}

fn sigil() -> Command {
    Command::new(env!("CARGO_BIN_EXE_sigil-cli"))
}

fn verify(receipt: &Path) -> serde_json::Value {
    verify_with(receipt, "signer.pub.hex")
}

fn verify_with(receipt: &Path, key: &str) -> serde_json::Value {
    let out = sigil()
        .args(["--format", "json", "verify-receipt", "--receipt"])
        .arg(receipt)
        .arg("--key-file")
        .arg(fixture(key))
        .output()
        .expect("spawn sigil-cli");
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("json");
    json["result"].clone()
}

/// The public key that signed a fixture (tests/fixtures/receipts/README.md).
fn signer_of(fixture_name: &str) -> &'static str {
    if fixture_name.starts_with("v2_") {
        "v2_signer.pub.hex"
    } else {
        "signer.pub.hex"
    }
}

#[test]
fn cv_ric_034_receipts_signed_before_and_after_v4_verify() {
    for name in [
        "v2_tokenize.json",
        "v4_tokenize.json",
        "v4_perceive_qwen.json",
    ] {
        let outcome = verify_with(&fixture(name), signer_of(name));
        assert_eq!(outcome["valid"], true, "{name}: {outcome}");
    }
}

#[test]
fn cv_ric_035_a_changed_consumed_digest_fails_at_the_cli() {
    let mut receipt: serde_json::Value = serde_json::from_str(include_str!(
        "../../../tests/fixtures/receipts/v4_perceive_qwen.json"
    ))
    .expect("fixture");
    // The 80² nearest view's digest in place of the 644² bicubic one.
    receipt["consumed"]["digest"] = serde_json::Value::String("06801a38".repeat(12));
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("tampered.json");
    std::fs::write(&path, receipt.to_string()).expect("write");
    let outcome = verify(&path);
    assert_eq!(outcome["valid"], false);
    assert!(
        outcome["error"]
            .as_str()
            .expect("error")
            .contains("does not match"),
        "{outcome}"
    );
}

#[test]
fn a_media_receipt_attests_under_the_v4_predicate_and_verifies() {
    let dir = tempfile::tempdir().expect("tempdir");
    let key = dir.path().join("attest.key.pem");
    let public = dir.path().join("attest.pub.pem");
    let keygen = sigil()
        .args(["--format", "json", "keygen", "--out-private"])
        .arg(&key)
        .arg("--out-public")
        .arg(&public)
        .output()
        .expect("keygen");
    assert!(keygen.status.success());
    let attest = sigil()
        .args(["--format", "json", "attest", "--receipt"])
        .arg(fixture("v4_perceive_qwen.json"))
        .arg("--signing-key")
        .arg(&key)
        .arg("--receipt-key-file")
        .arg(fixture("signer.pub.hex"))
        .output()
        .expect("attest");
    assert!(
        attest.status.success(),
        "{}",
        String::from_utf8_lossy(&attest.stderr)
    );
    let envelope = dir.path().join("envelope.json");
    std::fs::write(&envelope, &attest.stdout).expect("write envelope");
    let verify = sigil()
        .args(["--format", "json", "verify-attestation", "--attestation"])
        .arg(&envelope)
        .arg("--key-file")
        .arg(&public)
        .output()
        .expect("verify-attestation");
    let outcome: serde_json::Value = serde_json::from_slice(&verify.stdout).expect("json");
    assert_eq!(outcome["result"]["valid"], true, "{outcome}");

    // Passing a readable file path to --key must fail closed (never probe disk).
    let path_as_inline = sigil()
        .args(["--format", "json", "verify-receipt", "--receipt"])
        .arg(fixture("v4_perceive_qwen.json"))
        .arg("--key")
        .arg(fixture("signer.pub.hex"))
        .output()
        .expect("verify with file path passed to --key");
    let rejected: serde_json::Value = serde_json::from_slice(&path_as_inline.stdout).expect("json");
    assert_eq!(rejected["result"]["valid"], false, "{rejected}");
}

#[test]
fn inline_receipt_key_is_never_shadowed_by_cwd_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let priv_k = dir.path().join("attest.key.pem");
    let pub_k = dir.path().join("attest.pub.pem");
    let kg = sigil()
        .args(["--format", "json", "keygen", "--out-private"])
        .arg(&priv_k)
        .arg("--out-public")
        .arg(&pub_k)
        .output()
        .expect("keygen");
    assert!(kg.status.success());

    let receipt_pub_hex = std::fs::read_to_string(fixture("signer.pub.hex"))
        .expect("read fixture key")
        .trim()
        .to_string();
    // Create a file in CWD with the exact inline hex name holding the WRONG key.
    std::fs::write(dir.path().join(&receipt_pub_hex), "00".repeat(97)).expect("decoy file");

    let attest = sigil()
        .current_dir(dir.path())
        .args(["--format", "json", "attest", "--receipt"])
        .arg(fixture("v4_perceive_qwen.json"))
        .arg("--signing-key")
        .arg(&priv_k)
        .arg("--receipt-key")
        .arg(&receipt_pub_hex)
        .output()
        .expect("attest with inline key");
    assert!(
        attest.status.success(),
        "inline --receipt-key must ignore decoy file: {}",
        String::from_utf8_lossy(&attest.stderr)
    );

    // Passing bare filename to --receipt-key must fail (never read from disk).
    std::fs::copy(fixture("signer.pub.hex"), dir.path().join("signer.pub.hex")).expect("copy");
    let file_as_inline = sigil()
        .current_dir(dir.path())
        .args(["--format", "json", "attest", "--receipt"])
        .arg(fixture("v4_perceive_qwen.json"))
        .arg("--signing-key")
        .arg(&priv_k)
        .arg("--receipt-key")
        .arg("signer.pub.hex")
        .output()
        .expect("attest with file path passed as inline key");
    assert!(!file_as_inline.status.success());
}

#[test]
fn keygen_rejects_bare_vs_relative_collision_and_keeps_atomic_pair() {
    let dir = tempfile::tempdir().expect("tempdir");
    let err_same = sigil()
        .current_dir(dir.path())
        .args(["keygen", "--out-private", "k.pem", "--out-public"])
        .arg(dir.path().join("k.pem"))
        .output()
        .expect("keygen bare vs abs");
    assert!(!err_same.status.success());
    assert!(!dir.path().join("k.pem").exists());

    let existing_priv = dir.path().join("priv.pem");
    std::fs::write(&existing_priv, "PRIOR_PRIVATE_KEY").expect("seed prior");
    let pub_dir = dir.path().join("pub_is_dir");
    std::fs::create_dir(&pub_dir).expect("mkdir");
    let err_dir = sigil()
        .args(["keygen", "--out-private"])
        .arg(&existing_priv)
        .arg("--out-public")
        .arg(&pub_dir)
        .output()
        .expect("keygen pub dir");
    assert!(!err_dir.status.success());
    assert_eq!(
        std::fs::read_to_string(&existing_priv).expect("prior preserved"),
        "PRIOR_PRIVATE_KEY"
    );
}

#[cfg(unix)]
#[test]
fn keygen_recover_only_cli_handles_clean_and_malformed_journal_without_rotation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let priv_path = dir.path().join("priv.pem");
    let pub_path = dir.path().join("pub.pem");
    let clean = sigil()
        .args(["--format", "json", "keygen", "--out-private"])
        .arg(&priv_path)
        .arg("--out-public")
        .arg(&pub_path)
        .arg("--recover-only")
        .output()
        .expect("recover-only clean");
    assert!(
        clean.status.success(),
        "{:?}",
        String::from_utf8_lossy(&clean.stderr)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&clean.stdout).expect("json");
    assert_eq!(parsed["result"]["recovered"], false);
    assert!(!priv_path.exists() && !pub_path.exists());

    std::fs::write(&priv_path, "PRIOR_PRIV").expect("seed priv");
    std::fs::write(&pub_path, "PRIOR_PUB").expect("seed pub");
    std::fs::create_dir_all(dir.path().join(".sigil-tx")).ok();
    std::fs::write(dir.path().join(".sigil-tx/journal.json"), "{bad").expect("seed bad journal");
    let blocked = sigil()
        .args(["keygen", "--out-private"])
        .arg(&priv_path)
        .arg("--out-public")
        .arg(&pub_path)
        .arg("--recover-only")
        .output()
        .expect("recover-only blocked on malformed journal");
    assert!(!blocked.status.success());
    assert_eq!(std::fs::read_to_string(&priv_path).unwrap(), "PRIOR_PRIV");
    assert_eq!(std::fs::read_to_string(&pub_path).unwrap(), "PRIOR_PUB");
}
