//! End-to-end binary tests for `sigil-cli trust`, `verify-session-receipt`,
//! `doctor`, and Wave P.2 `bench` environment metadata.

use sigil_core::EcdsaP384Signer;
use sigil_session::{
    ArtifactRole, AttemptOutcome, EvidenceClaim, EvidenceKind, TerminalStatus, TrustTier,
    issue_session_receipt, spki_key_id_for_signer,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use tempfile::TempDir;

fn sigil(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sigil-cli"))
        .args(args)
        .output()
        .expect("spawn sigil-cli")
}

fn ok_result(out: &Output) -> serde_json::Value {
    assert!(
        out.status.success(),
        "expected exit 0, got {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout JSON");
    json["result"].clone()
}

fn fail_result(out: &Output) -> serde_json::Value {
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit 1, got {:?}\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("stdout JSON");
    json["result"].clone()
}

fn keygen_pair(dir: &Path, name: &str) -> (PathBuf, PathBuf, String) {
    let priv_p = dir.join(format!("{name}.pem"));
    let pub_p = dir.join(format!("{name}.pub.pem"));
    let out = sigil(&[
        "keygen",
        "--out-private",
        priv_p.to_str().unwrap(),
        "--out-public",
        pub_p.to_str().unwrap(),
    ]);
    let res = ok_result(&out);
    let key_id = res["key_id"].as_str().expect("key_id").to_string();
    (priv_p, pub_p, key_id)
}

fn write_trust_root(dir: &Path, threshold: usize, roots: &[(&str, &Path)]) -> PathBuf {
    let root_keys: Vec<serde_json::Value> = roots
        .iter()
        .map(|(key_id, pub_path)| {
            let pem = std::fs::read_to_string(pub_path).expect("read root pub pem");
            serde_json::json!({
                "key_id": key_id,
                "algorithm": "ecdsa-p384-sha384",
                "public_key": pem.trim(),
            })
        })
        .collect();
    let policy = serde_json::json!({ "threshold": threshold, "root_keys": root_keys });
    let path = dir.join("trust_root.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&policy).unwrap()).unwrap();
    path
}

fn write_sample_session_receipt(dir: &Path, priv_path: &Path, artifact_bytes: &[u8]) -> PathBuf {
    let pem = std::fs::read_to_string(priv_path).expect("read leaf priv pem");
    let signer = EcdsaP384Signer::from_pkcs8_pem(&pem).expect("parse signer");
    let spki_id = spki_key_id_for_signer(&signer).expect("spki_key_id");
    let outcome = AttemptOutcome {
        tenant_id: "tenant-a".to_string(),
        session_id: "sess-1".to_string(),
        turn_id: "turn-1".to_string(),
        attempt_id: "att-1".to_string(),
        artifact_role: ArtifactRole::Original,
        effective_input_digest: "0".repeat(96),
        model_id: "model-x".to_string(),
        runtime_id: "rt-1".to_string(),
        terminal_status: TerminalStatus::Completed,
        parent: None,
        representation_receipt_digest: None,
        evidence_claims: vec![EvidenceClaim {
            kind: EvidenceKind::GatewayObserved,
            verifier_id: "gw-1".to_string(),
            result_digest: None,
            tier: TrustTier::Affirming,
        }],
    };
    let receipt = issue_session_receipt(
        outcome,
        artifact_bytes,
        1500,
        &signer,
        &spki_id,
        Some("spiffe://sigil/gw".to_string()),
    )
    .expect("issue session receipt");
    let path = dir.join("session_receipt.json");
    std::fs::write(&path, serde_json::to_vec_pretty(&receipt).unwrap()).unwrap();
    path
}

struct TrustFixture {
    dir: tempfile::TempDir,
    r1_priv: PathBuf,
    r2_priv: PathBuf,
    root_policy: PathBuf,
    snap: PathBuf,
    signed_v1: PathBuf,
    leaf_priv: PathBuf,
    leaf_id: String,
}

fn setup_fixture() -> TrustFixture {
    let dir = tempfile::tempdir().unwrap();
    let (r1_priv, r1_pub, r1_id) = keygen_pair(dir.path(), "root1");
    let (r2_priv, r2_pub, r2_id) = keygen_pair(dir.path(), "root2");
    let (leaf_priv, leaf_pub, leaf_id) = keygen_pair(dir.path(), "leaf");
    let root_policy = write_trust_root(dir.path(), 2, &[(&r1_id, &r1_pub), (&r2_id, &r2_pub)]);
    let snap = dir.path().join("snapshot.json");
    init_snapshot(&snap, "snap-prod", "1", "1000", "3600", "5000");
    let added = ok_result(&sigil(&[
        "trust",
        "add-key",
        "--snapshot",
        snap.to_str().unwrap(),
        "--key-file",
        leaf_pub.to_str().unwrap(),
    ]));
    assert_eq!(added["key_id"], leaf_id);
    assert_eq!(added["spki_key_id"].as_str().unwrap().len(), 64);
    let signed_v1 = dir.path().join("signed_v1.json");
    sign_snapshot(&snap, &[&r1_priv, &r2_priv], &signed_v1);
    TrustFixture {
        dir,
        r1_priv,
        r2_priv,
        root_policy,
        snap,
        signed_v1,
        leaf_priv,
        leaf_id,
    }
}

fn init_snapshot(
    out: &Path,
    id: &str,
    version: &str,
    issued_at: &str,
    max_age: &str,
    expires: &str,
) {
    ok_result(&sigil(&[
        "trust",
        "init",
        "--id",
        id,
        "--out",
        out.to_str().unwrap(),
        "--version",
        version,
        "--issued-at",
        issued_at,
        "--max-age",
        max_age,
        "--expires",
        expires,
    ]));
}

fn sign_snapshot(snap: &Path, keys: &[&PathBuf], out: &Path) -> serde_json::Value {
    let mut args = vec![
        "trust".to_string(),
        "sign".to_string(),
        "--snapshot".to_string(),
        snap.display().to_string(),
        "--out".to_string(),
        out.display().to_string(),
    ];
    for k in keys {
        args.push("--signing-key".to_string());
        args.push(k.display().to_string());
    }
    let refs: Vec<&str> = args.iter().map(String::as_str).collect();
    ok_result(&sigil(&refs))
}

#[test]
fn trust_inspect_handles_unsigned_signed_and_malformed_json() {
    let f = setup_fixture();
    let unsigned = ok_result(&sigil(&[
        "trust",
        "inspect",
        "--file",
        f.snap.to_str().unwrap(),
    ]));
    assert_eq!(unsigned["kind"], "trust_snapshot");
    assert_eq!(unsigned["snapshot"]["version"], 1);

    let signed = ok_result(&sigil(&[
        "trust",
        "inspect",
        "--file",
        f.signed_v1.to_str().unwrap(),
    ]));
    assert_eq!(signed["kind"], "signed_trust_snapshot");
    assert_eq!(signed["signature_key_ids"].as_array().unwrap().len(), 2);

    let bad_snap = f.dir.path().join("bad.json");
    std::fs::write(&bad_snap, r#"{"snapshot_id":"s1","unexpected_field":true}"#).unwrap();
    let bad = sigil(&["trust", "inspect", "--file", bad_snap.to_str().unwrap()]);
    assert_eq!(bad.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&bad.stderr);
    assert!(
        stderr.contains("unexpected_field") || stderr.contains("unknown field"),
        "expected serde error details: {stderr}"
    );
}

fn verify_trust_with_hwm(
    signed_file: &Path,
    root_policy: &Path,
    hwm: &Path,
    now_unix: &str,
) -> Output {
    sigil(&[
        "trust",
        "verify",
        "--file",
        signed_file.to_str().unwrap(),
        "--trust-root",
        root_policy.to_str().unwrap(),
        "--hwm-file",
        hwm.to_str().unwrap(),
        "--now-unix",
        now_unix,
    ])
}

#[test]
fn trust_verify_revoke_and_hwm_rollback() {
    let f = setup_fixture();
    let hwm = f.dir.path().join("hwm.json");
    let v1_ok = ok_result(&verify_trust_with_hwm(
        &f.signed_v1,
        &f.root_policy,
        &hwm,
        "1500",
    ));
    assert_eq!(v1_ok["valid"], true);
    assert_eq!(v1_ok["hwm_version"], 1);

    let revoked = ok_result(&sigil(&[
        "trust",
        "revoke",
        "--snapshot",
        f.snap.to_str().unwrap(),
        "--key-id",
        &f.leaf_id,
        "--revoked-at",
        "1600",
    ]));
    assert_eq!(revoked["version"], 2);

    let signed_v2 = f.dir.path().join("signed_v2.json");
    sign_snapshot(&f.snap, &[&f.r1_priv, &f.r2_priv], &signed_v2);
    let v2_ok = ok_result(&verify_trust_with_hwm(
        &signed_v2,
        &f.root_policy,
        &hwm,
        "1700",
    ));
    assert_eq!(v2_ok["version"], 2);

    let rollback = fail_result(&verify_trust_with_hwm(
        &f.signed_v1,
        &f.root_policy,
        &hwm,
        "1700",
    ));
    assert!(rollback["error"].as_str().unwrap().contains("rollback"));
}

#[test]
fn trust_verify_rejects_insufficient_threshold_and_expired_snapshot() {
    let f = setup_fixture();
    let one_sig = f.dir.path().join("one_sig.json");
    sign_snapshot(&f.snap, &[&f.r1_priv], &one_sig);
    let threshold_fail = fail_result(&sigil(&[
        "trust",
        "verify",
        "--file",
        one_sig.to_str().unwrap(),
        "--trust-root",
        f.root_policy.to_str().unwrap(),
        "--now-unix",
        "1500",
    ]));
    assert!(
        threshold_fail["error"]
            .as_str()
            .unwrap()
            .contains("threshold")
    );

    let expired = fail_result(&sigil(&[
        "trust",
        "verify",
        "--file",
        f.signed_v1.to_str().unwrap(),
        "--trust-root",
        f.root_policy.to_str().unwrap(),
        "--now-unix",
        "9000",
    ]));
    assert_eq!(expired["freshness"], "expired");
}

#[test]
fn verify_session_receipt_accept_and_tamper() {
    let f = setup_fixture();
    let artifact = f.dir.path().join("artifact.bin");
    std::fs::write(&artifact, b"retained model response bytes").unwrap();
    let receipt =
        write_sample_session_receipt(f.dir.path(), &f.leaf_priv, b"retained model response bytes");

    let accepted = ok_result(&sigil(&[
        "verify-session-receipt",
        "--receipt",
        receipt.to_str().unwrap(),
        "--artifact",
        artifact.to_str().unwrap(),
        "--trust-snapshot",
        f.signed_v1.to_str().unwrap(),
        "--trust-root",
        f.root_policy.to_str().unwrap(),
        "--tenant",
        "tenant-a",
        "--session",
        "sess-1",
        "--turn",
        "turn-1",
        "--attempt",
        "att-1",
        "--now-unix",
        "1500",
    ]));
    assert_eq!(accepted["disposition"], "accept");
    assert_eq!(accepted["signature_valid"], true);
    assert_eq!(accepted["artifact_matches"], true);

    let tampered = f.dir.path().join("tampered.bin");
    std::fs::write(&tampered, b"mutated bytes").unwrap();
    let tamper_res = fail_result(&sigil(&[
        "verify-session-receipt",
        "--receipt",
        receipt.to_str().unwrap(),
        "--artifact",
        tampered.to_str().unwrap(),
        "--trust-snapshot",
        f.signed_v1.to_str().unwrap(),
        "--trust-root",
        f.root_policy.to_str().unwrap(),
        "--now-unix",
        "1500",
    ]));
    assert_eq!(tamper_res["disposition"], "reject");
    assert_eq!(tamper_res["artifact_matches"], false);
    assert_eq!(tamper_res["reasons"][0]["code"], "artifact_mismatch");
}

fn verify_session_with_hwm(
    receipt: &Path,
    artifact: &Path,
    snapshot: &Path,
    root_policy: &Path,
    hwm: &Path,
    now_unix: &str,
) -> Output {
    sigil(&[
        "verify-session-receipt",
        "--receipt",
        receipt.to_str().unwrap(),
        "--artifact",
        artifact.to_str().unwrap(),
        "--trust-snapshot",
        snapshot.to_str().unwrap(),
        "--trust-root",
        root_policy.to_str().unwrap(),
        "--hwm-file",
        hwm.to_str().unwrap(),
        "--now-unix",
        now_unix,
    ])
}

#[test]
fn verify_session_receipt_rejects_revoked_key_and_rollback() {
    let f = setup_fixture();
    let artifact = f.dir.path().join("artifact.bin");
    std::fs::write(&artifact, b"retained model response bytes").unwrap();
    let receipt =
        write_sample_session_receipt(f.dir.path(), &f.leaf_priv, b"retained model response bytes");

    ok_result(&sigil(&[
        "trust",
        "revoke",
        "--snapshot",
        f.snap.to_str().unwrap(),
        "--key-id",
        &f.leaf_id,
        "--revoked-at",
        "1600",
    ]));
    let signed_v2 = f.dir.path().join("signed_v2.json");
    sign_snapshot(&f.snap, &[&f.r1_priv, &f.r2_priv], &signed_v2);
    let hwm = f.dir.path().join("hwm.json");
    let revoked = fail_result(&verify_session_with_hwm(
        &receipt,
        &artifact,
        &signed_v2,
        &f.root_policy,
        &hwm,
        "1700",
    ));
    assert_eq!(revoked["disposition"], "reject");
    assert_eq!(revoked["revocation"], "revoked");
    assert_eq!(revoked["reasons"][0]["code"], "key_revoked");

    let rollback = fail_result(&verify_session_with_hwm(
        &receipt,
        &artifact,
        &f.signed_v1,
        &f.root_policy,
        &hwm,
        "1700",
    ));
    assert_eq!(rollback["reasons"][0]["code"], "trust_rollback");
}

#[test]
fn doctor_healthy_and_failure_modes() {
    let f = setup_fixture();
    let policy_path = f.dir.path().join("policy.toml");
    std::fs::write(&policy_path, "[scan]\n").unwrap();

    let healthy = ok_result(&sigil(&[
        "doctor",
        "--policy",
        policy_path.to_str().unwrap(),
        "--signing-key",
        f.leaf_priv.to_str().unwrap(),
        "--trust-snapshot",
        f.signed_v1.to_str().unwrap(),
        "--trust-root",
        f.root_policy.to_str().unwrap(),
        "--now-unix",
        "1500",
    ]));
    assert_eq!(healthy["healthy"], true);

    let expired = fail_result(&sigil(&[
        "doctor",
        "--trust-snapshot",
        f.signed_v1.to_str().unwrap(),
        "--trust-root",
        f.root_policy.to_str().unwrap(),
        "--now-unix",
        "9000",
    ]));
    assert_eq!(expired["healthy"], false);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let loose_key = f.dir.path().join("loose.pem");
        std::fs::copy(&f.leaf_priv, &loose_key).unwrap();
        std::fs::set_permissions(&loose_key, std::fs::Permissions::from_mode(0o644)).unwrap();
        let bad_mode = fail_result(&sigil(&[
            "doctor",
            "--signing-key",
            loose_key.to_str().unwrap(),
        ]));
        assert_eq!(bad_mode["healthy"], false);
    }
}

#[test]
fn bench_small_preset_emits_environment_metadata() {
    let out = sigil(&["bench", "--preset", "small", "--report-format", "json"]);
    assert!(
        out.status.success(),
        "bench failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).expect("bench JSON");
    assert_eq!(json["preset"], "small");
    assert_eq!(json["outputs_match"], true);
    assert!(!json["environment"]["os"].as_str().unwrap().is_empty());
    assert!(!json["environment"]["arch"].as_str().unwrap().is_empty());
    assert!(json["environment"]["cpu_threads"].as_u64().unwrap() >= 1);
    assert!(json["environment"]["rayon_threads"].as_u64().unwrap() >= 1);

    let format_json = sigil(&["bench", "--preset", "small", "--format", "json"]);
    assert!(format_json.status.success());
}

fn build_encrypted_trust_fixture(
    dir: &Path,
) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf, PathBuf, String) {
    let pass_file = dir.join("pass.txt");
    let wrong_file = dir.join("wrong.txt");
    std::fs::write(&pass_file, "cli-custody-passphrase\n").unwrap();
    std::fs::write(&wrong_file, "wrong-passphrase\n").unwrap();
    let enc_priv = dir.join("enc.pem");
    let enc_pub = dir.join("enc.pub.pem");
    let kg = ok_result(&sigil(&[
        "keygen",
        "--encrypt-passphrase-file",
        pass_file.to_str().unwrap(),
        "--out-private",
        enc_priv.to_str().unwrap(),
        "--out-public",
        enc_pub.to_str().unwrap(),
    ]));
    assert!(
        std::fs::read_to_string(&enc_priv)
            .unwrap()
            .contains("BEGIN ENCRYPTED PRIVATE KEY")
    );
    let key_id = kg["key_id"].as_str().unwrap().to_string();
    let root = write_trust_root(dir, 1, &[(&key_id, &enc_pub)]);
    let snap = dir.join("snap.json");
    ok_result(&sigil(&[
        "trust",
        "init",
        "--id",
        "s1",
        "--out",
        snap.to_str().unwrap(),
    ]));
    ok_result(&sigil(&[
        "trust",
        "add-key",
        "--snapshot",
        snap.to_str().unwrap(),
        "--key-file",
        enc_pub.to_str().unwrap(),
    ]));
    (
        pass_file,
        wrong_file,
        enc_priv,
        snap,
        dir.join("signed.json"),
        root,
        key_id,
    )
}

#[test]
fn encrypted_pkcs8_keygen_doctor_trust_sign_and_scan_flow() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (pass_file, wrong_file, enc_priv, snap, signed, root, key_id) =
        build_encrypted_trust_fixture(dir.path());
    assert!(
        !sigil(&["doctor", "--signing-key", enc_priv.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        !sigil(&[
            "doctor",
            "--signing-key",
            enc_priv.to_str().unwrap(),
            "--signing-key-passphrase-file",
            wrong_file.to_str().unwrap(),
        ])
        .status
        .success()
    );
    let signed_out = ok_result(&sigil(&[
        "--signing-key-passphrase-file",
        pass_file.to_str().unwrap(),
        "trust",
        "sign",
        "--snapshot",
        snap.to_str().unwrap(),
        "--signing-key",
        enc_priv.to_str().unwrap(),
        "--out",
        signed.to_str().unwrap(),
    ]));
    assert_eq!(signed_out["signatures_count"], 1);
    assert_encrypted_doctor_and_scan(&enc_priv, &pass_file, &signed, &root, &key_id);
}

fn assert_encrypted_doctor_and_scan(
    enc_priv: &Path,
    pass_file: &Path,
    signed: &Path,
    root: &Path,
    key_id: &str,
) {
    assert_eq!(
        ok_result(&sigil(&[
            "doctor",
            "--signing-key",
            enc_priv.to_str().unwrap(),
            "--signing-key-passphrase-file",
            pass_file.to_str().unwrap(),
            "--trust-snapshot",
            signed.to_str().unwrap(),
            "--trust-root",
            root.to_str().unwrap(),
        ]))["healthy"],
        true
    );
    let scan = sigil(&[
        "--format",
        "json",
        "--signing-key",
        enc_priv.to_str().unwrap(),
        "--signing-key-passphrase-file",
        pass_file.to_str().unwrap(),
        "scan",
        "--text",
        "hello world",
    ]);
    assert_eq!(ok_result(&scan)["receipt"]["signature"]["key_id"], key_id);
}

fn run_dsse_verify_explain(dsse: &Path, art: &Path, snap: &Path, now: &str) -> Output {
    sigil(&[
        "--format",
        "human",
        "verify-session-receipt",
        "--receipt",
        dsse.to_str().unwrap(),
        "--artifact",
        art.to_str().unwrap(),
        "--trust-snapshot",
        snap.to_str().unwrap(),
        "--dsse",
        "--explain",
        "--now-unix",
        now,
    ])
}

#[test]
fn verify_session_receipt_dsse_and_explain_flags() {
    let dir = TempDir::new().expect("tempdir");
    let root =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/session/v2_vectors.json");
    let raw: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(root).expect("vectors")).expect("json");
    let vec = &raw["vectors"][0];
    let dsse = dir.path().join("receipt.dsse.json");
    let art = dir.path().join("artifact.txt");
    let snap = dir.path().join("snapshot.json");
    fs::write(&dsse, serde_json::to_vec(&vec["dsse_envelope"]).unwrap()).unwrap();
    fs::write(&art, vec["artifact_utf8"].as_str().unwrap().as_bytes()).unwrap();
    fs::write(&snap, serde_json::to_vec(&vec["trust_snapshot"]).unwrap()).unwrap();
    let now = vec["now_unix"].as_u64().unwrap().to_string();

    let ok = run_dsse_verify_explain(&dsse, &art, &snap, &now);
    assert!(ok.status.success());
    let stdout = String::from_utf8_lossy(&ok.stdout);
    assert!(stdout.contains("ACCEPT"));
    assert!(stdout.contains("- signature: pass"));
    assert!(stdout.contains("- artifact: pass"));

    let bad_art = dir.path().join("tampered.txt");
    fs::write(&bad_art, b"tampered artifact bytes").unwrap();
    let bad = run_dsse_verify_explain(&dsse, &bad_art, &snap, &now);
    assert_eq!(bad.status.code(), Some(1));
    let bad_out = String::from_utf8_lossy(&bad.stdout);
    assert!(bad_out.contains("REJECT"));
    assert!(bad_out.contains("artifact_mismatch"));
    assert!(bad_out.contains("hint"));
}
