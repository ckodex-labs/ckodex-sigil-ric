//! Zero-dependency v2 session-receipt microbenchmarks for `sigil-session`.

#[path = "../../../bench/rust_harness.rs"]
mod harness;

use harness::{BenchReport, RunConfig, bench, print_reports};
use sigil_core::signing::{EcdsaP384Signer, MlDsa87Signer, ReceiptSigner, sha384_hex};
use sigil_session::{
    ArtifactRole, AttemptOutcome, Disposition, EvidenceClaim, EvidenceKind, ExpectedBinding,
    RevocationStatus, TerminalStatus, TrustSnapshot, TrustTier, TrustedKey, canonicalize,
    issue_session_receipt, project_session_receipt_to_dsse, spki_key_id_for_ml_dsa87_signer,
    spki_key_id_for_signer, verify_dsse_session_receipt, verify_session_receipt,
};

const NOW: u64 = 1_750_000_000;
const ARTIFACT: &[u8] = b"final model output payload for session bench";

fn sample_outcome() -> AttemptOutcome {
    AttemptOutcome {
        tenant_id: "tenant-a".to_string(),
        session_id: "sess-001".to_string(),
        turn_id: "turn-001".to_string(),
        attempt_id: "attempt-001".to_string(),
        artifact_role: ArtifactRole::Original,
        effective_input_digest: sha384_hex(b"effective input"),
        model_id: "model-v1".to_string(),
        runtime_id: "runtime-v1".to_string(),
        terminal_status: TerminalStatus::Completed,
        parent: None,
        representation_receipt_digest: None,
        evidence_claims: vec![EvidenceClaim {
            kind: EvidenceKind::GatewayObserved,
            verifier_id: "bench-gateway".to_string(),
            result_digest: Some(sha384_hex(ARTIFACT)),
            tier: TrustTier::Affirming,
        }],
    }
}

fn sample_binding() -> ExpectedBinding {
    ExpectedBinding {
        tenant_id: Some("tenant-a".to_string()),
        session_id: Some("sess-001".to_string()),
        turn_id: Some("turn-001".to_string()),
        attempt_id: Some("attempt-001".to_string()),
    }
}

fn make_trusted_key(
    key_id: String,
    spki_id: String,
    algorithm: String,
    public_key: String,
) -> TrustedKey {
    TrustedKey {
        key_id,
        spki_key_id: spki_id,
        algorithm,
        public_key,
        revocation: RevocationStatus::Good,
        valid_from_unix: NOW - 60,
        valid_until_unix: Some(NOW + 3600),
        revoked_at_unix: None,
    }
}

fn setup_snapshot(
    p384: &EcdsaP384Signer,
    dsa87: &MlDsa87Signer,
) -> (TrustSnapshot, String, String) {
    let p384_spki = spki_key_id_for_signer(p384).expect("p384 spki");
    let dsa87_spki = spki_key_id_for_ml_dsa87_signer(dsa87).expect("dsa87 spki");
    let snapshot = TrustSnapshot {
        snapshot_id: "snap-bench".to_string(),
        version: 1,
        issued_at_unix: NOW - 30,
        expires_unix: NOW + 3600,
        max_age_secs: 600,
        keys: vec![
            make_trusted_key(
                p384.key_id(),
                p384_spki.clone(),
                p384.algorithm(),
                p384.public_key_pem().expect("p384 pub"),
            ),
            make_trusted_key(
                dsa87.key_id(),
                dsa87_spki.clone(),
                dsa87.algorithm(),
                dsa87.public_key_pem().expect("dsa87 pub"),
            ),
        ],
    };
    (snapshot, p384_spki, dsa87_spki)
}

fn bench_p384(
    cfg: &RunConfig,
    outcome: &AttemptOutcome,
    expected: &ExpectedBinding,
    snapshot: &TrustSnapshot,
    signer: &EcdsaP384Signer,
    spki: &str,
    out: &mut Vec<BenchReport>,
) {
    let receipt =
        issue_session_receipt(outcome.clone(), ARTIFACT, NOW, signer, spki, None).expect("issue");
    assert_eq!(
        verify_session_receipt(&receipt, ARTIFACT, expected, snapshot, NOW).disposition,
        Disposition::Accept
    );
    let body_val = serde_json::to_value(&receipt.body).expect("body json");
    if let Some(r) = bench(cfg, "session/jcs_canonicalize", 0, || {
        canonicalize(&body_val).expect("jcs").len()
    }) {
        out.push(r);
    }
    if let Some(r) = bench(cfg, "session/issue_receipt_ecdsa_p384", 0, || {
        issue_session_receipt(outcome.clone(), ARTIFACT, NOW, signer, spki, None).expect("issue")
    }) {
        out.push(r);
    }
    if let Some(r) = bench(cfg, "session/verify_receipt_ecdsa_p384", 0, || {
        verify_session_receipt(&receipt, ARTIFACT, expected, snapshot, NOW).disposition
    }) {
        out.push(r);
    }
}

fn bench_mldsa87(
    cfg: &RunConfig,
    outcome: &AttemptOutcome,
    expected: &ExpectedBinding,
    snapshot: &TrustSnapshot,
    signer: &MlDsa87Signer,
    spki: &str,
    out: &mut Vec<BenchReport>,
) {
    let receipt =
        issue_session_receipt(outcome.clone(), ARTIFACT, NOW, signer, spki, None).expect("issue");
    let dsse = project_session_receipt_to_dsse(&receipt, signer).expect("dsse");
    assert_eq!(
        verify_dsse_session_receipt(&dsse, ARTIFACT, expected, snapshot, NOW).disposition,
        Disposition::Accept
    );
    if let Some(r) = bench(cfg, "session/issue_receipt_ml_dsa_87", 0, || {
        issue_session_receipt(outcome.clone(), ARTIFACT, NOW, signer, spki, None).expect("issue")
    }) {
        out.push(r);
    }
    if let Some(r) = bench(cfg, "session/verify_receipt_ml_dsa_87", 0, || {
        verify_session_receipt(&receipt, ARTIFACT, expected, snapshot, NOW).disposition
    }) {
        out.push(r);
    }
    if let Some(r) = bench(cfg, "session/verify_dsse_ml_dsa_87", 0, || {
        verify_dsse_session_receipt(&dsse, ARTIFACT, expected, snapshot, NOW).disposition
    }) {
        out.push(r);
    }
}

fn main() {
    let cfg = harness::parse_args();
    let p384 = EcdsaP384Signer::generate().expect("p384");
    let dsa87 = MlDsa87Signer::generate().expect("dsa87");
    let (snapshot, p384_spki, dsa87_spki) = setup_snapshot(&p384, &dsa87);
    let outcome = sample_outcome();
    let expected = sample_binding();
    let mut reports = Vec::new();
    bench_p384(
        &cfg,
        &outcome,
        &expected,
        &snapshot,
        &p384,
        &p384_spki,
        &mut reports,
    );
    bench_mldsa87(
        &cfg,
        &outcome,
        &expected,
        &snapshot,
        &dsa87,
        &dsa87_spki,
        &mut reports,
    );
    print_reports("sigil-session", &cfg, &reports);
}
