//! Session evidence over a real loopback gRPC connection.
//!
//! The gateway's side of the seam: issue a receipt for an attempt, verify it
//! over the wire and offline, and get explicit status codes for requests this
//! build will not sign.

use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner, sha384_hex};
use sigil_grpc::proto::session_evidence_service_client::SessionEvidenceServiceClient;
use sigil_grpc::proto::{self, IssueSessionReceiptRequest, VerifySessionReceiptRequest};
use sigil_grpc::{SessionEvidence, ensure_loopback, serve};
use sigil_session::{
    Disposition, ExpectedBinding, RevocationStatus, SignedSessionReceipt, TrustSnapshot,
    TrustedKey, verify_session_receipt,
};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tonic::Code;
use tonic::transport::Channel;

const NOW: u64 = 1_500;

fn signer(seed: u8) -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("valid scalar")
}

fn snapshot_for(key: &EcdsaP384Signer) -> TrustSnapshot {
    TrustSnapshot {
        snapshot_id: "snap-grpc".into(),
        issued_at_unix: 1_000,
        max_age_secs: 3_600,
        keys: vec![TrustedKey {
            key_id: key.key_id(),
            public_key: key.public_key_pem().expect("pem"),
            revocation: RevocationStatus::Good,
        }],
    }
}

async fn start(
    issuer: EcdsaP384Signer,
    trust: TrustSnapshot,
) -> SessionEvidenceServiceClient<Channel> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let service =
        SessionEvidence::new(Arc::new(issuer), Arc::new(trust)).with_clock(Arc::new(|| NOW));
    tokio::spawn(serve(listener, service));
    SessionEvidenceServiceClient::connect(format!("http://{address}"))
        .await
        .expect("connect")
}

fn issue_request(attempt_id: &str, artifact: &[u8]) -> IssueSessionReceiptRequest {
    IssueSessionReceiptRequest {
        tenant_id: "tenant-a".into(),
        session_id: "session-1".into(),
        turn_id: "turn-1".into(),
        attempt_id: attempt_id.into(),
        artifact_role: proto::ArtifactRole::Original as i32,
        artifact: artifact.to_vec(),
        effective_input_digest: sha384_hex(b"effective input"),
        model_id: "stub-model@1".into(),
        runtime_id: "stub-runtime@1".into(),
        terminal_status: proto::TerminalStatus::Completed as i32,
        parent: None,
        representation_receipt_digest: None,
        evidence_basis: Some(proto::EvidenceBasis {
            gateway_observed: true,
            ..Default::default()
        }),
    }
}

fn verify_request(
    receipt_json: Vec<u8>,
    artifact: &[u8],
    attempt_id: &str,
) -> VerifySessionReceiptRequest {
    VerifySessionReceiptRequest {
        receipt_json,
        artifact: artifact.to_vec(),
        expected_tenant_id: Some("tenant-a".into()),
        expected_session_id: Some("session-1".into()),
        expected_turn_id: Some("turn-1".into()),
        expected_attempt_id: Some(attempt_id.into()),
    }
}

#[tokio::test]
async fn test_grpc_issue_then_verify_accepts_over_wire_and_offline() {
    let key = signer(7);
    let mut client = start(signer(7), snapshot_for(&key)).await;
    let issued = client
        .issue_session_receipt(issue_request("attempt-1", b"output"))
        .await
        .expect("issued")
        .into_inner();
    assert_eq!(issued.artifact_digest, sha384_hex(b"output"));
    let wire = client
        .verify_session_receipt(verify_request(
            issued.receipt_json.clone(),
            b"output",
            "attempt-1",
        ))
        .await
        .expect("verified")
        .into_inner();
    assert_eq!(
        wire.disposition,
        proto::Disposition::Accept as i32,
        "{:?}",
        wire.reasons
    );
    assert_eq!(wire.revocation, proto::RevocationStatus::Good as i32);
    assert_eq!(wire.trust_freshness, proto::TrustFreshness::Current as i32);
    assert_eq!(wire.receipt_digest, issued.receipt_digest);
    // Offline: no server, trust material provisioned independently.
    let receipt = SignedSessionReceipt::from_json(&issued.receipt_json).expect("receipt");
    let offline = verify_session_receipt(
        &receipt,
        b"output",
        &ExpectedBinding::default(),
        &snapshot_for(&key),
        NOW,
    );
    assert_eq!(
        offline.disposition,
        Disposition::Accept,
        "{:?}",
        offline.reasons
    );
}

#[tokio::test]
async fn test_grpc_verify_rejects_changed_byte_and_swapped_receipt() {
    let key = signer(7);
    let mut client = start(signer(7), snapshot_for(&key)).await;
    let first = client
        .issue_session_receipt(issue_request("attempt-1", b"first"))
        .await
        .expect("first")
        .into_inner();
    let second = client
        .issue_session_receipt(issue_request("attempt-2", b"second"))
        .await
        .expect("second")
        .into_inner();
    let changed = client
        .verify_session_receipt(verify_request(first.receipt_json, b"firsT", "attempt-1"))
        .await
        .expect("call")
        .into_inner();
    assert_eq!(changed.disposition, proto::Disposition::Reject as i32);
    assert_eq!(changed.reasons, vec!["artifact_mismatch".to_string()]);
    let swapped = client
        .verify_session_receipt(verify_request(second.receipt_json, b"first", "attempt-1"))
        .await
        .expect("call")
        .into_inner();
    assert_eq!(swapped.disposition, proto::Disposition::Reject as i32);
    assert_eq!(swapped.binding_mismatches, vec!["attempt_id".to_string()]);
    assert!(swapped.reasons.contains(&"artifact_mismatch".to_string()));
}

#[tokio::test]
async fn test_grpc_server_trusts_its_snapshot_not_its_own_key() {
    let mut client = start(signer(7), snapshot_for(&signer(9))).await;
    let issued = client
        .issue_session_receipt(issue_request("attempt-1", b"out"))
        .await
        .expect("issued")
        .into_inner();
    let report = client
        .verify_session_receipt(verify_request(issued.receipt_json, b"out", "attempt-1"))
        .await
        .expect("call")
        .into_inner();
    assert_eq!(report.reasons, vec!["unknown_key".to_string()]);
    assert_eq!(
        report.revocation,
        proto::RevocationStatus::Unspecified as i32
    );
}

#[tokio::test]
async fn test_grpc_issue_maps_refusals_to_status_codes() {
    let key = signer(7);
    let mut client = start(signer(7), snapshot_for(&key)).await;
    let mut provider_claim = issue_request("attempt-1", b"out");
    provider_claim.evidence_basis = Some(proto::EvidenceBasis {
        provider_signature_verified: true,
        gateway_observed: true,
        ..Default::default()
    });
    let refused = client
        .issue_session_receipt(provider_claim)
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), Code::FailedPrecondition);
    let mut unspecified = issue_request("attempt-1", b"out");
    unspecified.artifact_role = proto::ArtifactRole::Unspecified as i32;
    let invalid = client
        .issue_session_receipt(unspecified)
        .await
        .expect_err("invalid");
    assert_eq!(invalid.code(), Code::InvalidArgument);
    let mut bad_digest = issue_request("attempt-1", b"out");
    bad_digest.effective_input_digest = "not-a-digest".into();
    let invalid = client
        .issue_session_receipt(bad_digest)
        .await
        .expect_err("invalid");
    assert_eq!(invalid.code(), Code::InvalidArgument);
    let garbage = client
        .verify_session_receipt(verify_request(b"{}".to_vec(), b"out", "attempt-1"))
        .await
        .expect_err("invalid");
    assert_eq!(garbage.code(), Code::InvalidArgument);
}

#[test]
fn test_server_refuses_non_loopback_addresses() {
    let refused: [SocketAddr; 2] = [
        "0.0.0.0:50061".parse().expect("addr"),
        "192.0.2.10:50061".parse().expect("addr"),
    ];
    for address in refused {
        assert!(
            ensure_loopback(address).is_err(),
            "{address} must be refused"
        );
    }
    let allowed: [SocketAddr; 2] = [
        "127.0.0.1:50061".parse().expect("addr"),
        "[::1]:50061".parse().expect("addr"),
    ];
    for address in allowed {
        assert!(
            ensure_loopback(address).is_ok(),
            "{address} must be allowed"
        );
    }
}
