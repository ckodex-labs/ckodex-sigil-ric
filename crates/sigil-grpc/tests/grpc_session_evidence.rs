//! Session evidence over a real loopback gRPC connection.
//!
//! Covers v2 receipt issuance/verification, structured rejections, attempt
//! idempotency caching, tonic-health transitions, and graceful shutdown.

use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner, sha384_hex};
use sigil_grpc::proto::session_evidence_service_client::SessionEvidenceServiceClient;
use sigil_grpc::proto::{self, IssueSessionReceiptRequest, VerifySessionReceiptRequest};
use sigil_grpc::{ServerConfig, SessionEvidence, ensure_loopback, serve, serve_with_config};
use sigil_session::{
    Disposition, ExpectedBinding, RevocationStatus, SignedSessionReceipt, TrustSnapshot,
    TrustedKey, spki_key_id_for_signer, verify_session_receipt,
};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::Code;
use tonic::transport::Channel;
use tonic_health::pb::HealthCheckRequest;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;

const NOW: u64 = 1_500;

fn signer(seed: u8) -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("valid scalar")
}

fn snapshot_for(key: &EcdsaP384Signer, revocation: RevocationStatus) -> TrustSnapshot {
    TrustSnapshot {
        snapshot_id: "snap-grpc".into(),
        version: 1,
        issued_at_unix: 1_000,
        expires_unix: 5_000,
        max_age_secs: 3_600,
        keys: vec![TrustedKey {
            key_id: key.key_id(),
            spki_key_id: spki_key_id_for_signer(key).expect("spki"),
            algorithm: key.algorithm(),
            public_key: key.public_key_pem().expect("pem"),
            revocation,
            valid_from_unix: 900,
            valid_until_unix: Some(5_000),
            revoked_at_unix: (revocation == RevocationStatus::Revoked).then_some(1_200),
        }],
    }
}

async fn start(
    issuer: EcdsaP384Signer,
    trust: TrustSnapshot,
) -> SessionEvidenceServiceClient<Channel> {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    let service = SessionEvidence::from_p384(Arc::new(issuer), Arc::new(trust))
        .expect("spki")
        .with_clock(Arc::new(|| NOW));
    tokio::spawn(serve(listener, service));
    SessionEvidenceServiceClient::connect(format!("http://{address}"))
        .await
        .expect("connect")
}

fn gateway_claim() -> proto::EvidenceClaim {
    proto::EvidenceClaim {
        kind: proto::EvidenceKind::GatewayObserved as i32,
        verifier_id: "gateway-1".into(),
        result_digest: None,
        tier: proto::TrustTier::Affirming as i32,
    }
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
        evidence_claims: vec![gateway_claim()],
        caller_identity: Some("spiffe://sigil.local/gateway".into()),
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
    let snap = snapshot_for(&key, RevocationStatus::Good);
    let mut client = start(signer(7), snap.clone()).await;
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
    assert_eq!(wire.trust_snapshot_version, 1);

    let receipt = SignedSessionReceipt::from_json(&issued.receipt_json).expect("receipt");
    let offline =
        verify_session_receipt(&receipt, b"output", &ExpectedBinding::default(), &snap, NOW);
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
    let mut client = start(signer(7), snapshot_for(&key, RevocationStatus::Good)).await;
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
    assert_eq!(changed.reasons.len(), 1);
    assert_eq!(changed.reasons[0].code, "artifact_mismatch");

    let swapped = client
        .verify_session_receipt(verify_request(second.receipt_json, b"first", "attempt-1"))
        .await
        .expect("call")
        .into_inner();
    assert_eq!(swapped.disposition, proto::Disposition::Reject as i32);
    assert_eq!(swapped.binding_mismatches, vec!["attempt_id".to_string()]);
    assert!(
        swapped
            .reasons
            .iter()
            .any(|r| r.code == "artifact_mismatch")
    );
    assert!(swapped.reasons.iter().any(|r| r.code == "binding_mismatch"));
}

#[tokio::test]
async fn test_grpc_server_trusts_its_snapshot_not_its_own_key() {
    let mut client = start(signer(7), snapshot_for(&signer(9), RevocationStatus::Good)).await;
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
    assert!(report.reasons.iter().any(|r| r.code == "unknown_key"));
    assert_eq!(
        report.revocation,
        proto::RevocationStatus::Unspecified as i32
    );
}

#[tokio::test]
async fn test_grpc_issue_maps_refusals_to_status_codes() {
    let key = signer(7);
    let mut client = start(signer(7), snapshot_for(&key, RevocationStatus::Good)).await;
    let mut provider_claim = issue_request("attempt-1", b"out");
    provider_claim.evidence_claims.push(proto::EvidenceClaim {
        kind: proto::EvidenceKind::ProviderSignatureVerified as i32,
        verifier_id: "provider-1".into(),
        result_digest: None,
        tier: proto::TrustTier::Affirming as i32,
    });
    let refused = client
        .issue_session_receipt(provider_claim)
        .await
        .expect_err("refused");
    assert_eq!(refused.code(), Code::FailedPrecondition);

    let mut unspecified = issue_request("attempt-1", b"out");
    unspecified.artifact_role = proto::ArtifactRole::Unspecified as i32;
    assert_eq!(
        client
            .issue_session_receipt(unspecified)
            .await
            .expect_err("invalid")
            .code(),
        Code::InvalidArgument
    );

    let mut bad_digest = issue_request("attempt-1", b"out");
    bad_digest.effective_input_digest = "not-a-digest".into();
    assert_eq!(
        client
            .issue_session_receipt(bad_digest)
            .await
            .expect_err("invalid")
            .code(),
        Code::InvalidArgument
    );

    let garbage = client
        .verify_session_receipt(verify_request(b"{}".to_vec(), b"out", "attempt-1"))
        .await
        .expect_err("invalid");
    assert_eq!(garbage.code(), Code::InvalidArgument);
}

#[tokio::test]
async fn test_grpc_issue_idempotency_returns_identical_receipt_and_rejects_conflict() {
    let key = signer(7);
    let clock_val = Arc::new(AtomicU64::new(NOW));
    let clock_clone = Arc::clone(&clock_val);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = SessionEvidence::from_p384(
        Arc::new(key.clone()),
        Arc::new(snapshot_for(&key, RevocationStatus::Good)),
    )
    .expect("spki")
    .with_clock(Arc::new(move || clock_clone.load(Ordering::Relaxed)))
    .with_idempotency_capacity(2);
    tokio::spawn(serve(listener, service));
    let mut client = SessionEvidenceServiceClient::connect(format!("http://{addr}"))
        .await
        .expect("connect");

    let r1 = client
        .issue_session_receipt(issue_request("attempt-1", b"same"))
        .await
        .expect("first")
        .into_inner();
    clock_val.store(NOW + 50, Ordering::Relaxed);
    let r2 = client
        .issue_session_receipt(issue_request("attempt-1", b"same"))
        .await
        .expect("retry")
        .into_inner();
    assert_eq!(r1.receipt_json, r2.receipt_json);
    assert_eq!(r1.receipt_digest, r2.receipt_digest);

    let conflict = client
        .issue_session_receipt(issue_request("attempt-1", b"different-artifact"))
        .await
        .expect_err("conflict");
    assert_eq!(conflict.code(), Code::AlreadyExists);
    assert!(conflict.message().contains("ATTEMPT_ALREADY_RECEIPTED"));
}

#[tokio::test]
async fn test_grpc_health_transitions_and_graceful_shutdown() {
    let key = signer(7);
    let clock_val = Arc::new(AtomicU64::new(NOW));
    let clock_clone = Arc::clone(&clock_val);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = SessionEvidence::from_p384(
        Arc::new(key.clone()),
        Arc::new(snapshot_for(&key, RevocationStatus::Good)),
    )
    .expect("spki")
    .with_clock(Arc::new(move || clock_clone.load(Ordering::Relaxed)));
    let (tx, rx) = oneshot::channel::<()>();
    let cfg = ServerConfig {
        health_poll_interval: Duration::from_millis(20),
        ..ServerConfig::default()
    };
    let handle = tokio::spawn(serve_with_config(listener, service, cfg, async move {
        let _ = rx.await;
    }));
    let channel = Channel::from_shared(format!("http://{addr}"))
        .expect("uri")
        .connect()
        .await
        .expect("connect health");
    let mut health = HealthClient::new(channel);
    let initial = health
        .check(HealthCheckRequest {
            service: String::new(),
        })
        .await
        .expect("check")
        .into_inner();
    assert_eq!(initial.status, ServingStatus::Serving as i32);

    clock_val.store(5_001, Ordering::Relaxed);
    tokio::time::sleep(Duration::from_millis(80)).await;
    let expired = health
        .check(HealthCheckRequest {
            service: "sigil.session.v1.SessionEvidenceService".into(),
        })
        .await
        .expect("check expired")
        .into_inner();
    assert_eq!(expired.status, ServingStatus::NotServing as i32);

    let _ = tx.send(());
    handle.await.expect("join").expect("clean shutdown");
}

#[tokio::test]
async fn test_grpc_idempotency_evicts_oldest_when_capacity_exceeded() {
    let key = signer(7);
    let clock_val = Arc::new(AtomicU64::new(NOW));
    let clock_clone = Arc::clone(&clock_val);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = SessionEvidence::from_p384(
        Arc::new(key.clone()),
        Arc::new(snapshot_for(&key, RevocationStatus::Good)),
    )
    .expect("spki")
    .with_clock(Arc::new(move || clock_clone.load(Ordering::Relaxed)))
    .with_idempotency_capacity(2);
    tokio::spawn(serve(listener, service));
    let mut client = SessionEvidenceServiceClient::connect(format!("http://{addr}"))
        .await
        .expect("connect");
    let _ = client
        .issue_session_receipt(issue_request("a-1", b"1"))
        .await
        .expect("a1");
    let _ = client
        .issue_session_receipt(issue_request("a-2", b"2"))
        .await
        .expect("a2");
    let _ = client
        .issue_session_receipt(issue_request("a-3", b"3"))
        .await
        .expect("a3");
    // a-1 was evicted when a-3 inserted; re-issuing a-1 with new payload succeeds.
    clock_val.store(NOW + 10, Ordering::Relaxed);
    assert!(
        client
            .issue_session_receipt(issue_request("a-1", b"new"))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn test_grpc_health_starts_not_serving_when_signer_revoked() {
    let key = signer(7);
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let revoked_svc = SessionEvidence::from_p384(
        Arc::new(key.clone()),
        Arc::new(snapshot_for(&key, RevocationStatus::Revoked)),
    )
    .expect("spki")
    .with_clock(Arc::new(|| NOW));
    tokio::spawn(serve(listener, revoked_svc));
    let channel = Channel::from_shared(format!("http://{addr}"))
        .expect("uri")
        .connect()
        .await
        .expect("connect");
    let mut health = HealthClient::new(channel);
    let res = health
        .check(HealthCheckRequest {
            service: "sigil.session.v1.SessionEvidenceService".into(),
        })
        .await
        .expect("check")
        .into_inner();
    assert_eq!(res.status, ServingStatus::NotServing as i32);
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
