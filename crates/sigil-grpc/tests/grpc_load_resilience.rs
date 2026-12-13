//! Load, concurrency, frame-cap, and hot-reload resilience tests over real
//! loopback gRPC connections (`sigil-grpc`).

use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner, sha384_hex};
use sigil_grpc::proto::session_evidence_service_client::SessionEvidenceServiceClient;
use sigil_grpc::proto::{self, IssueSessionReceiptRequest, VerifySessionReceiptRequest};
use sigil_grpc::{MAX_MESSAGE_BYTES, ServerConfig, SessionEvidence, serve_with_config};
use sigil_session::{
    ArtifactRole, AttemptOutcome, EvidenceClaim, EvidenceKind, FileHighWaterMarkStore,
    RevocationStatus, RootTrustKey, SignedTrustSnapshot, TerminalStatus, TrustRootPolicy,
    TrustSnapshot, TrustTier, TrustedKey, issue_session_receipt, spki_key_id_for_signer,
};
use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Barrier, oneshot};
use tonic::Code;
use tonic::transport::Channel;

const NOW: u64 = 1_500;

struct IssuedSample {
    attempt_idx: usize,
    attempt: String,
    payload: Vec<u8>,
    digest: String,
    receipt_json: Vec<u8>,
}

fn signer(seed: u8) -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("valid scalar")
}

fn trusted_entry(key: &EcdsaP384Signer) -> TrustedKey {
    TrustedKey {
        key_id: key.key_id(),
        spki_key_id: spki_key_id_for_signer(key).expect("spki"),
        algorithm: key.algorithm(),
        public_key: key.public_key_pem().expect("pem"),
        revocation: RevocationStatus::Good,
        valid_from_unix: 900,
        valid_until_unix: Some(10_000),
        revoked_at_unix: None,
    }
}

fn snapshot_for(keys: Vec<TrustedKey>, version: u64) -> TrustSnapshot {
    TrustSnapshot {
        snapshot_id: format!("snap-load-v{version}"),
        version,
        issued_at_unix: 1_000,
        expires_unix: 5_000,
        max_age_secs: 3_600,
        keys,
    }
}

fn sign_snapshot(
    keys: Vec<TrustedKey>,
    version: u64,
    root: &EcdsaP384Signer,
) -> SignedTrustSnapshot {
    SignedTrustSnapshot::sign(&snapshot_for(keys, version), &[root]).expect("sign snapshot")
}

fn root_policy_for(root: &EcdsaP384Signer) -> TrustRootPolicy {
    TrustRootPolicy {
        threshold: 1,
        root_keys: vec![RootTrustKey {
            key_id: root.key_id(),
            algorithm: root.algorithm(),
            public_key: root.public_key_pem().expect("pem"),
        }],
    }
}

async fn start_server(
    issuer: EcdsaP384Signer,
    trust: TrustSnapshot,
    cfg: ServerConfig,
) -> (
    SessionEvidence,
    String,
    oneshot::Sender<()>,
    tokio::task::JoinHandle<Result<(), sigil_grpc::ServeError>>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = SessionEvidence::from_p384(Arc::new(issuer), Arc::new(trust))
        .expect("spki")
        .with_clock(Arc::new(|| NOW));
    let (tx, rx) = oneshot::channel::<()>();
    let handle = tokio::spawn(serve_with_config(
        listener,
        service.clone(),
        cfg,
        async move {
            let _ = rx.await;
        },
    ));
    (service, format!("http://{addr}"), tx, handle)
}

async fn connect_channels(endpoint: &str, count: usize) -> Vec<Channel> {
    let mut channels = Vec::with_capacity(count);
    for _ in 0..count {
        channels.push(
            Channel::from_shared(endpoint.to_string())
                .expect("uri")
                .connect()
                .await
                .expect("connect"),
        );
    }
    channels
}

fn issue_req(attempt_id: &str, artifact: Vec<u8>) -> IssueSessionReceiptRequest {
    IssueSessionReceiptRequest {
        tenant_id: "tenant-load".into(),
        session_id: "session-load".into(),
        turn_id: "turn-1".into(),
        attempt_id: attempt_id.into(),
        artifact_role: proto::ArtifactRole::Original as i32,
        artifact,
        effective_input_digest: sha384_hex(b"effective input"),
        model_id: "stub-model@1".into(),
        runtime_id: "stub-runtime@1".into(),
        terminal_status: proto::TerminalStatus::Completed as i32,
        parent: None,
        representation_receipt_digest: None,
        evidence_claims: vec![proto::EvidenceClaim {
            kind: proto::EvidenceKind::GatewayObserved as i32,
            verifier_id: "gateway-1".into(),
            result_digest: None,
            tier: proto::TrustTier::Affirming as i32,
        }],
        caller_identity: Some("spiffe://sigil.local/gateway".into()),
    }
}

fn verify_req(
    receipt_json: Vec<u8>,
    artifact: Vec<u8>,
    attempt_id: &str,
) -> VerifySessionReceiptRequest {
    VerifySessionReceiptRequest {
        receipt_json,
        artifact,
        expected_tenant_id: Some("tenant-load".into()),
        expected_session_id: Some("session-load".into()),
        expected_turn_id: Some("turn-1".into()),
        expected_attempt_id: Some(attempt_id.into()),
    }
}

async fn run_issue_burst(channels: &[Channel]) -> Vec<IssuedSample> {
    let barrier = Arc::new(Barrier::new(32));
    let mut tasks = Vec::with_capacity(32);
    for idx in 0..32 {
        let attempt_idx = idx / 4;
        let mut client = SessionEvidenceServiceClient::new(channels[attempt_idx].clone());
        let gate = Arc::clone(&barrier);
        tasks.push(tokio::spawn(async move {
            let attempt = format!("attempt-{attempt_idx}");
            let payload = format!("payload-{attempt_idx}").into_bytes();
            gate.wait().await;
            let resp = client
                .issue_session_receipt(issue_req(&attempt, payload.clone()))
                .await
                .expect("issue")
                .into_inner();
            IssuedSample {
                attempt_idx,
                attempt,
                payload,
                digest: resp.receipt_digest,
                receipt_json: resp.receipt_json,
            }
        }));
    }
    let mut out = Vec::with_capacity(32);
    for task in tasks {
        out.push(task.await.expect("join"));
    }
    out
}

async fn run_verify_burst(channels: &[Channel], samples: &[IssuedSample]) {
    let barrier = Arc::new(Barrier::new(samples.len()));
    let mut tasks = Vec::with_capacity(samples.len());
    for sample in samples {
        let mut client = SessionEvidenceServiceClient::new(channels[sample.attempt_idx].clone());
        let gate = Arc::clone(&barrier);
        let req = verify_req(
            sample.receipt_json.clone(),
            sample.payload.clone(),
            &sample.attempt,
        );
        tasks.push(tokio::spawn(async move {
            gate.wait().await;
            client.verify_session_receipt(req).await.expect("verify")
        }));
    }
    for task in tasks {
        let report = task.await.expect("join").into_inner();
        assert_eq!(report.disposition, proto::Disposition::Accept as i32);
    }
}

#[tokio::test]
async fn scenario_1_concurrent_issuance_idempotency_and_verify_burst() {
    let key = signer(7);
    let cfg = ServerConfig {
        global_concurrency_limit: 64,
        concurrency_limit_per_connection: 64,
        ..ServerConfig::default()
    };
    let (_svc, endpoint, shutdown, handle) =
        start_server(key.clone(), snapshot_for(vec![trusted_entry(&key)], 1), cfg).await;
    let channels = connect_channels(&endpoint, 8).await;
    let samples = run_issue_burst(&channels).await;

    let mut per_attempt: [Vec<&IssuedSample>; 8] = Default::default();
    for sample in &samples {
        per_attempt[sample.attempt_idx].push(sample);
    }
    for retries in &per_attempt {
        assert_eq!(retries.len(), 4);
        let first = retries[0];
        for retry in &retries[1..] {
            assert_eq!(
                retry.digest, first.digest,
                "retry receipt_digest must match"
            );
            assert_eq!(
                retry.receipt_json, first.receipt_json,
                "retry receipt_json must be byte-identical"
            );
        }
    }

    run_verify_burst(&channels, &samples).await;
    let _ = shutdown.send(());
    handle.await.expect("join").expect("clean shutdown");
}

async fn run_shed_burst(channel: Channel, burst: usize) -> (usize, usize) {
    let barrier = Arc::new(Barrier::new(burst));
    let payload = vec![b'x'; 256 * 1024];
    let mut tasks = Vec::with_capacity(burst);
    for idx in 0..burst {
        let mut client = SessionEvidenceServiceClient::new(channel.clone());
        let gate = Arc::clone(&barrier);
        let bytes = payload.clone();
        tasks.push(tokio::spawn(async move {
            gate.wait().await;
            client
                .issue_session_receipt(issue_req(&format!("shed-{idx}"), bytes))
                .await
        }));
    }
    let (mut ok_count, mut shed_count) = (0usize, 0usize);
    for task in tasks {
        let res = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("no deadlock")
            .expect("join");
        match res {
            Ok(_) => ok_count += 1,
            Err(status) => {
                assert!(
                    matches!(status.code(), Code::Unavailable | Code::ResourceExhausted),
                    "unexpected status under load shed: {status:?}"
                );
                shed_count += 1;
            }
        }
    }
    (ok_count, shed_count)
}

#[tokio::test]
async fn scenario_2_bounded_concurrency_load_shed_and_recovery() {
    let key = signer(11);
    let cfg = ServerConfig {
        global_concurrency_limit: 1,
        concurrency_limit_per_connection: 1,
        request_timeout: Duration::from_secs(5),
        ..ServerConfig::default()
    };
    let (_svc, endpoint, shutdown, handle) =
        start_server(key.clone(), snapshot_for(vec![trusted_entry(&key)], 1), cfg).await;
    let channel = Channel::from_shared(endpoint)
        .expect("uri")
        .connect()
        .await
        .expect("connect");

    let (ok_count, shed_count) = run_shed_burst(channel.clone(), 24).await;
    assert!(ok_count >= 1, "at least one request must succeed");
    assert_eq!(ok_count + shed_count, 24);

    let mut followup = SessionEvidenceServiceClient::new(channel);
    let after = followup
        .issue_session_receipt(issue_req("after-burst", b"healthy".to_vec()))
        .await
        .expect("follow-up must succeed cleanly")
        .into_inner();
    assert_eq!(after.artifact_digest, sha384_hex(b"healthy"));

    let _ = shutdown.send(());
    handle.await.expect("join").expect("clean shutdown");
}

#[tokio::test]
async fn scenario_3_max_message_bytes_frame_cap_and_health() {
    let key = signer(13);
    let (_svc, endpoint, shutdown, handle) = start_server(
        key.clone(),
        snapshot_for(vec![trusted_entry(&key)], 1),
        ServerConfig::default(),
    )
    .await;
    let channel = Channel::from_shared(endpoint)
        .expect("uri")
        .connect()
        .await
        .expect("connect");
    let mut client = SessionEvidenceServiceClient::new(channel.clone())
        .max_encoding_message_size(MAX_MESSAGE_BYTES * 2)
        .max_decoding_message_size(MAX_MESSAGE_BYTES * 2);

    let oversized = vec![0x41u8; MAX_MESSAGE_BYTES + 4096];
    let err = client
        .issue_session_receipt(issue_req("oversized-1", oversized))
        .await
        .expect_err("oversized payload must be rejected");
    assert!(
        matches!(
            err.code(),
            Code::OutOfRange | Code::ResourceExhausted | Code::InvalidArgument
        ),
        "unexpected code for oversized frame: {err:?}"
    );

    let mut healthy_client = SessionEvidenceServiceClient::new(channel);
    let ok = healthy_client
        .issue_session_receipt(issue_req("healthy-after-cap", b"small".to_vec()))
        .await
        .expect("subsequent healthy request must succeed")
        .into_inner();
    assert_eq!(ok.artifact_digest, sha384_hex(b"small"));

    let _ = shutdown.send(());
    handle.await.expect("join").expect("clean shutdown");
}

fn issue_offline_receipt(key: &EcdsaP384Signer, attempt_id: &str, artifact: &[u8]) -> Vec<u8> {
    let spki = spki_key_id_for_signer(key).expect("spki");
    let outcome = AttemptOutcome {
        tenant_id: "tenant-load".into(),
        session_id: "session-load".into(),
        turn_id: "turn-1".into(),
        attempt_id: attempt_id.into(),
        artifact_role: ArtifactRole::Original,
        effective_input_digest: sha384_hex(b"effective input"),
        model_id: "stub-model@1".into(),
        runtime_id: "stub-runtime@1".into(),
        terminal_status: TerminalStatus::Completed,
        parent: None,
        representation_receipt_digest: None,
        evidence_claims: vec![EvidenceClaim {
            kind: EvidenceKind::GatewayObserved,
            verifier_id: "gateway-1".into(),
            result_digest: None,
            tier: TrustTier::Affirming,
        }],
    };
    issue_session_receipt(
        outcome,
        artifact,
        NOW,
        key,
        &spki,
        Some("spiffe://sigil.local/gateway".into()),
    )
    .expect("issue offline")
    .to_json()
    .expect("receipt json")
}

async fn verify_loop_until_stop(
    mut client: SessionEvidenceServiceClient<Channel>,
    receipt_json: Vec<u8>,
    attempt_id: String,
    stop: Arc<AtomicBool>,
    track_transition: bool,
) -> (usize, BTreeSet<u64>, bool) {
    let (mut count, mut versions, mut saw_accept_after) = (0usize, BTreeSet::new(), false);
    while !stop.load(Ordering::Relaxed) {
        let resp = client
            .verify_session_receipt(verify_req(
                receipt_json.clone(),
                b"reload-artifact".to_vec(),
                &attempt_id,
            ))
            .await
            .expect("verify rpc must not fail during hot-reload")
            .into_inner();
        versions.insert(resp.trust_snapshot_version);
        if track_transition && resp.disposition == proto::Disposition::Reject as i32 {
            assert!(!saw_accept_after, "key B must not revert after reload");
            assert!(resp.reasons.iter().any(|r| r.code == "unknown_key"));
        } else {
            assert_eq!(resp.disposition, proto::Disposition::Accept as i32);
            if track_transition {
                assert!(resp.trust_snapshot_version >= 2);
                saw_accept_after = true;
            }
        }
        count += 1;
        tokio::task::yield_now().await;
    }
    (count, versions, saw_accept_after)
}

async fn assert_unknown_before_reload(channel: &Channel, receipt_b: &[u8]) {
    let mut pre_client = SessionEvidenceServiceClient::new(channel.clone());
    let pre_b = pre_client
        .verify_session_receipt(verify_req(
            receipt_b.to_vec(),
            b"reload-artifact".to_vec(),
            "reload-b",
        ))
        .await
        .expect("pre-reload verify")
        .into_inner();
    assert_eq!(pre_b.disposition, proto::Disposition::Reject as i32);
    assert!(pre_b.reasons.iter().any(|r| r.code == "unknown_key"));
}

#[tokio::test]
async fn scenario_4_atomic_hot_reload_under_concurrent_verification() {
    let (key_a, key_b, root) = (signer(21), signer(22), signer(99));
    let hwm_dir = std::env::temp_dir().join(format!("sigil-grpc-load-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&hwm_dir);
    let mut hwm = FileHighWaterMarkStore::new(hwm_dir.join("hwm.json"));
    let (service, endpoint, shutdown, handle) = start_server(
        key_a.clone(),
        snapshot_for(vec![trusted_entry(&key_a)], 1),
        ServerConfig::default(),
    )
    .await;
    let channel = Channel::from_shared(endpoint)
        .expect("uri")
        .connect()
        .await
        .expect("connect");

    let receipt_a = issue_offline_receipt(&key_a, "reload-a", b"reload-artifact");
    let receipt_b = issue_offline_receipt(&key_b, "reload-b", b"reload-artifact");
    assert_unknown_before_reload(&channel, &receipt_b).await;

    let stop = Arc::new(AtomicBool::new(false));
    let task_a = tokio::spawn(verify_loop_until_stop(
        SessionEvidenceServiceClient::new(channel.clone()),
        receipt_a,
        "reload-a".into(),
        Arc::clone(&stop),
        false,
    ));
    let task_b = tokio::spawn(verify_loop_until_stop(
        SessionEvidenceServiceClient::new(channel),
        receipt_b,
        "reload-b".into(),
        Arc::clone(&stop),
        true,
    ));

    tokio::time::sleep(Duration::from_millis(25)).await;
    let v2 = sign_snapshot(vec![trusted_entry(&key_a), trusted_entry(&key_b)], 2, &root);
    assert_eq!(
        service.reload_trust_snapshot(&v2, &root_policy_for(&root), &mut hwm, NOW),
        Ok(2)
    );
    tokio::time::sleep(Duration::from_millis(35)).await;
    stop.store(true, Ordering::Relaxed);

    let (count_a, _, _) = task_a.await.expect("join a");
    let (count_b, versions_b, saw_accept_after) = task_b.await.expect("join b");
    assert!(count_a > 0 && count_b > 0);
    assert!(versions_b.contains(&2) && saw_accept_after);

    let _ = shutdown.send(());
    handle.await.expect("join").expect("clean shutdown");
    let _ = std::fs::remove_dir_all(&hwm_dir);
}
