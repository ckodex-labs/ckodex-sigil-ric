//! Session evidence over a real loopback gRPC connection.
//!
//! Covers v2 receipt issuance/verification, structured rejections, attempt
//! idempotency caching, tonic-health transitions, and graceful shutdown.

use der::asn1::{BitString, Ia5String, OctetString, UtcTime};
use der::{Decode as _, Encode as _};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
};
use p384::ecdsa::SigningKey as P384SigningKey;
use p384::pkcs8::EncodePrivateKey as _;
use p384::pkcs8::EncodePublicKey as _;
use p384::pkcs8::der::pem;
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner, sha384_hex};
use sigil_grpc::proto::session_evidence_service_client::SessionEvidenceServiceClient;
use sigil_grpc::proto::{self, IssueSessionReceiptRequest, VerifySessionReceiptRequest};
use sigil_grpc::{
    ListenPolicy, MtlsConfig, PeerAuthzPolicy, PeerPermissions, ServerConfig, SessionEvidence,
    ensure_loopback, serve, serve_with_config, validate_listen_policy,
};
use sigil_session::{
    ArtifactRole, AttemptOutcome, Disposition, EvidenceClaim, EvidenceKind, ExpectedBinding,
    FileHighWaterMarkStore, HighWaterMarkStore, RevocationStatus, RootTrustKey,
    SignedSessionReceipt, SignedTrustSnapshot, TerminalStatus, TrustError, TrustRootPolicy,
    TrustSnapshot, TrustTier, TrustedKey, issue_session_receipt, spki_key_id_for_signer,
    verify_session_receipt,
};
use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::str::FromStr as _;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tonic::Code;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
use tonic_health::pb::HealthCheckRequest;
use tonic_health::pb::health_check_response::ServingStatus;
use tonic_health::pb::health_client::HealthClient;
use x509_cert::certificate::{Certificate as X509Certificate, Version};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::{GeneralName, GeneralNames};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};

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
    let own_key = signer(7);
    let mut client = start(
        own_key.clone(),
        snapshot_for(&signer(9), RevocationStatus::Good),
    )
    .await;
    let err = client
        .issue_session_receipt(issue_request("attempt-1", b"out"))
        .await
        .expect_err("server must refuse issuance when own key is absent from snapshot");
    assert_eq!(err.code(), Code::FailedPrecondition);

    let outcome = AttemptOutcome {
        tenant_id: "tenant-a".into(),
        session_id: "session-1".into(),
        turn_id: "turn-1".into(),
        attempt_id: "attempt-1".into(),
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
    let spki = spki_key_id_for_signer(&own_key).expect("spki");
    let receipt = issue_session_receipt(outcome, b"out", NOW, &own_key, &spki, None)
        .expect("issue offline")
        .to_json()
        .expect("json");
    let report = client
        .verify_session_receipt(verify_request(receipt, b"out", "attempt-1"))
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

struct PkiBundle {
    ca_pem: Vec<u8>,
    server_cert_pem: Vec<u8>,
    server_key_pem: Vec<u8>,
    gateway_cert_pem: Vec<u8>,
    gateway_key_pem: Vec<u8>,
    verifier_cert_pem: Vec<u8>,
    verifier_key_pem: Vec<u8>,
    unlisted_cert_pem: Vec<u8>,
    unlisted_key_pem: Vec<u8>,
    rogue_cert_pem: Vec<u8>,
    rogue_key_pem: Vec<u8>,
}

fn oid(raw: &str) -> der::asn1::ObjectIdentifier {
    der::asn1::ObjectIdentifier::new_unwrap(raw)
}

fn cert_pem(cert: &X509Certificate) -> Vec<u8> {
    let der = cert.to_der().expect("cert der");
    pem::encode_string("CERTIFICATE", p384::pkcs8::LineEnding::LF, &der)
        .expect("cert pem")
        .into_bytes()
}

fn p256_spki(key: &P256SigningKey) -> SubjectPublicKeyInfoOwned {
    let der = key.verifying_key().to_public_key_der().expect("p256 spki");
    SubjectPublicKeyInfoOwned::from_der(der.as_bytes()).expect("spki")
}

fn p384_spki(key: &P384SigningKey) -> SubjectPublicKeyInfoOwned {
    let der = key.verifying_key().to_public_key_der().expect("p384 spki");
    SubjectPublicKeyInfoOwned::from_der(der.as_bytes()).expect("spki")
}

#[derive(der::Sequence)]
struct RawTbs {
    #[asn1(context_specific = "0", default = "Default::default")]
    version: Version,
    serial_number: SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Vec<Extension>>,
}

#[derive(der::Sequence)]
struct RawCert {
    tbs_certificate: RawTbs,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: BitString,
}

fn sign_cert_with_p256(
    serial: u8,
    subject: &str,
    issuer: &str,
    spki: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
    issuer_key: &P256SigningKey,
) -> X509Certificate {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let alg = AlgorithmIdentifierOwned {
        oid: oid("1.2.840.10045.4.3.2"), // ecdsa-with-SHA256
        parameters: None,
    };
    let tbs = RawTbs {
        version: Version::V3,
        serial_number: SerialNumber::new(&[serial]).expect("serial"),
        signature: alg.clone(),
        issuer: Name::from_str(issuer).expect("issuer"),
        validity: Validity::new(
            Time::UtcTime(
                UtcTime::from_unix_duration(Duration::from_secs(now - 3600)).expect("t0"),
            ),
            Time::UtcTime(
                UtcTime::from_unix_duration(Duration::from_secs(now + 3600)).expect("t1"),
            ),
        ),
        subject: Name::from_str(subject).expect("subject"),
        subject_public_key_info: spki,
        extensions: (!extensions.is_empty()).then_some(extensions),
    };
    let sig: P256Signature = issuer_key.sign(&tbs.to_der().expect("tbs der"));
    let der = RawCert {
        tbs_certificate: tbs,
        signature_algorithm: alg,
        signature: BitString::new(0, sig.to_der().as_bytes().to_vec()).expect("bitstring"),
    }
    .to_der()
    .expect("cert der");
    X509Certificate::from_der(&der).expect("parse cert")
}

fn ca_extensions() -> Vec<Extension> {
    let bc = BasicConstraints {
        ca: true,
        path_len_constraint: Some(1),
    };
    let ku = KeyUsage(KeyUsages::KeyCertSign.into());
    vec![
        Extension {
            extn_id: oid("2.5.29.19"),
            critical: true,
            extn_value: OctetString::new(bc.to_der().expect("bc")).expect("oct"),
        },
        Extension {
            extn_id: oid("2.5.29.15"),
            critical: true,
            extn_value: OctetString::new(ku.to_der().expect("ku")).expect("oct"),
        },
    ]
}

fn leaf_extensions(names: GeneralNames, eku_oid: &str) -> Vec<Extension> {
    let ku = KeyUsage(KeyUsages::DigitalSignature.into());
    let eku = ExtendedKeyUsage(vec![oid(eku_oid)]);
    vec![
        Extension {
            extn_id: oid("2.5.29.15"),
            critical: true,
            extn_value: OctetString::new(ku.to_der().expect("ku")).expect("oct"),
        },
        Extension {
            extn_id: oid("2.5.29.37"),
            critical: false,
            extn_value: OctetString::new(eku.to_der().expect("eku")).expect("oct"),
        },
        Extension {
            extn_id: oid("2.5.29.17"),
            critical: false,
            extn_value: OctetString::new(names.to_der().expect("san")).expect("oct"),
        },
    ]
}

fn p256_leaf_pem(
    serial: u8,
    cn: &str,
    issuer: &str,
    seed: u8,
    ca_key: &P256SigningKey,
) -> (Vec<u8>, Vec<u8>) {
    let key = P256SigningKey::from_slice(&[seed; 32]).expect("p256 key");
    let cert = sign_cert_with_p256(
        serial,
        cn,
        issuer,
        p256_spki(&key),
        leaf_extensions(Vec::new(), "1.3.6.1.5.5.7.3.2"),
        ca_key,
    );
    let key_pem = key
        .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
        .expect("pem")
        .as_bytes()
        .to_vec();
    (cert_pem(&cert), key_pem)
}

fn p384_leaf_pem(
    serial: u8,
    cn: &str,
    san: GeneralName,
    eku_oid: &str,
    seed: u8,
    ca_key: &P256SigningKey,
) -> (Vec<u8>, Vec<u8>) {
    let key = P384SigningKey::from_slice(&[seed; 48]).expect("p384 key");
    let cert = sign_cert_with_p256(
        serial,
        cn,
        "CN=sigil-ca",
        p384_spki(&key),
        leaf_extensions(vec![san], eku_oid),
        ca_key,
    );
    let key_pem = key
        .to_pkcs8_pem(p384::pkcs8::LineEnding::LF)
        .expect("pem")
        .as_bytes()
        .to_vec();
    (cert_pem(&cert), key_pem)
}

fn build_pki() -> PkiBundle {
    let ca_key = P256SigningKey::from_slice(&[11u8; 32]).expect("ca key");
    let rogue_ca_key = P256SigningKey::from_slice(&[22u8; 32]).expect("rogue ca");
    let ca = sign_cert_with_p256(
        1,
        "CN=sigil-ca",
        "CN=sigil-ca",
        p256_spki(&ca_key),
        ca_extensions(),
        &ca_key,
    );
    let (server_cert_pem, server_key_pem) = p384_leaf_pem(
        2,
        "CN=localhost",
        GeneralName::DnsName(Ia5String::new("localhost").expect("dns")),
        "1.3.6.1.5.5.7.3.1",
        31,
        &ca_key,
    );
    let gw_san = GeneralName::UniformResourceIdentifier(
        Ia5String::new("spiffe://sigil.local/mtls-gateway").expect("uri"),
    );
    let (gateway_cert_pem, gateway_key_pem) = p384_leaf_pem(
        3,
        "CN=mtls-gateway",
        gw_san,
        "1.3.6.1.5.5.7.3.2",
        41,
        &ca_key,
    );
    let (verifier_cert_pem, verifier_key_pem) =
        p256_leaf_pem(4, "CN=verify-only-peer", "CN=sigil-ca", 51, &ca_key);
    let (unlisted_cert_pem, unlisted_key_pem) =
        p256_leaf_pem(5, "CN=unlisted-peer", "CN=sigil-ca", 61, &ca_key);
    let (rogue_cert_pem, rogue_key_pem) =
        p256_leaf_pem(6, "CN=mtls-gateway", "CN=rogue-ca", 71, &rogue_ca_key);

    PkiBundle {
        ca_pem: cert_pem(&ca),
        server_cert_pem,
        server_key_pem,
        gateway_cert_pem,
        gateway_key_pem,
        verifier_cert_pem,
        verifier_key_pem,
        unlisted_cert_pem,
        unlisted_key_pem,
        rogue_cert_pem,
        rogue_key_pem,
    }
}

fn authz_policy() -> PeerAuthzPolicy {
    let mut peers = BTreeMap::new();
    peers.insert(
        "spiffe://sigil.local/mtls-gateway".into(),
        PeerPermissions {
            can_issue: true,
            can_verify: true,
            tenants: BTreeSet::from(["tenant-a".into()]),
        },
    );
    peers.insert(
        "verify-only-peer".into(),
        PeerPermissions {
            can_issue: false,
            can_verify: true,
            tenants: BTreeSet::from(["tenant-a".into()]),
        },
    );
    PeerAuthzPolicy { peers }
}

async fn start_mtls(pki: &PkiBundle, key: EcdsaP384Signer) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let snap = snapshot_for(&key, RevocationStatus::Good);
    let service = SessionEvidence::from_p384(Arc::new(key), Arc::new(snap))
        .expect("spki")
        .with_clock(Arc::new(|| NOW))
        .with_authz_policy(authz_policy());
    let cfg = ServerConfig {
        listen_policy: ListenPolicy::MutualTls(MtlsConfig {
            server_cert_pem: pki.server_cert_pem.clone(),
            server_key_pem: pki.server_key_pem.clone(),
            client_ca_pem: pki.ca_pem.clone(),
        }),
        ..ServerConfig::default()
    };
    tokio::spawn(serve_with_config(
        listener,
        service,
        cfg,
        std::future::pending(),
    ));
    addr
}

async fn connect_mtls(
    addr: SocketAddr,
    ca_pem: &[u8],
    cert_pem: &[u8],
    key_pem: &[u8],
) -> Result<SessionEvidenceServiceClient<Channel>, tonic::transport::Error> {
    let tls = ClientTlsConfig::new()
        .domain_name("localhost")
        .ca_certificate(Certificate::from_pem(ca_pem))
        .identity(Identity::from_pem(cert_pem, key_pem));
    let channel = Channel::from_shared(format!("https://{addr}"))
        .expect("uri")
        .tls_config(tls)?
        .connect()
        .await?;
    Ok(SessionEvidenceServiceClient::new(channel))
}

#[test]
fn test_listen_policy_refuses_non_loopback_plaintext_and_allows_mtls() {
    let pki = build_pki();
    let non_loopback: SocketAddr = "0.0.0.0:50061".parse().expect("addr");
    assert!(validate_listen_policy(non_loopback, &ListenPolicy::LoopbackPlaintext).is_err());
    let mtls = ListenPolicy::MutualTls(MtlsConfig {
        server_cert_pem: pki.server_cert_pem,
        server_key_pem: pki.server_key_pem,
        client_ca_pem: pki.ca_pem,
    });
    assert!(validate_listen_policy(non_loopback, &mtls).is_ok());
}

#[tokio::test]
async fn test_mtls_accepts_client_and_stamps_caller_identity_from_cert() {
    let pki = build_pki();
    let addr = start_mtls(&pki, signer(7)).await;
    let mut gw = connect_mtls(
        addr,
        &pki.ca_pem,
        &pki.gateway_cert_pem,
        &pki.gateway_key_pem,
    )
    .await
    .expect("gateway connect");

    let mut req = issue_request("attempt-1", b"mtls output");
    req.caller_identity = Some("spoofed://attacker".into());
    let issued = gw
        .issue_session_receipt(req)
        .await
        .expect("issue")
        .into_inner();
    let receipt = SignedSessionReceipt::from_json(&issued.receipt_json).expect("receipt");
    assert_eq!(
        receipt.body.caller_identity.as_deref(),
        Some("spiffe://sigil.local/mtls-gateway")
    );

    let mut wrong_tenant = issue_request("attempt-2", b"x");
    wrong_tenant.tenant_id = "tenant-b".into();
    let err = gw
        .issue_session_receipt(wrong_tenant)
        .await
        .expect_err("denied");
    assert_eq!(err.code(), Code::PermissionDenied);
}

#[tokio::test]
async fn test_mtls_enforces_verify_only_and_tenant_authz() {
    let pki = build_pki();
    let addr = start_mtls(&pki, signer(7)).await;
    let mut gw = connect_mtls(
        addr,
        &pki.ca_pem,
        &pki.gateway_cert_pem,
        &pki.gateway_key_pem,
    )
    .await
    .expect("gateway connect");
    let issued = gw
        .issue_session_receipt(issue_request("attempt-1", b"mtls output"))
        .await
        .expect("issue")
        .into_inner();

    let mut ver = connect_mtls(
        addr,
        &pki.ca_pem,
        &pki.verifier_cert_pem,
        &pki.verifier_key_pem,
    )
    .await
    .expect("verifier connect");
    let issue_err = ver
        .issue_session_receipt(issue_request("attempt-2", b"x"))
        .await
        .expect_err("denied");
    assert_eq!(issue_err.code(), Code::PermissionDenied);
    let verified = ver
        .verify_session_receipt(verify_request(
            issued.receipt_json.clone(),
            b"mtls output",
            "attempt-1",
        ))
        .await
        .expect("verify allowed")
        .into_inner();
    assert_eq!(verified.disposition, proto::Disposition::Accept as i32);

    let mut wrong_tenant_verify = verify_request(issued.receipt_json, b"mtls output", "attempt-1");
    wrong_tenant_verify.expected_tenant_id = Some("tenant-b".into());
    let ver_err = ver
        .verify_session_receipt(wrong_tenant_verify)
        .await
        .expect_err("denied");
    assert_eq!(ver_err.code(), Code::PermissionDenied);
}

#[tokio::test]
async fn test_mtls_rejects_unlisted_ca_signed_peer() {
    let pki = build_pki();
    let addr = start_mtls(&pki, signer(7)).await;
    let mut unlisted = connect_mtls(
        addr,
        &pki.ca_pem,
        &pki.unlisted_cert_pem,
        &pki.unlisted_key_pem,
    )
    .await
    .expect("unlisted connect");
    let err = unlisted
        .issue_session_receipt(issue_request("attempt-3", b"x"))
        .await
        .expect_err("denied");
    assert_eq!(err.code(), Code::PermissionDenied);
}

#[tokio::test]
async fn test_mtls_rejects_untrusted_client_ca_at_tls_handshake() {
    let pki = build_pki();
    let addr = start_mtls(&pki, signer(7)).await;
    let rogue_res = connect_mtls(addr, &pki.ca_pem, &pki.rogue_cert_pem, &pki.rogue_key_pem).await;
    match rogue_res {
        Err(_) => {}
        Ok(mut client) => {
            let rpc = client
                .issue_session_receipt(issue_request("a-rogue", b"x"))
                .await;
            assert!(rpc.is_err(), "untrusted CA client must fail TLS handshake");
        }
    }
}

fn sign_snapshot_for(
    keys: Vec<TrustedKey>,
    version: u64,
    expires_unix: u64,
    root: &EcdsaP384Signer,
) -> SignedTrustSnapshot {
    let snap = TrustSnapshot {
        snapshot_id: format!("snap-v{version}"),
        version,
        issued_at_unix: 1_000,
        expires_unix,
        max_age_secs: 3_600,
        keys,
    };
    SignedTrustSnapshot::sign(&snap, &[root]).expect("sign snap")
}

fn trusted_entry(key: &EcdsaP384Signer, revocation: RevocationStatus) -> TrustedKey {
    TrustedKey {
        key_id: key.key_id(),
        spki_key_id: spki_key_id_for_signer(key).expect("spki"),
        algorithm: key.algorithm(),
        public_key: key.public_key_pem().expect("pem"),
        revocation,
        valid_from_unix: 900,
        valid_until_unix: Some(10_000),
        revoked_at_unix: (revocation == RevocationStatus::Revoked).then_some(1_400),
    }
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

async fn start_reload_server(
    key: EcdsaP384Signer,
) -> (
    SessionEvidence,
    SessionEvidenceServiceClient<Channel>,
    HealthClient<Channel>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service = SessionEvidence::from_p384(
        Arc::new(key.clone()),
        Arc::new(snapshot_for(&key, RevocationStatus::Good)),
    )
    .expect("spki")
    .with_clock(Arc::new(|| NOW));
    let cfg = ServerConfig {
        health_poll_interval: Duration::from_secs(60),
        ..ServerConfig::default()
    };
    tokio::spawn(serve_with_config(
        listener,
        service.clone(),
        cfg,
        std::future::pending(),
    ));
    let client = SessionEvidenceServiceClient::connect(format!("http://{addr}"))
        .await
        .expect("conn");
    let health_ch = Channel::from_shared(format!("http://{addr}"))
        .expect("uri")
        .connect()
        .await
        .expect("health conn");
    (service, client, HealthClient::new(health_ch))
}

fn temp_hwm(tag: &str) -> (std::path::PathBuf, FileHighWaterMarkStore) {
    let dir = std::env::temp_dir().join(format!("sigil-grpc-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let store = FileHighWaterMarkStore::new(dir.join("hwm.json"));
    (dir, store)
}

#[tokio::test]
async fn test_reload_trust_snapshot_rotates_keys_and_refreshes_health() {
    let (key1, key2, root) = (signer(7), signer(8), signer(99));
    let policy = root_policy_for(&root);
    let (dir, mut hwm) = temp_hwm("reload-h");
    let (service, mut client, mut health) = start_reload_server(key1.clone()).await;
    let issued = client
        .issue_session_receipt(issue_request("a-1", b"out"))
        .await
        .expect("issue")
        .into_inner();
    let v2 = sign_snapshot_for(
        vec![
            trusted_entry(&key1, RevocationStatus::Good),
            trusted_entry(&key2, RevocationStatus::Good),
        ],
        2,
        5_000,
        &root,
    );
    assert_eq!(
        service.reload_trust_snapshot(&v2, &policy, &mut hwm, NOW),
        Ok(2)
    );
    assert_eq!(service.trust_snapshot().keys.len(), 2);

    let v3 = sign_snapshot_for(
        vec![
            trusted_entry(&key1, RevocationStatus::Revoked),
            trusted_entry(&key2, RevocationStatus::Good),
        ],
        3,
        5_000,
        &root,
    );
    assert_eq!(
        service.reload_trust_snapshot(&v3, &policy, &mut hwm, NOW),
        Ok(3)
    );
    tokio::time::sleep(Duration::from_millis(30)).await;
    let h_req = HealthCheckRequest {
        service: String::new(),
    };
    let h_res = health.check(h_req).await.expect("h").into_inner();
    assert_eq!(h_res.status, ServingStatus::NotServing as i32);
    let ver = client
        .verify_session_receipt(verify_request(issued.receipt_json, b"out", "a-1"))
        .await
        .expect("v")
        .into_inner();
    assert!(ver.reasons.iter().any(|r| r.code == "key_revoked"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_reload_trust_snapshot_rejects_rollback_and_expired() {
    let (key1, root) = (signer(7), signer(99));
    let policy = root_policy_for(&root);
    let (dir, mut hwm) = temp_hwm("reload-rb");
    let service = SessionEvidence::from_p384(
        Arc::new(key1.clone()),
        Arc::new(snapshot_for(&key1, RevocationStatus::Good)),
    )
    .expect("spki");

    let v2 = sign_snapshot_for(
        vec![trusted_entry(&key1, RevocationStatus::Good)],
        2,
        5_000,
        &root,
    );
    assert_eq!(
        service.reload_trust_snapshot(&v2, &policy, &mut hwm, NOW),
        Ok(2)
    );
    let v1_rollback = sign_snapshot_for(
        vec![trusted_entry(&key1, RevocationStatus::Good)],
        1,
        5_000,
        &root,
    );
    assert_eq!(
        service.reload_trust_snapshot(&v1_rollback, &policy, &mut hwm, NOW),
        Err(TrustError::RollbackDetected {
            current: 2,
            candidate: 1
        })
    );
    let v3_expired = sign_snapshot_for(
        vec![trusted_entry(&key1, RevocationStatus::Good)],
        3,
        NOW - 1,
        &root,
    );
    assert!(matches!(
        service.reload_trust_snapshot(&v3_expired, &policy, &mut hwm, NOW),
        Err(TrustError::SnapshotExpired { .. })
    ));
    assert_eq!(hwm.current(), Ok(Some(2)));
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn test_issue_fails_closed_when_signer_revoked_after_reload() {
    let (key1, root) = (signer(7), signer(99));
    let policy = root_policy_for(&root);
    let (dir, mut hwm) = temp_hwm("issue-revoked");
    let (service, mut client, _) = start_reload_server(key1.clone()).await;
    assert!(
        client
            .issue_session_receipt(issue_request("a-1", b"out"))
            .await
            .is_ok()
    );
    let v2_revoked = sign_snapshot_for(
        vec![trusted_entry(&key1, RevocationStatus::Revoked)],
        2,
        5_000,
        &root,
    );
    assert_eq!(
        service.reload_trust_snapshot(&v2_revoked, &policy, &mut hwm, NOW),
        Ok(2)
    );
    for attempt in ["a-2", "a-1"] {
        let status = client
            .issue_session_receipt(issue_request(attempt, b"out"))
            .await
            .expect_err("revoked signer must reject both new and cached issuances");
        assert_eq!(status.code(), Code::FailedPrecondition);
    }
    let _ = std::fs::remove_dir_all(&dir);
}
