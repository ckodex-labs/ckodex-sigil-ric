//! Negative leakage and default-off tests for allowlisted gRPC telemetry.

use der::asn1::{BitString, Ia5String, OctetString, UtcTime};
use der::{Decode as _, Encode as _};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
};
use p384::ecdsa::SigningKey as P384SigningKey;
use p384::pkcs8::der::pem;
use p384::pkcs8::{EncodePrivateKey as _, EncodePublicKey as _};
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner, sha384_hex};
use sigil_grpc::proto::session_evidence_service_client::SessionEvidenceServiceClient;
use sigil_grpc::proto::{self, IssueSessionReceiptRequest, VerifySessionReceiptRequest};
use sigil_grpc::{
    ListenPolicy, MemoryEventSink, MtlsConfig, PeerAuthzPolicy, PeerPermissions, ServerConfig,
    SessionEvidence, TelemetryConfig, TelemetryRecorder, serve_with_config,
};
use sigil_session::{
    FileHighWaterMarkStore, RevocationStatus, RootTrustKey, SignedTrustSnapshot, TrustRootPolicy,
    TrustSnapshot, TrustedKey, spki_key_id_for_signer,
};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tonic::Code;
use tonic::transport::{Certificate, Channel, ClientTlsConfig, Identity};
use x509_cert::certificate::Version;
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};

const NOW: u64 = 1_500;
const CANARIES: [&str; 6] = [
    "CANARY_TENANT_SECRET",
    "CANARY_SESSION_SECRET",
    "CANARY_CALLER_SECRET",
    "CANARY_ARTIFACT_SECRET",
    "CANARY_TURN_SECRET",
    "CANARY_ATTEMPT_SECRET",
];
const ALLOWED_KEYS: [&str; 12] = [
    "ts_unix",
    "event",
    "rpc",
    "status_code",
    "disposition",
    "rejection_code",
    "latency_us",
    "key_id",
    "snapshot_version",
    "idempotency_hit",
    "mtls_enabled",
    "error_kind",
];

fn signer(seed: u8) -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("valid scalar")
}

fn make_snapshot(key: &EcdsaP384Signer, version: u64) -> TrustSnapshot {
    TrustSnapshot {
        snapshot_id: "snap-telemetry".into(),
        version,
        issued_at_unix: 1_000,
        expires_unix: 5_000,
        max_age_secs: 3_600,
        keys: vec![TrustedKey {
            key_id: key.key_id(),
            spki_key_id: spki_key_id_for_signer(key).expect("spki"),
            algorithm: key.algorithm(),
            public_key: key.public_key_pem().expect("pem"),
            revocation: RevocationStatus::Good,
            valid_from_unix: 900,
            valid_until_unix: Some(10_000),
            revoked_at_unix: None,
        }],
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

fn canary_issue_request(artifact: &[u8]) -> IssueSessionReceiptRequest {
    IssueSessionReceiptRequest {
        tenant_id: CANARIES[0].into(),
        session_id: CANARIES[1].into(),
        turn_id: CANARIES[4].into(),
        attempt_id: CANARIES[5].into(),
        artifact_role: proto::ArtifactRole::Original as i32,
        artifact: artifact.to_vec(),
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
        caller_identity: Some(CANARIES[2].into()),
    }
}

fn canary_verify_request(receipt_json: Vec<u8>, artifact: &[u8]) -> VerifySessionReceiptRequest {
    VerifySessionReceiptRequest {
        receipt_json,
        artifact: artifact.to_vec(),
        expected_tenant_id: Some(CANARIES[0].into()),
        expected_session_id: Some(CANARIES[1].into()),
        expected_turn_id: Some(CANARIES[4].into()),
        expected_attempt_id: Some(CANARIES[5].into()),
    }
}

fn assert_zero_leakage(lines: &[String], prom: &str) {
    assert!(!lines.is_empty(), "expected telemetry lines");
    for line in lines {
        let parsed: serde_json::Value = serde_json::from_str(line).expect("valid json");
        let obj = parsed.as_object().expect("json object");
        assert!(obj.contains_key("ts_unix") && obj.contains_key("event"));
        for key in obj.keys() {
            assert!(ALLOWED_KEYS.contains(&key.as_str()), "bad key `{key}`");
        }
        for canary in CANARIES {
            assert!(!line.contains(canary), "leaked `{canary}` in `{line}`");
        }
    }
    for canary in CANARIES {
        assert!(!prom.contains(canary), "leaked `{canary}` in prom");
    }
}

fn oid(raw: &str) -> der::asn1::ObjectIdentifier {
    der::asn1::ObjectIdentifier::new_unwrap(raw)
}

fn ext(id: &str, critical: bool, der_bytes: Vec<u8>) -> Extension {
    Extension {
        extn_id: oid(id),
        critical,
        extn_value: OctetString::new(der_bytes).expect("oct"),
    }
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

fn make_cert_der_pem(
    serial: u8,
    subject: &str,
    spki: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
    ca_key: &P256SigningKey,
) -> Vec<u8> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    let alg = AlgorithmIdentifierOwned {
        oid: oid("1.2.840.10045.4.3.2"),
        parameters: None,
    };
    let tbs = RawTbs {
        version: Version::V3,
        serial_number: SerialNumber::new(&[serial]).expect("serial"),
        signature: alg.clone(),
        issuer: Name::from_str("CN=sigil-test-ca").expect("issuer"),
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
    let sig: P256Signature = ca_key.sign(&tbs.to_der().expect("tbs der"));
    let der = RawCert {
        tbs_certificate: tbs,
        signature_algorithm: alg,
        signature: BitString::new(0, sig.to_der().as_bytes().to_vec()).expect("bit"),
    }
    .to_der()
    .expect("der");
    pem::encode_string("CERTIFICATE", p384::pkcs8::LineEnding::LF, &der)
        .expect("pem")
        .into_bytes()
}

fn leaf_cert_pem(
    serial: u8,
    subject: &str,
    san: GeneralName,
    eku_oid: &str,
    seed: u8,
    ca_key: &P256SigningKey,
) -> (Vec<u8>, Vec<u8>) {
    let key = P384SigningKey::from_slice(&[seed; 48]).expect("p384 key");
    let spki = SubjectPublicKeyInfoOwned::from_der(
        key.verifying_key()
            .to_public_key_der()
            .expect("spki")
            .as_bytes(),
    )
    .expect("spki");
    let exts = vec![
        ext(
            "2.5.29.15",
            true,
            KeyUsage(KeyUsages::DigitalSignature.into())
                .to_der()
                .expect("ku"),
        ),
        ext(
            "2.5.29.37",
            false,
            ExtendedKeyUsage(vec![oid(eku_oid)]).to_der().expect("eku"),
        ),
        ext("2.5.29.17", false, vec![san].to_der().expect("san")),
    ];
    let key_pem = key
        .to_pkcs8_pem(p384::pkcs8::LineEnding::LF)
        .expect("pem")
        .as_bytes()
        .to_vec();
    (
        make_cert_der_pem(serial, subject, spki, exts, ca_key),
        key_pem,
    )
}

fn ca_bundle(ca_key: &P256SigningKey) -> Vec<u8> {
    let spki = SubjectPublicKeyInfoOwned::from_der(
        ca_key
            .verifying_key()
            .to_public_key_der()
            .expect("spki")
            .as_bytes(),
    )
    .expect("spki");
    let exts = vec![
        ext(
            "2.5.29.19",
            true,
            BasicConstraints {
                ca: true,
                path_len_constraint: Some(1),
            }
            .to_der()
            .expect("bc"),
        ),
        ext(
            "2.5.29.15",
            true,
            KeyUsage(KeyUsages::KeyCertSign.into())
                .to_der()
                .expect("ku"),
        ),
    ];
    make_cert_der_pem(1, "CN=sigil-test-ca", spki, exts, ca_key)
}

fn build_mtls_bundle() -> (MtlsConfig, Vec<u8>, Vec<u8>, String) {
    let ca_key = P256SigningKey::from_slice(&[11u8; 32]).expect("ca key");
    let ca_pem = ca_bundle(&ca_key);
    let (srv_cert, srv_key) = leaf_cert_pem(
        2,
        "CN=localhost",
        GeneralName::DnsName(Ia5String::new("localhost").expect("dns")),
        "1.3.6.1.5.5.7.3.1",
        31,
        &ca_key,
    );
    let client_uri = format!("spiffe://sigil.local/{}", CANARIES[2]);
    let (cli_cert, cli_key) = leaf_cert_pem(
        3,
        &format!("CN={}", CANARIES[2]),
        GeneralName::UniformResourceIdentifier(Ia5String::new(&client_uri).expect("uri")),
        "1.3.6.1.5.5.7.3.2",
        41,
        &ca_key,
    );
    let mtls = MtlsConfig {
        server_cert_pem: srv_cert,
        server_key_pem: srv_key,
        client_ca_pem: ca_pem,
    };
    (mtls, cli_cert, cli_key, client_uri)
}

async fn trigger_mtls_authz_denied(key: &EcdsaP384Signer, recorder: Arc<TelemetryRecorder>) {
    let (mtls, cli_cert, cli_key, client_uri) = build_mtls_bundle();
    let peers = BTreeMap::from([(
        client_uri,
        PeerPermissions {
            can_issue: true,
            can_verify: true,
            tenants: BTreeSet::from(["allowed-other-tenant".to_string()]),
        },
    )]);
    let (addr, tls) = spawn_mtls_server(key, recorder, peers, mtls, (cli_cert, cli_key)).await;
    let ch = Channel::from_shared(format!("https://{addr}"))
        .expect("uri")
        .tls_config(tls)
        .expect("tls")
        .connect()
        .await
        .expect("conn");
    let err = SessionEvidenceServiceClient::new(ch)
        .issue_session_receipt(canary_issue_request(b"CANARY_ARTIFACT_SECRET"))
        .await
        .expect_err("denied");
    assert_eq!(err.code(), Code::PermissionDenied);
}

async fn spawn_mtls_server(
    key: &EcdsaP384Signer,
    recorder: Arc<TelemetryRecorder>,
    peers: BTreeMap<String, PeerPermissions>,
    mtls: MtlsConfig,
    client_pem: (Vec<u8>, Vec<u8>),
) -> (std::net::SocketAddr, ClientTlsConfig) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service =
        SessionEvidence::from_p384(Arc::new(key.clone()), Arc::new(make_snapshot(key, 1)))
            .expect("spki")
            .with_clock(Arc::new(|| NOW))
            .with_authz_policy(PeerAuthzPolicy { peers })
            .with_telemetry(recorder);
    let tls = ClientTlsConfig::new()
        .domain_name("localhost")
        .ca_certificate(Certificate::from_pem(mtls.client_ca_pem.clone()))
        .identity(Identity::from_pem(client_pem.0, client_pem.1));
    tokio::spawn(serve_with_config(
        listener,
        service,
        ServerConfig {
            listen_policy: ListenPolicy::MutualTls(mtls),
            ..ServerConfig::default()
        },
        std::future::pending(),
    ));
    (addr, tls)
}

async fn start_plaintext_server(
    key: &EcdsaP384Signer,
    recorder: Arc<TelemetryRecorder>,
) -> (SessionEvidence, SessionEvidenceServiceClient<Channel>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let service =
        SessionEvidence::from_p384(Arc::new(key.clone()), Arc::new(make_snapshot(key, 1)))
            .expect("spki")
            .with_clock(Arc::new(|| NOW))
            .with_telemetry(recorder);
    tokio::spawn(serve_with_config(
        listener,
        service.clone(),
        ServerConfig::default(),
        std::future::pending(),
    ));
    let client = SessionEvidenceServiceClient::connect(format!("http://{addr}"))
        .await
        .expect("conn");
    (service, client)
}

async fn drive_issue_and_verify(client: &mut SessionEvidenceServiceClient<Channel>) {
    let artifact = b"CANARY_ARTIFACT_SECRET payload";
    let issued = client
        .issue_session_receipt(canary_issue_request(artifact))
        .await
        .expect("issue ok")
        .into_inner();
    let hit = client
        .issue_session_receipt(canary_issue_request(artifact))
        .await
        .expect("idempotent hit")
        .into_inner();
    assert_eq!(issued.receipt_digest, hit.receipt_digest);
    let conflict = client
        .issue_session_receipt(canary_issue_request(b"CANARY_ARTIFACT_SECRET conflict"))
        .await
        .expect_err("conflict");
    assert_eq!(conflict.code(), Code::AlreadyExists);

    let ok_v = client
        .verify_session_receipt(canary_verify_request(issued.receipt_json.clone(), artifact))
        .await
        .expect("verify valid")
        .into_inner();
    assert_eq!(ok_v.disposition, proto::Disposition::Accept as i32);
    let bad_v = client
        .verify_session_receipt(canary_verify_request(
            issued.receipt_json,
            b"CANARY_ARTIFACT_SECRET tampered",
        ))
        .await
        .expect("verify tampered")
        .into_inner();
    assert_eq!(bad_v.disposition, proto::Disposition::Reject as i32);
}

fn drive_trust_reload(
    service: &SessionEvidence,
    key: &EcdsaP384Signer,
    root: &EcdsaP384Signer,
    tag: &str,
    expect_rollback: bool,
) {
    let hwm_dir = std::env::temp_dir().join(format!("sigil-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&hwm_dir);
    let mut hwm = FileHighWaterMarkStore::new(hwm_dir.join("hwm.json"));
    let policy = root_policy_for(root);
    let v2 = SignedTrustSnapshot::sign(&make_snapshot(key, 2), &[root]).expect("sign v2");
    assert_eq!(
        service.reload_trust_snapshot(&v2, &policy, &mut hwm, NOW),
        Ok(2)
    );
    if expect_rollback {
        let v1 = SignedTrustSnapshot::sign(&make_snapshot(key, 1), &[root]).expect("sign v1");
        assert!(
            service
                .reload_trust_snapshot(&v1, &policy, &mut hwm, NOW)
                .is_err()
        );
    }
    let _ = std::fs::remove_dir_all(&hwm_dir);
}

#[tokio::test]
async fn negative_leakage_across_issue_verify_authz_and_reload() {
    let (key, root) = (signer(7), signer(99));
    let sink = Arc::new(MemoryEventSink::new());
    let cfg = TelemetryConfig {
        json_logs: true,
        metrics_enabled: true,
    };
    let recorder = Arc::new(TelemetryRecorder::new(cfg, sink.clone()));
    let (service, mut client) = start_plaintext_server(&key, Arc::clone(&recorder)).await;
    drive_issue_and_verify(&mut client).await;
    trigger_mtls_authz_denied(&key, Arc::clone(&recorder)).await;
    drive_trust_reload(&service, &key, &root, "leak", true);

    let prom = service.render_prometheus().expect("prometheus enabled");
    assert_zero_leakage(&sink.lines(), &prom);
    let s = service.metrics_snapshot().expect("snapshot");
    assert_eq!(
        (
            s.issue_ok_total,
            s.issue_idempotent_hits_total,
            s.issue_error_total,
            s.verify_accept_total
        ),
        (2, 1, 2, 1)
    );
    assert_eq!(
        (
            s.verify_reject_total,
            s.authz_denied_total,
            s.trust_reload_ok_total,
            s.trust_reload_error_total
        ),
        (1, 1, 1, 1)
    );
    assert!(prom.contains("sigil_grpc_rpc_duration_seconds_bucket{le=\"+Inf\"} 6"));
}

#[tokio::test]
async fn default_telemetry_config_emits_zero_logs_and_no_metrics() {
    assert_eq!(
        TelemetryConfig::default(),
        TelemetryConfig {
            json_logs: false,
            metrics_enabled: false
        }
    );
    let (key, root) = (signer(7), signer(99));
    let sink = Arc::new(MemoryEventSink::new());
    let recorder = Arc::new(TelemetryRecorder::new(
        TelemetryConfig::default(),
        sink.clone(),
    ));
    let (service, mut client) = start_plaintext_server(&key, recorder).await;
    let issued = client
        .issue_session_receipt(canary_issue_request(b"CANARY_ARTIFACT_SECRET"))
        .await
        .expect("issue")
        .into_inner();
    let _ = client
        .verify_session_receipt(canary_verify_request(
            issued.receipt_json,
            b"CANARY_ARTIFACT_SECRET",
        ))
        .await
        .expect("verify");
    drive_trust_reload(&service, &key, &root, "default-off", false);

    assert!(sink.lines().is_empty());
    assert!(service.metrics_snapshot().is_none());
    assert!(service.render_prometheus().is_none());
}
