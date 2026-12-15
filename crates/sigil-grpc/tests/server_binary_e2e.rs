//! End-to-end daemon test spawning the compiled `sigil-session-server` binary
//! with PBES2-encrypted PKCS#8 key custody, mTLS + `PeerAuthzPolicy`,
//! `tonic-health`, SIGHUP trust-snapshot hot-reload, and Prometheus metrics.

use der::asn1::{BitString, Ia5String, OctetString, UtcTime};
use der::{Decode as _, Encode as _};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
};
use p384::ecdsa::SigningKey as P384SigningKey;
use p384::pkcs8::EncodePublicKey as _;
use p384::pkcs8::der::pem;
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner};
use sigil_grpc::proto::session_evidence_service_client::SessionEvidenceServiceClient;
use sigil_grpc::proto::{self, IssueSessionReceiptRequest, VerifySessionReceiptRequest};
use sigil_session::{
    RevocationStatus, RootTrustKey, SignedSessionReceipt, SignedTrustSnapshot, TrustRootPolicy,
    TrustSnapshot, TrustedKey, spki_key_id_for_signer,
};
use std::fs;
use std::io::{BufRead as _, BufReader};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::str::FromStr as _;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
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

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "sigil-bin-e2e-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).expect("create tempdir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs()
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

fn sign_cert(
    serial: u8,
    subject: &str,
    issuer: &str,
    spki: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
    issuer_key: &P256SigningKey,
) -> X509Certificate {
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

    let now = now_secs();
    let alg = AlgorithmIdentifierOwned {
        oid: oid("1.2.840.10045.4.3.2"),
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
                UtcTime::from_unix_duration(Duration::from_secs(now + 86_400)).expect("t1"),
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

fn p384_leaf(
    serial: u8,
    cn: &str,
    san: GeneralName,
    eku_oid: &str,
    seed: u8,
    ca_key: &P256SigningKey,
) -> (Vec<u8>, Vec<u8>) {
    let key = P384SigningKey::from_slice(&[seed; 48]).expect("p384 leaf key");
    let cert = sign_cert(
        serial,
        cn,
        "CN=sigil-e2e-ca",
        p384_spki(&key),
        leaf_extensions(vec![san], eku_oid),
        ca_key,
    );
    let key_pem = p384::pkcs8::EncodePrivateKey::to_pkcs8_pem(&key, p384::pkcs8::LineEnding::LF)
        .expect("leaf key pem")
        .as_bytes()
        .to_vec();
    (cert_pem(&cert), key_pem)
}

fn write_mtls_pki(dir: &Path) -> (PathBuf, PathBuf, PathBuf, Vec<u8>, Vec<u8>, Vec<u8>) {
    let ca_key = P256SigningKey::from_slice(&[17u8; 32]).expect("ca key");
    let ca = sign_cert(
        1,
        "CN=sigil-e2e-ca",
        "CN=sigil-e2e-ca",
        p256_spki(&ca_key),
        ca_extensions(),
        &ca_key,
    );
    let (srv_cert, srv_key) = p384_leaf(
        2,
        "CN=localhost",
        GeneralName::DnsName(Ia5String::new("localhost").expect("dns")),
        "1.3.6.1.5.5.7.3.1",
        31,
        &ca_key,
    );
    let (gw_cert, gw_key_pem) = p384_leaf(
        3,
        "CN=mtls-gateway",
        GeneralName::UniformResourceIdentifier(
            Ia5String::new("spiffe://sigil.local/mtls-gateway").expect("uri"),
        ),
        "1.3.6.1.5.5.7.3.2",
        41,
        &ca_key,
    );
    let (ca_path, srv_cert_path, srv_key_path) = (
        dir.join("ca.pem"),
        dir.join("server.crt.pem"),
        dir.join("server.key.pem"),
    );
    let ca_pem = cert_pem(&ca);
    fs::write(&ca_path, &ca_pem).expect("write ca");
    fs::write(&srv_cert_path, srv_cert).expect("write srv cert");
    fs::write(&srv_key_path, srv_key).expect("write srv key");
    (
        srv_cert_path,
        srv_key_path,
        ca_path,
        ca_pem,
        gw_cert,
        gw_key_pem,
    )
}

fn write_signed_snapshot(
    path: &Path,
    version: u64,
    keys: &[&EcdsaP384Signer],
    root: &EcdsaP384Signer,
    now: u64,
) {
    let trusted = keys
        .iter()
        .map(|k| TrustedKey {
            key_id: k.key_id(),
            spki_key_id: spki_key_id_for_signer(k).expect("spki"),
            algorithm: k.algorithm(),
            public_key: k.public_key_pem().expect("pub"),
            revocation: RevocationStatus::Good,
            valid_from_unix: now - 600,
            valid_until_unix: Some(now + 7200),
            revoked_at_unix: None,
        })
        .collect();
    let snap = TrustSnapshot {
        snapshot_id: format!("e2e-snap-v{version}"),
        version,
        issued_at_unix: now - 60,
        expires_unix: now + 3600,
        max_age_secs: 3600,
        keys: trusted,
    };
    let signed = SignedTrustSnapshot::sign(&snap, &[root]).expect("sign snap");
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, signed.to_json().expect("json")).expect("write tmp snap");
    fs::rename(&tmp, path).expect("rename snap");
}

struct ServerFixture {
    signing_key: PathBuf,
    passphrase_file: PathBuf,
    trust_snapshot: PathBuf,
    trust_root: PathBuf,
    state_dir: PathBuf,
    tls_cert: PathBuf,
    tls_key: PathBuf,
    tls_client_ca: PathBuf,
    authz_policy: PathBuf,
    metrics_path: PathBuf,
    signer_v1: EcdsaP384Signer,
    signer_v2: EcdsaP384Signer,
    root: EcdsaP384Signer,
    ca_pem: Vec<u8>,
    gw_cert_pem: Vec<u8>,
    gw_key_pem: Vec<u8>,
}

fn setup_fixture(dir: &Path, now: u64) -> ServerFixture {
    let signer_v1 = EcdsaP384Signer::from_private_key_bytes(&[7u8; 48]).expect("v1");
    let signer_v2 = EcdsaP384Signer::from_private_key_bytes(&[8u8; 48]).expect("v2");
    let root = EcdsaP384Signer::from_private_key_bytes(&[99u8; 48]).expect("root");
    let signing_key = dir.join("signing.enc.pem");
    let passphrase_file = dir.join("signing.pass");
    fs::write(
        &signing_key,
        signer_v1
            .to_encrypted_pkcs8_pem_with_iterations("e2e-passphrase", 10_000)
            .expect("enc pkcs8"),
    )
    .expect("write key");
    fs::write(&passphrase_file, "e2e-passphrase\n").expect("write pass");

    let trust_root = dir.join("trust_root.json");
    let policy = TrustRootPolicy {
        threshold: 1,
        root_keys: vec![RootTrustKey {
            key_id: root.key_id(),
            algorithm: root.algorithm(),
            public_key: root.public_key_pem().expect("root pub"),
        }],
    };
    fs::write(&trust_root, serde_json::to_vec(&policy).expect("json")).expect("write root");
    let trust_snapshot = dir.join("trust_snapshot.json");
    write_signed_snapshot(&trust_snapshot, 1, &[&signer_v1], &root, now);

    let authz_policy = dir.join("authz.json");
    fs::write(
        &authz_policy,
        br#"{"peers":{"spiffe://sigil.local/mtls-gateway":{"can_issue":true,"can_verify":true,"tenants":["tenant-a"]}}}"#,
    )
    .expect("write authz");
    let (tls_cert, tls_key, tls_client_ca, ca_pem, gw_cert_pem, gw_key_pem) = write_mtls_pki(dir);
    ServerFixture {
        signing_key,
        passphrase_file,
        trust_snapshot,
        trust_root,
        state_dir: dir.join("state"),
        tls_cert,
        tls_key,
        tls_client_ca,
        authz_policy,
        metrics_path: dir.join("metrics/prom.txt"),
        signer_v1,
        signer_v2,
        root,
        ca_pem,
        gw_cert_pem,
        gw_key_pem,
    }
}

fn spawn_server(fx: &ServerFixture) -> (ChildGuard, SocketAddr) {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_sigil-session-server"));
    cmd.args([
        "--listen",
        "127.0.0.1:0",
        "--signing-key",
        fx.signing_key.to_str().expect("utf8"),
        "--signing-key-passphrase-file",
        fx.passphrase_file.to_str().expect("utf8"),
        "--trust-snapshot",
        fx.trust_snapshot.to_str().expect("utf8"),
        "--trust-root",
        fx.trust_root.to_str().expect("utf8"),
        "--state-dir",
        fx.state_dir.to_str().expect("utf8"),
        "--tls-cert",
        fx.tls_cert.to_str().expect("utf8"),
        "--tls-key",
        fx.tls_key.to_str().expect("utf8"),
        "--tls-client-ca",
        fx.tls_client_ca.to_str().expect("utf8"),
        "--authz-policy",
        fx.authz_policy.to_str().expect("utf8"),
        "--log-json",
        "--metrics",
        "--metrics-snapshot-path",
        fx.metrics_path.to_str().expect("utf8"),
    ])
    .stdout(Stdio::null())
    .stderr(Stdio::piped());

    let mut child = cmd.spawn().expect("spawn sigil-session-server");
    let stderr = child.stderr.take().expect("stderr");
    let mut reader = BufReader::new(stderr);
    let mut line = String::new();
    let prefix = "sigil-session-server listening on ";
    let addr = loop {
        line.clear();
        let n = reader.read_line(&mut line).expect("read stderr");
        assert!(n > 0, "server exited before listening: {line}");
        if let Some(rest) = line.strip_prefix(prefix) {
            let addr_str = rest.split(" (").next().expect("addr slice").trim();
            break addr_str.parse::<SocketAddr>().expect("SocketAddr");
        }
    };
    std::thread::spawn(move || {
        let mut sink = String::new();
        while reader.read_line(&mut sink).unwrap_or(0) > 0 {
            sink.clear();
        }
    });
    (ChildGuard(Some(child)), addr)
}

async fn connect_mtls(addr: SocketAddr, fx: &ServerFixture) -> Channel {
    let tls = ClientTlsConfig::new()
        .domain_name("localhost")
        .ca_certificate(Certificate::from_pem(&fx.ca_pem))
        .identity(Identity::from_pem(&fx.gw_cert_pem, &fx.gw_key_pem));
    Channel::from_shared(format!("https://{addr}"))
        .expect("uri")
        .tls_config(tls)
        .expect("tls config")
        .connect()
        .await
        .expect("connect mtls")
}

fn issue_req(tenant: &str, attempt: &str, payload: &[u8]) -> IssueSessionReceiptRequest {
    IssueSessionReceiptRequest {
        tenant_id: tenant.into(),
        session_id: "sess-e2e".into(),
        turn_id: "turn-1".into(),
        attempt_id: attempt.into(),
        artifact_role: proto::ArtifactRole::Original as i32,
        effective_input_digest: "e".repeat(96),
        model_id: "model-e2e".into(),
        runtime_id: "runtime-e2e".into(),
        terminal_status: proto::TerminalStatus::Completed as i32,
        parent: None,
        representation_receipt_digest: None,
        evidence_claims: vec![proto::EvidenceClaim {
            kind: proto::EvidenceKind::GatewayObserved as i32,
            verifier_id: "e2e-gw".into(),
            result_digest: None,
            tier: proto::TrustTier::Affirming as i32,
        }],
        artifact: payload.to_vec(),
        caller_identity: Some("spoofed://client-input".into()),
    }
}

#[cfg(unix)]
fn send_signal(pid: u32, sig: &str) {
    let ok = Command::new("kill")
        .args([sig, &pid.to_string()])
        .status()
        .expect("run kill")
        .success();
    assert!(ok, "kill {sig} {pid} failed");
}

#[cfg(unix)]
async fn wait_exit_zero(child: &mut Child, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            assert!(status.success(), "server exited non-zero: {status}");
            return;
        }
        assert!(Instant::now() < deadline, "server timed out exiting");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

#[cfg(unix)]
async fn exercise_sighup_and_shutdown(fx: &ServerFixture, child_guard: &mut ChildGuard, now: u64) {
    write_signed_snapshot(
        &fx.trust_snapshot,
        2,
        &[&fx.signer_v1, &fx.signer_v2],
        &fx.root,
        now,
    );
    let child = child_guard.0.as_mut().expect("child alive");
    let pid = child.id();
    send_signal(pid, "-HUP");
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let text = fs::read_to_string(&fx.metrics_path).unwrap_or_default();
        if text.contains("sigil_grpc_trust_reload_total{outcome=\"ok\"} 1") {
            break;
        }
        assert!(Instant::now() < deadline, "SIGHUP metrics not observed");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    send_signal(pid, "-TERM");
    wait_exit_zero(child, Duration::from_secs(5)).await;
    child_guard.0 = None;
}

#[tokio::test]
async fn live_server_binary_mtls_encrypted_key_sighup_and_sigterm() {
    let dir = TempDirGuard::new("daemon");
    let now = now_secs();
    let fx = setup_fixture(&dir.0, now);
    let (mut child_guard, addr) = spawn_server(&fx);
    let channel = connect_mtls(addr, &fx).await;

    let mut health = HealthClient::new(channel.clone());
    let status = health
        .check(HealthCheckRequest {
            service: String::new(),
        })
        .await
        .expect("health check")
        .into_inner();
    assert_eq!(status.status, ServingStatus::Serving as i32);

    let mut client = SessionEvidenceServiceClient::new(channel);
    let issued = client
        .issue_session_receipt(issue_req("tenant-a", "att-1", b"daemon-artifact"))
        .await
        .expect("issue")
        .into_inner();
    let receipt = SignedSessionReceipt::from_json(&issued.receipt_json).expect("receipt json");
    assert_eq!(
        receipt.body.caller_identity.as_deref(),
        Some("spiffe://sigil.local/mtls-gateway")
    );

    let verify = client
        .verify_session_receipt(VerifySessionReceiptRequest {
            receipt_json: issued.receipt_json,
            artifact: b"daemon-artifact".to_vec(),
            expected_tenant_id: Some("tenant-a".into()),
            expected_session_id: Some("sess-e2e".into()),
            expected_turn_id: Some("turn-1".into()),
            expected_attempt_id: Some("att-1".into()),
        })
        .await
        .expect("verify")
        .into_inner();
    assert_eq!(verify.disposition, proto::Disposition::Accept as i32);

    let denied = client
        .issue_session_receipt(issue_req("tenant-b", "att-2", b"x"))
        .await
        .expect_err("tenant-b denied");
    assert_eq!(denied.code(), Code::PermissionDenied);
    drop((client, health));
    tokio::task::yield_now().await;

    #[cfg(unix)]
    exercise_sighup_and_shutdown(&fx, &mut child_guard, now).await;
}
