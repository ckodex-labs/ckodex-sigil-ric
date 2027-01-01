use super::*;
use sigil_grpc::{
    DEFAULT_TELEMETRY_QUEUE_CAPACITY, MAX_TELEMETRY_QUEUE_CAPACITY, MemoryEventSink,
    TelemetryConfig,
};
use sigil_session::{
    RevocationStatus, RootTrustKey, TrustSnapshot, TrustedKey, spki_key_id_for_signer,
};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};

struct TestDir(PathBuf);
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn temp_dir() -> TestDir {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "sigil-main-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).expect("dir");
    TestDir(dir)
}

fn signer(seed: u8) -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[seed; 48]).expect("scalar")
}

fn write_fixture(
    dir: &Path,
    signing: &EcdsaP384Signer,
    snap_key: &EcdsaP384Signer,
    root: &EcdsaP384Signer,
    version: u64,
    rev: RevocationStatus,
) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let (k, r, s, st) = (
        dir.join("signing.pem"),
        dir.join("trust_root.json"),
        dir.join("snap.json"),
        dir.join("state"),
    );
    fs::write(&k, signing.to_pkcs8_pem().expect("pem")).expect("key");
    let policy = TrustRootPolicy {
        threshold: 1,
        root_keys: vec![sigil_session::RootTrustKey {
            key_id: root.key_id(),
            algorithm: root.algorithm(),
            public_key: root.public_key_pem().expect("pem"),
        }],
    };
    fs::write(&r, serde_json::to_vec(&policy).expect("policy")).expect("root");
    let snap = TrustSnapshot {
        snapshot_id: "snap-main".into(),
        version,
        issued_at_unix: 1_000,
        expires_unix: 5_000,
        max_age_secs: 3_600,
        keys: vec![TrustedKey {
            key_id: snap_key.key_id(),
            spki_key_id: spki_key_id_for_signer(snap_key).expect("spki"),
            algorithm: snap_key.algorithm(),
            public_key: snap_key.public_key_pem().expect("pem"),
            revocation: rev,
            valid_from_unix: 900,
            valid_until_unix: Some(5_000),
            revoked_at_unix: None,
        }],
    };
    fs::write(
        &s,
        SignedTrustSnapshot::sign(&snap, &[root])
            .expect("sign")
            .to_json()
            .expect("json"),
    )
    .expect("snap");
    (k, s, r, st)
}

#[test]
fn startup_succeeds_and_refuses_invalid_or_rollback() {
    let dir = temp_dir();
    let (key, other, root) = (signer(7), signer(8), signer(99));
    let (k, s2, r, st) = write_fixture(&dir.0, &key, &key, &root, 2, RevocationStatus::Good);
    let b = CryptoBackend::PureRust;
    assert!(load_startup_state(&k, None, b, &s2, &r, &st, 5_001).is_err());
    assert!(load_startup_state(&k, None, b, &s2, &r, &st, 999).is_err());
    assert!(load_startup_state(&k, None, b, &s2, &r, &st, 1_500).is_ok());
    for (snap_k, v, rev) in [
        (&key, 1, RevocationStatus::Good),
        (&key, 3, RevocationStatus::Revoked),
        (&other, 3, RevocationStatus::Good),
    ] {
        let (_, s, _, _) = write_fixture(&dir.0, &key, snap_k, &root, v, rev);
        assert!(load_startup_state(&k, None, b, &s, &r, &st, 1_500).is_err());
    }
}

#[test]
fn startup_supports_encrypted_pkcs8_and_crypto_backend() {
    let dir = temp_dir();
    let (key, root) = (signer(11), signer(99));
    let (k, s1, r, st) = write_fixture(&dir.0, &key, &key, &root, 1, RevocationStatus::Good);
    let enc_pem = key
        .to_encrypted_pkcs8_pem_with_iterations("grpc-secret-pass", 10_000)
        .expect("encrypt pem");
    let (enc_k, pass_file, wrong_pass) = (
        dir.0.join("enc.pem"),
        dir.0.join("pass.txt"),
        dir.0.join("wrong.txt"),
    );
    fs::write(&enc_k, &enc_pem).expect("enc");
    fs::write(&pass_file, "grpc-secret-pass\n").expect("pass");
    fs::write(&wrong_pass, "wrong-pass\n").expect("wrong");
    let b = CryptoBackend::PureRust;
    assert!(load_startup_state(&enc_k, None, b, &s1, &r, &st, 1_500).is_err());
    assert!(load_startup_state(&enc_k, Some(&wrong_pass), b, &s1, &r, &st, 1_500).is_err());
    assert!(load_startup_state(&k, Some(&pass_file), b, &s1, &r, &st, 1_500).is_err());
    assert!(load_startup_state(&enc_k, Some(&pass_file), b, &s1, &r, &st, 1_500).is_ok());
    let aws_res = load_startup_state(
        &enc_k,
        Some(&pass_file),
        CryptoBackend::AwsLc,
        &s1,
        &r,
        &st,
        1_500,
    );
    assert_eq!(aws_res.is_ok(), cfg!(feature = "aws-lc-p384"));
}

fn default_test_args(dir: &Path) -> Args {
    Args {
        listen: "127.0.0.1:50061".parse().expect("addr"),
        #[cfg(unix)]
        listen_unix: None,
        sovereign: false,
        signing_key: dir.join("k.pem"),
        signing_key_passphrase_file: None,
        crypto_backend: CryptoBackend::PureRust,
        trust_snapshot: dir.join("s.json"),
        trust_root: dir.join("r.json"),
        state_dir: dir.join("st"),
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        authz_policy: None,
        log_json: false,
        telemetry_queue_capacity: DEFAULT_TELEMETRY_QUEUE_CAPACITY,
        telemetry_socket: None,
        telemetry_socket_peer_uid: None,
        metrics: false,
        metrics_snapshot_path: None,
        metrics_snapshot_interval_secs: 0,
        trust_reload_interval_secs: 0,
    }
}

#[test]
fn security_and_telemetry_config_validation() {
    let dir = temp_dir();
    let mut args = default_test_args(&dir.0);
    assert!(matches!(
        load_security_config(&args).expect("loopback"),
        (ListenPolicy::LoopbackPlaintext, None)
    ));
    let (cfg_off, path_off, async_off) = load_telemetry_config(&args).expect("off");
    assert_eq!((cfg_off, path_off), (TelemetryConfig::default(), None));
    assert!(async_off.is_none());
    args.metrics_snapshot_path = Some(dir.0.join("m.prom"));
    assert!(load_telemetry_config(&args).is_err());
    (args.metrics, args.log_json) = (true, true);
    assert!(load_telemetry_config(&args).is_ok());
    args.authz_policy = Some(dir.0.join("authz.json"));
    assert!(load_security_config(&args).is_err());
    (args.authz_policy, args.tls_cert) = (None, Some(dir.0.join("cert.pem")));
    assert!(load_security_config(&args).is_err());
    (args.tls_key, args.tls_client_ca) = (Some(dir.0.join("key.pem")), Some(dir.0.join("ca.pem")));
    assert!(load_security_config(&args).is_err());
    for f in ["cert.pem", "key.pem", "ca.pem"] {
        fs::write(dir.0.join(f), f.as_bytes()).expect("pem");
    }
    let authz_path = dir.0.join("authz.json");
    fs::write(&authz_path, br#"{"peers":{"spiffe://sigil.local/gw":{"can_issue":true,"can_verify":true,"tenants":["tenant-a"]}}}"#).expect("authz");
    args.authz_policy = Some(authz_path);
    let (policy, authz) = load_security_config(&args).expect("mtls");
    assert!(matches!(policy, ListenPolicy::MutualTls(_)) && authz.is_some());
    let non_loopback: SocketAddr = "0.0.0.0:50061".parse().expect("addr");
    assert!(
        validate_listen_policy(non_loopback, &policy).is_ok()
            && validate_listen_policy(non_loopback, &ListenPolicy::LoopbackPlaintext).is_err()
    );

    // --sovereign rejects loopback plaintext, classical/commercial backends, and unencrypted keys.
    let mut sov_plain = default_test_args(&dir.0);
    sov_plain.sovereign = true;
    sov_plain.crypto_backend = CryptoBackend::MlDsa87;
    sov_plain.signing_key_passphrase_file = Some(dir.0.join("pass.txt"));
    assert!(load_security_config(&sov_plain).is_err());

    let mut sov_classical = args;
    sov_classical.sovereign = true;
    sov_classical.crypto_backend = CryptoBackend::PureRust;
    sov_classical.signing_key_passphrase_file = Some(dir.0.join("pass.txt"));
    assert!(load_security_config(&sov_classical).is_err());

    sov_classical.crypto_backend = CryptoBackend::MlDsa65;
    assert!(load_security_config(&sov_classical).is_err());

    sov_classical.crypto_backend = CryptoBackend::MlDsa87;
    assert!(load_security_config(&sov_classical).is_ok());
}

#[test]
fn telemetry_sidecar_config_validation() {
    let dir = temp_dir();
    let mut args = default_test_args(&dir.0);
    (args.metrics, args.log_json) = (true, true);
    args.metrics_snapshot_path = Some(dir.0.join("m.prom"));
    args.metrics_snapshot_interval_secs = 5;
    assert!(load_telemetry_config(&args).expect("ok").2.is_some());
    args.metrics_snapshot_path = None;
    assert!(load_telemetry_config(&args).is_err());
    args.metrics_snapshot_interval_secs = 0;
    args.telemetry_socket_peer_uid = Some(1000);
    assert!(load_telemetry_config(&args).is_err());
    args.telemetry_socket = Some(dir.0.join("telemetry.sock"));
    assert!(load_telemetry_config(&args).is_ok());
    args.log_json = false;
    assert!(load_telemetry_config(&args).is_err());
    args.log_json = true;
    args.telemetry_queue_capacity = 0;
    assert!(load_telemetry_config(&args).is_err());
    args.telemetry_queue_capacity = MAX_TELEMETRY_QUEUE_CAPACITY + 1;
    assert!(load_telemetry_config(&args).is_err());
}

#[test]
fn cli_flags_parse() {
    let argv = "sigil-session-server --signing-key k.pem --signing-key-passphrase-file p.txt --crypto-backend aws-lc --trust-snapshot s.json --trust-root r.json --state-dir st --log-json --telemetry-queue-capacity 2048 --telemetry-socket /tmp/sigil.sock --telemetry-socket-peer-uid 501 --metrics --metrics-snapshot-path m.prom --metrics-snapshot-interval-secs 15 --trust-reload-interval-secs 30";
    let parsed = Args::try_parse_from(argv.split_whitespace()).expect("cli parse");
    assert_eq!(
        (
            parsed.trust_reload_interval_secs,
            parsed.log_json,
            parsed.metrics,
            parsed.crypto_backend,
            parsed.telemetry_queue_capacity,
            parsed.metrics_snapshot_interval_secs,
            parsed.telemetry_socket_peer_uid,
        ),
        (30, true, true, CryptoBackend::AwsLc, 2048, 15, Some(501),)
    );
    assert_eq!(
        parsed.telemetry_socket,
        Some(PathBuf::from("/tmp/sigil.sock"))
    );
    assert_eq!(
        parsed.signing_key_passphrase_file,
        Some(PathBuf::from("p.txt"))
    );
    assert_eq!(parsed.metrics_snapshot_path, Some(PathBuf::from("m.prom")));
}

#[test]
fn disk_reload_updates_snapshot_and_keeps_active_on_error() {
    let dir = temp_dir();
    let (key, root) = (signer(7), signer(99));
    let (k, s2, r, st) = write_fixture(&dir.0, &key, &key, &root, 2, RevocationStatus::Good);
    let startup = load_startup_state(&k, None, CryptoBackend::PureRust, &s2, &r, &st, 1_500)
        .expect("startup");
    let sink = Arc::new(MemoryEventSink::new());
    let cfg = TelemetryConfig {
        json_logs: true,
        metrics_enabled: true,
    };
    let service = startup
        .service
        .with_clock(Arc::new(|| 1_500))
        .with_telemetry(Arc::new(TelemetryRecorder::new(cfg, sink.clone())));
    let metrics_file = dir.0.join("prom/metrics.prom");
    let (_, s3, _, _) = write_fixture(&dir.0, &key, &key, &root, 3, RevocationStatus::Good);
    let mut target = ReloadTarget {
        service: service.clone(),
        signer_key_id: startup.signer_key_id,
        trust_snapshot: s3.clone(),
        trust_root: r,
        state_dir: st,
        metrics_path: Some(metrics_file.clone()),
    };
    reload_trust_from_disk(&target);
    assert_eq!(service.trust_snapshot().version, 3);
    assert!(
        fs::read_to_string(&metrics_file)
            .expect("prom")
            .contains("sigil_grpc_trust_reload_total{outcome=\"ok\"} 1")
    );
    fs::write(&s3, b"{not json").expect("corrupt");
    target.trust_snapshot = s3;
    reload_trust_from_disk(&target);
    assert_eq!(service.trust_snapshot().version, 3);
    let m = service.metrics_snapshot().expect("metrics");
    assert_eq!(
        (
            m.trust_reload_ok_total,
            m.trust_reload_error_total,
            sink.lines().len()
        ),
        (1, 1, 2)
    );
}

#[derive(der::Sequence)]
struct TestRawTbs {
    #[asn1(context_specific = "0", default = "Default::default")]
    version: x509_cert::certificate::Version,
    serial_number: x509_cert::serial_number::SerialNumber,
    signature: x509_cert::spki::AlgorithmIdentifierOwned,
    issuer: x509_cert::name::Name,
    validity: x509_cert::time::Validity,
    subject: x509_cert::name::Name,
    subject_public_key_info: x509_cert::spki::SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    extensions: Option<Vec<x509_cert::ext::Extension>>,
}

#[derive(der::Sequence)]
struct TestRawCert {
    tbs_certificate: TestRawTbs,
    signature_algorithm: x509_cert::spki::AlgorithmIdentifierOwned,
    signature: der::asn1::BitString,
}

fn build_test_extensions(
    san_bytes: Option<Vec<u8>>,
    include_client_eku: bool,
    ca: bool,
) -> Vec<x509_cert::ext::Extension> {
    use der::Encode as _;
    use der::asn1::{ObjectIdentifier, OctetString};
    use x509_cert::ext::Extension;
    use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage};

    let mut exts = Vec::new();
    if ca {
        exts.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.19"),
            critical: true,
            extn_value: OctetString::new(
                BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                }
                .to_der()
                .expect("bc"),
            )
            .expect("octet"),
        });
    }
    if include_client_eku {
        exts.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.37"),
            critical: false,
            extn_value: OctetString::new(
                ExtendedKeyUsage(vec![ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2")])
                    .to_der()
                    .expect("eku"),
            )
            .expect("octet"),
        });
    }
    if let Some(raw) = san_bytes {
        exts.push(Extension {
            extn_id: ObjectIdentifier::new_unwrap("2.5.29.17"),
            critical: false,
            extn_value: OctetString::new(raw).expect("octet"),
        });
    }
    exts
}

fn build_test_cert_der(
    cn: Option<&str>,
    san_bytes: Option<Vec<u8>>,
    include_client_eku: bool,
    ca: bool,
) -> Vec<u8> {
    use der::asn1::{BitString, ObjectIdentifier, UtcTime};
    use der::{Decode as _, Encode as _};
    use p384::ecdsa::{Signature as P384Sig, SigningKey as P384Key, signature::Signer as _};
    use p384::pkcs8::EncodePublicKey as _;
    use std::str::FromStr as _;
    use std::time::Duration;
    use x509_cert::certificate::Version;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};
    use x509_cert::{name::Name, serial_number::SerialNumber};

    let key = P384Key::from_slice(&[7u8; 48]).expect("p384 key");
    let spki_der = key.verifying_key().to_public_key_der().expect("spki");
    let alg = AlgorithmIdentifierOwned {
        oid: ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3"),
        parameters: None,
    };
    let utc = |s| Time::UtcTime(UtcTime::from_unix_duration(Duration::from_secs(s)).expect("t"));
    let exts = build_test_extensions(san_bytes, include_client_eku, ca);
    let tbs = TestRawTbs {
        version: Version::V3,
        serial_number: SerialNumber::new(&[1]).expect("serial"),
        signature: alg.clone(),
        issuer: Name::from_str("CN=sigil-ca").expect("issuer"),
        validity: Validity::new(utc(1_700_000_000), utc(1_700_086_400)),
        subject: Name::from_str(&cn.map_or_else(|| "O=sigil".into(), |c| format!("CN={c}")))
            .expect("sub"),
        subject_public_key_info: SubjectPublicKeyInfoOwned::from_der(spki_der.as_bytes())
            .expect("spki"),
        extensions: (!exts.is_empty()).then_some(exts),
    };
    let sig: P384Sig = key.sign(&tbs.to_der().expect("tbs"));
    TestRawCert {
        tbs_certificate: tbs,
        signature_algorithm: alg,
        signature: BitString::new(0, sig.to_der().as_bytes().to_vec()).expect("sig"),
    }
    .to_der()
    .expect("cert der")
}

#[test]
fn peer_identity_from_der_rejects_malformed_and_extracts_valid() {
    use der::Encode as _;
    use der::asn1::Ia5String;
    use sigil_grpc::{AuthzError, PeerIdentity};
    use x509_cert::ext::pkix::name::GeneralName;

    let san = vec![GeneralName::UniformResourceIdentifier(
        Ia5String::new("spiffe://sigil.local/gw").expect("ia5"),
    )]
    .to_der()
    .expect("san der");
    let valid_der = build_test_cert_der(Some("gw-cn"), Some(san.clone()), true, false);
    let parsed = PeerIdentity::from_der(&valid_der).expect("valid cert");
    assert_eq!(parsed.subject_cn.as_deref(), Some("gw-cn"));
    assert_eq!(parsed.uri_sans, vec!["spiffe://sigil.local/gw"]);
    assert_eq!(parsed.spki_sha256.len(), 64);
    assert_eq!(parsed.spki_sha384.len(), 96);

    assert!(matches!(
        PeerIdentity::from_der(&build_test_cert_der(
            Some("gw-cn"),
            Some(san.clone()),
            false,
            false
        )),
        Err(AuthzError::InvalidClientCert(_))
    ));
    assert!(matches!(
        PeerIdentity::from_der(&build_test_cert_der(Some("ca"), Some(san), true, true)),
        Err(AuthzError::InvalidClientCert(_))
    ));
    assert!(matches!(
        PeerIdentity::from_der(&[]),
        Err(AuthzError::InvalidClientCert(_))
    ));
    assert!(matches!(
        PeerIdentity::from_der(b"not-der"),
        Err(AuthzError::InvalidClientCert(_))
    ));
    assert!(matches!(
        PeerIdentity::from_der(&valid_der[..valid_der.len() / 2]),
        Err(AuthzError::InvalidClientCert(_))
    ));
    let bad_san_der = build_test_cert_der(Some("gw-cn"), Some(vec![0x30, 0x80, 0xff]), true, false);
    assert!(matches!(
        PeerIdentity::from_der(&bad_san_der),
        Err(AuthzError::InvalidClientCert(_))
    ));
}

#[test]
fn caller_identity_prefers_uri_san_then_subject_cn_then_spki() {
    use sigil_grpc::PeerIdentity;

    let mut id = PeerIdentity {
        subject_cn: Some("gw-cn".into()),
        uri_sans: vec!["spiffe://sigil.local/gw".into()],
        spki_sha256: "ab".repeat(32),
        spki_sha384: "ef".repeat(48),
        uds_uid: None,
        uds_gid: None,
    };
    assert_eq!(id.caller_identity(), "spiffe://sigil.local/gw");

    id.uri_sans = vec!["invalid space uri".into()];
    assert_eq!(id.caller_identity(), "gw-cn");

    id.subject_cn = Some("bad cn".into());
    assert_eq!(id.caller_identity(), format!("spki:{}", "ab".repeat(32)));

    id.subject_cn = None;
    id.uri_sans.clear();
    assert_eq!(id.caller_identity(), format!("spki:{}", "ab".repeat(32)));
}

#[test]
fn peer_authz_policy_lookup_precedence() {
    use sigil_grpc::{PeerAuthzPolicy, PeerIdentity, PeerPermissions};
    use std::collections::{BTreeMap, BTreeSet};

    let perms = |tag: &str| PeerPermissions {
        can_issue: true,
        can_verify: false,
        tenants: BTreeSet::from([tag.to_string()]),
    };
    let spki = "cd".repeat(32);
    let spki384 = "ef".repeat(48);
    let peer = PeerIdentity {
        subject_cn: Some("gw-cn".into()),
        uri_sans: vec!["spiffe://sigil.local/gw".into()],
        spki_sha256: spki.clone(),
        spki_sha384: spki384.clone(),
        uds_uid: None,
        uds_gid: None,
    };
    let mut map = BTreeMap::new();
    map.insert(format!("spki384:{spki384}"), perms("spki384"));
    map.insert(spki.clone(), perms("raw-spki"));
    map.insert(format!("spki:{spki}"), perms("prefixed-spki"));
    map.insert("spiffe://sigil.local/gw".into(), perms("uri-san"));
    map.insert("gw-cn".into(), perms("raw-cn"));
    map.insert("cn:gw-cn".into(), perms("prefixed-cn"));

    let mut policy = PeerAuthzPolicy { peers: map };
    for (removed_key, expected_tag) in [
        (format!("spki384:{spki384}"), "spki384"),
        (spki.clone(), "raw-spki"),
        (format!("spki:{spki}"), "prefixed-spki"),
        ("spiffe://sigil.local/gw".to_string(), "uri-san"),
        ("gw-cn".to_string(), "raw-cn"),
        ("cn:gw-cn".to_string(), "prefixed-cn"),
    ] {
        let found = policy.lookup(&peer).expect("match");
        assert!(found.tenants.contains(expected_tag));
        policy.peers.remove(&removed_key);
    }
    assert!(policy.lookup(&peer).is_none());
}

#[test]
fn rejected_startup_snapshot_does_not_advance_hwm() {
    let dir = temp_dir();
    let (key, root) = (signer(7), signer(99));
    let (k, s5_revoked, r, st) =
        write_fixture(&dir.0, &key, &key, &root, 5, RevocationStatus::Revoked);
    assert!(
        load_startup_state(
            &k,
            None,
            CryptoBackend::PureRust,
            &s5_revoked,
            &r,
            &st,
            1_500
        )
        .is_err()
    );
    assert!(!st.join("trust_snapshot_hwm.json").exists());
    let (_, s2_good, _, _) = write_fixture(&dir.0, &key, &key, &root, 2, RevocationStatus::Good);
    assert!(
        load_startup_state(&k, None, CryptoBackend::PureRust, &s2_good, &r, &st, 1_500).is_ok()
    );
}

fn write_ml_dsa_fixture(
    dir: &Path,
    key: &MlDsa65Signer,
    root: &MlDsa65Signer,
) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let (key_path, pass_path) = (dir.join("mldsa.enc.pem"), dir.join("mldsa.pass"));
    fs::write(
        &key_path,
        key.to_encrypted_pkcs8_pem("pqc-passphrase-2026")
            .expect("enc pem")
            .as_str(),
    )
    .expect("write key");
    fs::write(&pass_path, "pqc-passphrase-2026\n").expect("write pass");
    let snap = TrustSnapshot {
        snapshot_id: "snap-pqc".into(),
        version: 1,
        issued_at_unix: 1_000,
        expires_unix: 2_000,
        max_age_secs: 1_000,
        keys: vec![TrustedKey {
            key_id: key.key_id(),
            spki_key_id: spki_key_id_for_ml_dsa65_signer(key).expect("spki"),
            algorithm: key.algorithm(),
            public_key: key.public_key_pem().expect("pub"),
            revocation: RevocationStatus::Good,
            valid_from_unix: 900,
            valid_until_unix: Some(3_000),
            revoked_at_unix: None,
        }],
    };
    let root_policy = TrustRootPolicy {
        threshold: 1,
        root_keys: vec![RootTrustKey {
            key_id: root.key_id(),
            algorithm: root.algorithm(),
            public_key: root.public_key_pem().expect("root pub"),
        }],
    };
    let (snap_path, root_path, state_dir) = (
        dir.join("snap.json"),
        dir.join("root.json"),
        dir.join("state"),
    );
    let snap_bytes = SignedTrustSnapshot::sign(&snap, &[root])
        .expect("sign snap")
        .to_json()
        .expect("json");
    fs::write(&snap_path, snap_bytes).expect("write snap");
    fs::write(&root_path, serde_json::to_vec(&root_policy).expect("json")).expect("write root");
    (key_path, pass_path, snap_path, root_path, state_dir)
}

#[test]
fn startup_supports_ml_dsa_65_encrypted_key_and_trust_snapshot() {
    let dir = temp_dir();
    let (key, root) = (
        MlDsa65Signer::from_seed(&[11u8; 32]),
        MlDsa65Signer::from_seed(&[99u8; 32]),
    );
    let (k, p, s, r, st) = write_ml_dsa_fixture(&dir.0, &key, &root);
    let startup = load_startup_state(&k, Some(&p), CryptoBackend::MlDsa65, &s, &r, &st, 1_500)
        .expect("ml-dsa-65 startup");
    assert_eq!(startup.signer_key_id, key.key_id());
}

fn write_ml_dsa87_fixture(
    dir: &Path,
    key: &MlDsa87Signer,
    root: &MlDsa87Signer,
) -> (PathBuf, PathBuf, PathBuf, PathBuf, PathBuf) {
    let (key_path, pass_path) = (dir.join("mldsa87.auth.pem"), dir.join("mldsa87.pass"));
    let auth_pem = key
        .to_authenticated_pkcs8_pem_with_iterations(
            "sovereign-pqc-pass",
            sigil_core::signing::MIN_AUTHENTICATED_PBKDF2_ITERATIONS,
        )
        .expect("auth pem");
    fs::write(&key_path, auth_pem.as_str()).expect("write key");
    fs::write(&pass_path, "sovereign-pqc-pass\n").expect("write pass");
    let snap = TrustSnapshot {
        snapshot_id: "snap-pqc-87".into(),
        version: 1,
        issued_at_unix: 1_000,
        expires_unix: 2_000,
        max_age_secs: 1_000,
        keys: vec![TrustedKey {
            key_id: key.key_id(),
            spki_key_id: spki_key_id_for_ml_dsa87_signer(key).expect("spki"),
            algorithm: key.algorithm(),
            public_key: key.public_key_pem().expect("pub"),
            revocation: RevocationStatus::Good,
            valid_from_unix: 900,
            valid_until_unix: Some(3_000),
            revoked_at_unix: None,
        }],
    };
    let policy = TrustRootPolicy {
        threshold: 1,
        root_keys: vec![RootTrustKey {
            key_id: root.key_id(),
            algorithm: root.algorithm(),
            public_key: root.public_key_pem().expect("root pub"),
        }],
    };
    let (snap_path, root_path, state_dir) = (
        dir.join("snap87.json"),
        dir.join("root87.json"),
        dir.join("state87"),
    );
    let snap_bytes = SignedTrustSnapshot::sign(&snap, &[root])
        .expect("sign")
        .to_json()
        .expect("json");
    fs::write(&snap_path, snap_bytes).expect("write snap");
    fs::write(&root_path, serde_json::to_vec(&policy).expect("json")).expect("write root");
    (key_path, pass_path, snap_path, root_path, state_dir)
}

#[test]
fn startup_supports_ml_dsa_87_authenticated_key_and_trust_snapshot() {
    let dir = temp_dir();
    let (key, root) = (
        MlDsa87Signer::from_seed(&[21u8; 32]),
        MlDsa87Signer::from_seed(&[88u8; 32]),
    );
    let (k, p, s, r, st) = write_ml_dsa87_fixture(&dir.0, &key, &root);
    let startup = load_startup_state(&k, Some(&p), CryptoBackend::MlDsa87, &s, &r, &st, 1_500)
        .expect("ml-dsa-87 startup");
    assert_eq!(startup.signer_key_id, key.key_id());
}
