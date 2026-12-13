use super::*;
use sigil_grpc::MemoryEventSink;
use sigil_session::{RevocationStatus, TrustSnapshot, TrustedKey, spki_key_id_for_signer};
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

#[test]
fn security_and_telemetry_config_validation() {
    let dir = temp_dir();
    let mut args = Args {
        listen: "127.0.0.1:50061".parse().expect("addr"),
        signing_key: dir.0.join("k.pem"),
        signing_key_passphrase_file: None,
        crypto_backend: CryptoBackend::PureRust,
        trust_snapshot: dir.0.join("s.json"),
        trust_root: dir.0.join("r.json"),
        state_dir: dir.0.join("st"),
        tls_cert: None,
        tls_key: None,
        tls_client_ca: None,
        authz_policy: None,
        log_json: false,
        metrics: false,
        metrics_snapshot_path: None,
        trust_reload_interval_secs: 0,
    };
    assert!(matches!(
        load_security_config(&args).expect("loopback"),
        (ListenPolicy::LoopbackPlaintext, None)
    ));
    assert_eq!(
        load_telemetry_config(&args).expect("off"),
        (TelemetryConfig::default(), None)
    );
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
}

#[test]
fn cli_flags_parse() {
    let argv = "sigil-session-server --signing-key k.pem --signing-key-passphrase-file p.txt --crypto-backend aws-lc --trust-snapshot s.json --trust-root r.json --state-dir st --log-json --metrics --metrics-snapshot-path m.prom --trust-reload-interval-secs 30";
    let parsed = Args::try_parse_from(argv.split_whitespace()).expect("cli parse");
    assert_eq!(
        (
            parsed.trust_reload_interval_secs,
            parsed.log_json,
            parsed.metrics,
            parsed.crypto_backend
        ),
        (30, true, true, CryptoBackend::AwsLc)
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
