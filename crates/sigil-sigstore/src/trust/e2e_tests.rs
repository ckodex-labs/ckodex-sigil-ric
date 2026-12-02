use crate::trust::types::{InclusionProof, RekorEntry, TrustError, TrustRoot};
use crate::trust::verify::verify_bundle_with_trust;
use crate::{SigstoreBundle, build_bundle};
use base64::Engine as _;
use der::asn1::{BitString, Ia5String, OctetString, UtcTime};
use der::{Decode as _, Encode as _};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
};
use p384::ecdsa::SigningKey as P384SigningKey;
use sha2::{Digest as _, Sha256};
use std::str::FromStr as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::certificate::{Certificate, TbsCertificate, Version};
use x509_cert::ext::Extension;
use x509_cert::ext::pkix::name::{GeneralName, GeneralNames};
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::{Time, Validity};

pub(crate) const IDENTITY: &str =
    "https://github.com/org/repo/.github/workflows/release.yml@refs/heads/main";

/// Synthetic but cryptographically valid trust material: a self-signed P-256
/// CA root, a P-384 leaf signed by it (DER ECDSA-Sig-Value, as real Fulcio
/// certs carry), and a P-256 Rekor key. `rekor_log_id` is derived the way
/// Sigstore derives it: SHA-256 of the Rekor public key's SPKI DER.
pub(crate) struct Fixture {
    pub(crate) trust: TrustRoot,
    leaf_der: Vec<u8>,
    pub(crate) leaf_key: P384SigningKey,
    rekor_key: P256SigningKey,
    pub(crate) integrated_time: i64,
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

fn utc_time(secs: i64) -> Time {
    Time::UtcTime(
        UtcTime::from_unix_duration(Duration::from_secs(secs.max(0) as u64)).expect("time"),
    )
}

fn ecdsa_sha256_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_256,
        parameters: None,
    }
}

/// Sign a TBS with a P-256 issuer key. The signature is stored
/// DER-encoded — the X.509 ECDSA-Sig-Value encoding — which also
/// exercises `verify_cert_signature`'s DER parse path.
fn sign_tbs(tbs: TbsCertificate, issuer_key: &P256SigningKey) -> Certificate {
    let tbs_der = tbs.to_der().expect("tbs der");
    let signature: P256Signature = issuer_key.sign(&tbs_der);
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: ecdsa_sha256_alg(),
        signature: BitString::new(0, signature.to_der().as_bytes().to_vec()).expect("bitstring"),
    }
}

/// Build a TBS cert and sign it with a P-256 issuer key.
fn signed_cert(
    serial: u8,
    subject: &str,
    issuer: &str,
    spki: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
    issuer_key: &P256SigningKey,
) -> Certificate {
    let t = now_secs();
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[serial]).expect("serial"),
        signature: ecdsa_sha256_alg(),
        issuer: Name::from_str(issuer).expect("dn"),
        validity: Validity {
            not_before: utc_time(t - 3600),
            not_after: utc_time(t + 3600),
        },
        subject: Name::from_str(subject).expect("dn"),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: if extensions.is_empty() {
            None
        } else {
            Some(extensions)
        },
    };
    sign_tbs(tbs, issuer_key)
}

fn uri_san_extension(identity: &str) -> Extension {
    let names: GeneralNames = vec![GeneralName::UniformResourceIdentifier(
        Ia5String::new(identity).expect("ia5"),
    )];
    Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.17"),
        critical: false,
        extn_value: OctetString::new(names.to_der().expect("san der")).expect("octets"),
    }
}

/// OID 1.3.6.1.4.1.11129.2.4.2 — embedded SCT list extension.
const SCT_EXT_OID: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.4.2");

/// The test leaf's TBS (serial 2, SAN identity only — the SCT extension
/// is layered on by `build_leaf`).
fn leaf_tbs(spki: SubjectPublicKeyInfoOwned, extensions: Vec<Extension>) -> TbsCertificate {
    let t = now_secs();
    TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[2]).expect("serial"),
        signature: ecdsa_sha256_alg(),
        issuer: Name::from_str("CN=sigil-test-root").expect("dn"),
        validity: Validity {
            not_before: utc_time(t - 3600),
            not_after: utc_time(t + 3600),
        },
        subject: Name::from_str("CN=sigil-test-leaf").expect("dn"),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: if extensions.is_empty() {
            None
        } else {
            Some(extensions)
        },
    }
}

/// Build a real RFC 6962 v1 SCT extension: sign the precertificate
/// signature input with `sct_signer`, claiming `log_id`. Callers can
/// forge either half — an untrusted `log_id` or a `sct_signer` whose key
/// is not the one the log_id belongs to.
fn sct_extension(
    sct_signer: &P256SigningKey,
    log_id: [u8; 32],
    issuer_spki_der: &[u8],
    precert_tbs_der: &[u8],
) -> Extension {
    let ts_ms = (now_secs() as u64) * 1000;
    // RFC 6962 §3.2 / §3.5 precertificate signature input.
    let mut input = vec![0u8, 0u8];
    input.extend_from_slice(&ts_ms.to_be_bytes());
    input.extend_from_slice(&[0x00, 0x01]);
    input.extend_from_slice(&Sha256::digest(issuer_spki_der));
    let tbs_len = (precert_tbs_der.len() as u32).to_be_bytes();
    input.extend_from_slice(&tbs_len[1..4]);
    input.extend_from_slice(precert_tbs_der);
    input.extend_from_slice(&0u16.to_be_bytes()); // empty extensions
    let sig: P256Signature = sct_signer.sign(&input);
    let sig_der = sig.to_der().as_bytes().to_vec();
    // SCT body: version || log_id || timestamp || ext_len || exts ||
    //           DigitallySigned{hash_alg, sig_alg, sig_len, sig}
    let mut sct = vec![0u8];
    sct.extend_from_slice(&log_id);
    sct.extend_from_slice(&ts_ms.to_be_bytes());
    sct.extend_from_slice(&0u16.to_be_bytes());
    sct.push(4u8); // HashAlgorithm::sha256
    sct.push(3u8); // SignatureAlgorithm::ecdsa
    sct.extend_from_slice(&(sig_der.len() as u16).to_be_bytes());
    sct.extend_from_slice(&sig_der);
    // SerializedSCTList framing.
    let mut list = Vec::new();
    list.extend_from_slice(&((sct.len() + 2) as u16).to_be_bytes());
    list.extend_from_slice(&(sct.len() as u16).to_be_bytes());
    list.extend_from_slice(&sct);
    // The extension value is a DER OCTET STRING wrapping the list.
    let inner = OctetString::new(list)
        .expect("sct list octets")
        .to_der()
        .expect("sct list der");
    Extension {
        extn_id: SCT_EXT_OID,
        critical: false,
        extn_value: OctetString::new(inner).expect("extn octets"),
    }
}

/// Build the leaf certificate. `sct_for_precert`, when given, receives the
/// precertificate TBS DER (final TBS minus the SCT extension) and returns
/// the SCT extension to embed — mirroring Fulcio's precertificate flow.
fn ca_extensions() -> Vec<Extension> {
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsage, KeyUsages};
    let bc = BasicConstraints {
        ca: true,
        path_len_constraint: Some(1),
    };
    let ku = KeyUsage(KeyUsages::KeyCertSign.into());
    vec![
        Extension {
            extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.19"),
            critical: true,
            extn_value: OctetString::new(bc.to_der().expect("bc der")).expect("octets"),
        },
        Extension {
            extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.15"),
            critical: true,
            extn_value: OctetString::new(ku.to_der().expect("ku der")).expect("octets"),
        },
    ]
}

fn eku_code_signing_extension() -> Extension {
    use x509_cert::ext::pkix::ExtendedKeyUsage;
    let eku = ExtendedKeyUsage(vec![const_oid::ObjectIdentifier::new_unwrap(
        "1.3.6.1.5.5.7.3.3",
    )]);
    Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.37"),
        critical: false,
        extn_value: OctetString::new(eku.to_der().expect("eku der")).expect("octets"),
    }
}

fn oidc_issuer_v2_extension(issuer: &str) -> Extension {
    use der::asn1::Utf8StringRef;
    let encoded = Utf8StringRef::new(issuer)
        .expect("utf8")
        .to_der()
        .expect("der");
    Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.8"),
        critical: false,
        extn_value: OctetString::new(encoded).expect("octets"),
    }
}

fn leaf_key_usage_extension(critical: bool) -> Extension {
    use x509_cert::ext::pkix::{KeyUsage, KeyUsages};
    let ku = KeyUsage(KeyUsages::DigitalSignature.into());
    Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.15"),
        critical,
        extn_value: OctetString::new(ku.to_der().expect("ku der")).expect("octets"),
    }
}

fn build_leaf(
    ca_key: &P256SigningKey,
    leaf_spki: SubjectPublicKeyInfoOwned,
    sct_for_precert: Option<impl FnOnce(&[u8]) -> Extension>,
) -> Certificate {
    let base_exts = vec![
        uri_san_extension(IDENTITY),
        leaf_key_usage_extension(true),
        eku_code_signing_extension(),
        oidc_issuer_v2_extension("https://accounts.google.com"),
    ];
    let base = leaf_tbs(leaf_spki, base_exts.clone());
    let mut tbs = base.clone();
    if let Some(make_sct) = sct_for_precert {
        let precert_der = base.to_der().expect("precert der");
        let sct = make_sct(&precert_der);
        let mut exts = base_exts;
        exts.push(sct);
        tbs.extensions = Some(exts);
    }
    sign_tbs(tbs, ca_key)
}

fn ct_log_id(ct_key: &P256SigningKey) -> ([u8; 32], Vec<u8>) {
    let spki_der = SubjectPublicKeyInfoOwned::from_key(*ct_key.verifying_key())
        .expect("ct spki")
        .to_der()
        .expect("ct spki der");
    (Sha256::digest(&spki_der).into(), spki_der)
}

pub(crate) fn fixture() -> Fixture {
    let ca_key = P256SigningKey::from_slice(&[3u8; 32]).expect("ca key");
    let ct_key = P256SigningKey::from_slice(&[7u8; 32]).expect("ct key");
    let leaf_key = P384SigningKey::from_slice(&[5u8; 48]).expect("leaf key");
    let rekor_key = P256SigningKey::from_slice(&[9u8; 32]).expect("rekor key");

    let ca_spki = SubjectPublicKeyInfoOwned::from_key(*ca_key.verifying_key()).expect("ca spki");
    let ca_spki_der = ca_spki.to_der().expect("ca spki der");
    let root = signed_cert(
        1,
        "CN=sigil-test-root",
        "CN=sigil-test-root",
        ca_spki,
        ca_extensions(),
        &ca_key,
    );
    let (log_id, ct_spki_der) = ct_log_id(&ct_key);
    let leaf_spki =
        SubjectPublicKeyInfoOwned::from_key(*leaf_key.verifying_key()).expect("leaf spki");
    let leaf = build_leaf(
        &ca_key,
        leaf_spki,
        Some(|precert_der: &[u8]| sct_extension(&ct_key, log_id, &ca_spki_der, precert_der)),
    );

    let rekor_spki_der = SubjectPublicKeyInfoOwned::from_key(*rekor_key.verifying_key())
        .expect("rekor spki")
        .to_der()
        .expect("rekor spki der");
    let rekor_log_id = hex::encode(Sha256::digest(&rekor_spki_der));

    let rekor_pub = rekor_key
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .to_vec();
    let root_der = root.to_der().expect("root der");
    Fixture {
        trust: TrustRoot {
            fulcio_root_der: root_der.clone(),
            fulcio_roots_der: vec![root_der],
            fulcio_intermediates_der: vec![],
            fulcio_authorities: vec![],
            rekor_public_key: rekor_pub.clone(),
            rekor_log_id: rekor_log_id.clone(),
            rekor_keys: vec![(rekor_log_id, rekor_pub)],
            ctfe_keys: vec![(log_id.to_vec(), ct_spki_der)],
        },
        leaf_der: leaf.to_der().expect("leaf der"),
        leaf_key,
        rekor_key,
        integrated_time: now_secs(),
    }
}

fn leaf_pem_b64(bundle: &SigstoreBundle) -> String {
    let der = base64::engine::general_purpose::STANDARD
        .decode(
            &bundle
                .verification_material
                .x509_certificate_chain
                .certificates[0]
                .raw_bytes,
        )
        .expect("leaf der");
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    );
    base64::engine::general_purpose::STANDARD.encode(pem.as_bytes())
}

fn hashedrekord_body(artifact_sha256_hex: &str, signature_b64: &str, cert_pem_b64: &str) -> String {
    let json = serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": artifact_sha256_hex}},
            "signature": {"content": signature_b64, "publicKey": {"content": cert_pem_b64}}
        }
    });
    base64::engine::general_purpose::STANDARD.encode(json.to_string())
}

/// Sign `message` with the leaf key and wrap it in a bundle carrying the
/// leaf cert — the same shape `sign_with_sigstore` produces.
pub(crate) fn make_bundle(f: &Fixture, message: &[u8]) -> SigstoreBundle {
    let signature: p384::ecdsa::Signature = f.leaf_key.sign(message);
    build_bundle(message, &signature.to_bytes(), &f.leaf_der).expect("bundle")
}

/// Construct the Rekor entry Rekor would return for `bundle`: hashedrekord
/// body bound to the artifact hash, signature, and leaf cert, a real SET over
/// the canonical entry JSON, and a signed RFC 6962 inclusion proof + checkpoint.
pub(crate) fn make_entry(f: &Fixture, message: &[u8], bundle: &SigstoreBundle) -> RekorEntry {
    let artifact_hash = hex::encode(Sha256::digest(message));
    let body = hashedrekord_body(
        &artifact_hash,
        &bundle.message_signature.signature,
        &leaf_pem_b64(bundle),
    );
    let canonical = format!(
        r#"{{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}}"#,
        body, f.integrated_time, f.trust.rekor_log_id, 0
    );
    let set: P256Signature = f.rekor_key.sign(canonical.as_bytes());
    let body_bytes = base64::engine::general_purpose::STANDARD
        .decode(&body)
        .expect("body decode");
    let mut leaf_hasher = Sha256::new();
    leaf_hasher.update([0x00]);
    leaf_hasher.update(&body_bytes);
    let root_bytes: [u8; 32] = leaf_hasher.finalize().into();
    let note_body = format!(
        "sigstore.dev/rekor\n1\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(root_bytes)
    );
    let cp_sig: P256Signature = f.rekor_key.sign(note_body.as_bytes());
    let mut cp_sig_raw = vec![0x01, 0x02, 0x03, 0x04];
    cp_sig_raw.extend_from_slice(cp_sig.to_der().as_bytes());
    let checkpoint = format!(
        "{note_body}\n\u{2014} rekor.sigstore.dev {}\n",
        base64::engine::general_purpose::STANDARD.encode(cp_sig_raw)
    );
    RekorEntry {
        body,
        integrated_time: f.integrated_time,
        log_id: f.trust.rekor_log_id.clone(),
        log_index: 0,
        signed_entry_timestamp: Some(
            base64::engine::general_purpose::STANDARD.encode(set.to_bytes()),
        ),
        inclusion_proof: Some(InclusionProof {
            log_index: 0,
            root_hash: hex::encode(root_bytes),
            tree_size: 1,
            hashes: vec![],
            checkpoint: Some(checkpoint),
        }),
    }
}

#[test]
fn verify_bundle_with_trust_full_chain_passes() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let entry = make_entry(&f, message, &bundle);
    assert_eq!(
        verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY),
        Ok(())
    );
}

#[test]
fn orchestrator_rejects_wrong_identity() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let entry = make_entry(&f, message, &bundle);
    let err = verify_bundle_with_trust(
        &bundle,
        message,
        &f.trust,
        &entry,
        "alice@example.com.evil.example",
    )
    .expect_err("wrong identity must fail at the SAN step");
    assert!(matches!(err, TrustError::SanMismatch { .. }));
}

#[test]
fn orchestrator_rejects_foreign_log_id() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let mut entry = make_entry(&f, message, &bundle);
    entry.log_id = "d".repeat(64);
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("foreign log id must fail");
    assert!(matches!(err, TrustError::LogIdMismatch { .. }));
}

#[test]
fn orchestrator_rejects_tampered_artifact() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let entry = make_entry(&f, message, &bundle);
    let err = verify_bundle_with_trust(&bundle, b"tampered", &f.trust, &entry, IDENTITY)
        .expect_err("tampered message must fail signature binding");
    assert!(matches!(err, TrustError::SignatureFailed(_)));
}

#[test]
fn orchestrator_rejects_missing_set() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let mut entry = make_entry(&f, message, &bundle);
    entry.signed_entry_timestamp = None;
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("missing SET must fail");
    assert!(matches!(err, TrustError::MissingSet));
}

#[test]
fn orchestrator_rejects_tampered_inclusion_root() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let mut entry = make_entry(&f, message, &bundle);
    if let Some(proof) = entry.inclusion_proof.as_mut() {
        proof.root_hash = "0".repeat(64);
    }
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("tampered proof must fail");
    assert!(matches!(err, TrustError::InclusionProofFailed(_)));
}

/// Rebuild a leaf cert with a caller-controlled SCT extension (or none)
/// and a fresh bundle+entry pair for it. Lets negative tests forge the
/// SCT without duplicating the fixture.
fn leaf_variant_fixture(
    f: &Fixture,
    sct: Option<Extension>,
    message: &[u8],
) -> (SigstoreBundle, RekorEntry) {
    let ca_key = P256SigningKey::from_slice(&[3u8; 32]).expect("ca key");
    let leaf_spki =
        SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf spki");
    let leaf = build_leaf(&ca_key, leaf_spki, sct.map(|ext| move |_: &[u8]| ext));
    let leaf_der = leaf.to_der().expect("leaf der");
    let signature: p384::ecdsa::Signature = f.leaf_key.sign(message);
    let bundle = build_bundle(message, &signature.to_bytes(), &leaf_der).expect("bundle");
    let entry = make_entry(f, message, &bundle);
    (bundle, entry)
}

#[test]
fn orchestrator_rejects_leaf_without_sct() {
    let f = fixture();
    let message = b"sigil test artifact";
    // The trust root provisions CT keys, so a leaf with no SCT extension
    // was never CT-logged — reject.
    let (bundle, entry) = leaf_variant_fixture(&f, None, message);
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("leaf without SCT must fail");
    assert!(matches!(err, TrustError::MissingSct));
}

#[test]
fn orchestrator_rejects_sct_signed_by_rogue_key() {
    let f = fixture();
    let message = b"sigil test artifact";
    // SCT claims the trusted CT log_id but is signed by a rogue key.
    let rogue = P256SigningKey::from_slice(&[11u8; 32]).expect("rogue key");
    let trusted_log_id: [u8; 32] = f.trust.ctfe_keys[0].0.clone().try_into().expect("32 bytes");
    let ca_spki_der = {
        let root = Certificate::from_der(&f.trust.fulcio_root_der).expect("root");
        root.tbs_certificate
            .subject_public_key_info
            .to_der()
            .expect("spki der")
    };
    // Rebuild with the forged SCT.
    let ca_key = P256SigningKey::from_slice(&[3u8; 32]).expect("ca key");
    let leaf_spki =
        SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf spki");
    let leaf = build_leaf(
        &ca_key,
        leaf_spki,
        Some(|precert: &[u8]| sct_extension(&rogue, trusted_log_id, &ca_spki_der, precert)),
    );
    let leaf_der = leaf.to_der().expect("leaf der");
    let signature: p384::ecdsa::Signature = f.leaf_key.sign(message);
    let bundle = build_bundle(message, &signature.to_bytes(), &leaf_der).expect("bundle");
    let entry = make_entry(&f, message, &bundle);
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("SCT signed by a non-log key must fail");
    assert!(matches!(err, TrustError::SctFailed(_)));
}

#[test]
fn orchestrator_rejects_sct_from_untrusted_ct_log() {
    let f = fixture();
    let message = b"sigil test artifact";
    // SCT is well-formed but the claimed log_id is not in the trust root.
    let rogue = P256SigningKey::from_slice(&[13u8; 32]).expect("rogue key");
    let (rogue_log_id, _) = ct_log_id(&rogue);
    let ca_key = P256SigningKey::from_slice(&[3u8; 32]).expect("ca key");
    let ca_spki_der = {
        let root = Certificate::from_der(&f.trust.fulcio_root_der).expect("root");
        root.tbs_certificate
            .subject_public_key_info
            .to_der()
            .expect("spki der")
    };
    let leaf_spki =
        SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf spki");
    let leaf = build_leaf(
        &ca_key,
        leaf_spki,
        Some(|precert: &[u8]| sct_extension(&rogue, rogue_log_id, &ca_spki_der, precert)),
    );
    let leaf_der = leaf.to_der().expect("leaf der");
    let signature: p384::ecdsa::Signature = f.leaf_key.sign(message);
    let bundle = build_bundle(message, &signature.to_bytes(), &leaf_der).expect("bundle");
    let entry = make_entry(&f, message, &bundle);
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("SCT from an untrusted CT log must fail");
    assert!(matches!(err, TrustError::SctFailed(_)));
}

#[test]
fn oidc_issuer_and_empty_ctfe_keys_enforce_policy() {
    use crate::trust::verify::verify_bundle_with_trust_and_issuer;

    let mut f = fixture();
    let message = b"oidc + ctfe probe";
    let bundle = make_bundle(&f, message);
    let entry = make_entry(&f, message, &bundle);

    assert_eq!(
        verify_bundle_with_trust_and_issuer(
            &bundle,
            message,
            &f.trust,
            &entry,
            IDENTITY,
            Some("https://accounts.google.com"),
        ),
        Ok(())
    );
    assert!(matches!(
        verify_bundle_with_trust_and_issuer(
            &bundle,
            message,
            &f.trust,
            &entry,
            IDENTITY,
            Some("https://evil.issuer.example"),
        ),
        Err(TrustError::SanMismatch { .. })
    ));

    f.trust.ctfe_keys.clear();
    assert!(matches!(
        verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY),
        Err(TrustError::SctFailed(_))
    ));
}

fn build_p384_cert(
    ca: &p384::ecdsa::SigningKey,
    subject: &str,
    issuer: &str,
    spki: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
    t: i64,
) -> Certificate {
    use p384::ecdsa::{Signature as P384Signature, signature::Signer as _};
    let alg384 = AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_384,
        parameters: None,
    };
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[1]).expect("serial"),
        signature: alg384.clone(),
        issuer: Name::from_str(issuer).expect("dn"),
        validity: Validity {
            not_before: utc_time(t - 60),
            not_after: utc_time(t + 3600),
        },
        subject: Name::from_str(subject).expect("dn"),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let sig: P384Signature = ca.sign(&tbs.to_der().expect("tbs"));
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: alg384,
        signature: BitString::new(0, sig.to_der().as_bytes().to_vec()).expect("bits"),
    }
}

fn p384_ca_fixture() -> (
    Fixture,
    p384::ecdsa::SigningKey,
    SubjectPublicKeyInfoOwned,
    TrustRoot,
    i64,
) {
    let f = fixture();
    let t = now_secs();
    let ca384 = p384::ecdsa::SigningKey::from_slice(&[21u8; 48]).expect("p384 ca");
    let ca_spki = SubjectPublicKeyInfoOwned::from_key(*ca384.verifying_key()).expect("spki");
    let root384_der = build_p384_cert(
        &ca384,
        "CN=p384-root",
        "CN=p384-root",
        ca_spki.clone(),
        ca_extensions(),
        t,
    )
    .to_der()
    .expect("root");
    let p384_trust = TrustRoot {
        fulcio_root_der: root384_der.clone(),
        fulcio_roots_der: vec![root384_der],
        fulcio_intermediates_der: vec![],
        fulcio_authorities: vec![],
        rekor_public_key: f.trust.rekor_public_key.clone(),
        rekor_log_id: f.trust.rekor_log_id.clone(),
        rekor_keys: f.trust.rekor_keys.clone(),
        ctfe_keys: vec![],
    };
    (f, ca384, ca_spki, p384_trust, t)
}

#[test]
fn p384_fulcio_v2_ca_and_rfc5280_validity_enforce_constraints() {
    let (f, ca384, ca_spki, mut p384_trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let leaf384 = build_p384_cert(
        &ca384,
        "CN=p384-leaf",
        "CN=p384-root",
        leaf_spki,
        vec![leaf_key_usage_extension(true), eku_code_signing_extension()],
        t,
    )
    .to_der()
    .expect("leaf");
    assert!(
        crate::trust::chain::validate_chain(std::slice::from_ref(&leaf384), &p384_trust, t).is_ok()
    );
    assert!(
        crate::trust::chain::validate_chain(
            std::slice::from_ref(&leaf384),
            &p384_trust,
            t + 99_999
        )
        .is_err()
    );
    let non_ca_der = build_p384_cert(&ca384, "CN=p384-root", "CN=p384-root", ca_spki, vec![], t)
        .to_der()
        .expect("non-ca root");
    p384_trust.fulcio_root_der = non_ca_der.clone();
    p384_trust.fulcio_roots_der = vec![non_ca_der];
    assert!(crate::trust::chain::validate_chain(&[leaf384], &p384_trust, t).is_err());
}

#[test]
fn p384_leaf_ku_and_critical_extension_constraints() {
    let (_, ca384, ca_spki, p384_trust, t) = p384_ca_fixture();
    let check = |name: &str, exts: Vec<Extension>| {
        let c = build_p384_cert(&ca384, name, "CN=p384-root", ca_spki.clone(), exts, t);
        assert!(
            crate::trust::chain::validate_chain(&[c.to_der().unwrap()], &p384_trust, t).is_err()
        );
    };
    check("CN=no-eku", vec![leaf_key_usage_extension(true)]);
    let enc_only_ku =
        x509_cert::ext::pkix::KeyUsage(x509_cert::ext::pkix::KeyUsages::KeyEncipherment.into());
    let ku_ext = Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.15"),
        critical: true,
        extn_value: OctetString::new(enc_only_ku.to_der().unwrap()).unwrap(),
    };
    check("CN=bad-ku", vec![eku_code_signing_extension(), ku_ext]);
    let crit_nc = Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.30"),
        critical: true,
        extn_value: OctetString::new(vec![0x30, 0x00]).unwrap(),
    };
    check(
        "CN=crit-nc",
        vec![
            leaf_key_usage_extension(true),
            eku_code_signing_extension(),
            crit_nc,
        ],
    );
}

#[test]
fn p384_leaf_requires_critical_key_usage() {
    let (_, ca384, ca_spki, p384_trust, t) = p384_ca_fixture();
    let no_ku_leaf = build_p384_cert(
        &ca384,
        "CN=no-ku",
        "CN=p384-root",
        ca_spki.clone(),
        vec![eku_code_signing_extension()],
        t,
    );
    assert!(
        crate::trust::chain::validate_chain(&[no_ku_leaf.to_der().unwrap()], &p384_trust, t)
            .is_err()
    );
    let noncrit_ku_leaf = build_p384_cert(
        &ca384,
        "CN=noncrit-ku",
        "CN=p384-root",
        ca_spki,
        vec![
            eku_code_signing_extension(),
            leaf_key_usage_extension(false),
        ],
        t,
    );
    assert!(
        crate::trust::chain::validate_chain(&[noncrit_ku_leaf.to_der().unwrap()], &p384_trust, t)
            .is_err()
    );
}

#[test]
fn retired_fulcio_authority_window_rejects_signatures_after_valid_until() {
    let (f, ca384, _, mut p384_trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let leaf_der = build_p384_cert(
        &ca384,
        "CN=p384-leaf",
        "CN=p384-root",
        leaf_spki,
        vec![leaf_key_usage_extension(true), eku_code_signing_extension()],
        t,
    )
    .to_der()
    .expect("leaf");
    p384_trust.fulcio_authorities = vec![crate::trust::FulcioAuthority {
        root_der: p384_trust.fulcio_root_der.clone(),
        intermediates_der: vec![],
        valid_from: Some(t - 1000),
        valid_until: Some(t - 10),
    }];
    assert!(
        crate::trust::chain::validate_chain(std::slice::from_ref(&leaf_der), &p384_trust, t - 30)
            .is_ok()
    );
    assert!(crate::trust::chain::validate_chain(&[leaf_der], &p384_trust, t).is_err());
}

fn inter_and_leaf(
    root: &p384::ecdsa::SigningKey,
    cn_inter: &str,
    cn_leaf: &str,
    inter_key: &p384::ecdsa::SigningKey,
    leaf_spki: SubjectPublicKeyInfoOwned,
    t: i64,
) -> (Vec<u8>, Vec<u8>) {
    let inter_spki = SubjectPublicKeyInfoOwned::from_key(*inter_key.verifying_key()).expect("spki");
    let inter_der = build_p384_cert(
        root,
        cn_inter,
        "CN=p384-root",
        inter_spki,
        ca_extensions(),
        t,
    )
    .to_der()
    .expect("inter");
    let exts = vec![leaf_key_usage_extension(true), eku_code_signing_extension()];
    let leaf_der = build_p384_cert(inter_key, cn_leaf, cn_inter, leaf_spki, exts, t)
        .to_der()
        .expect("leaf");
    (inter_der, leaf_der)
}

#[test]
fn shared_anchor_retired_intermediate_cannot_borrow_active_authority_window() {
    let (f, root_key, _, mut trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let ret_key = p384::ecdsa::SigningKey::from_slice(&[22u8; 48]).expect("retired inter");
    let act_key = p384::ecdsa::SigningKey::from_slice(&[23u8; 48]).expect("active inter");
    let (ret_der, leaf_ret) = inter_and_leaf(
        &root_key,
        "CN=ret-inter",
        "CN=leaf-ret",
        &ret_key,
        leaf_spki.clone(),
        t,
    );
    let (act_der, leaf_act) = inter_and_leaf(
        &root_key,
        "CN=act-inter",
        "CN=leaf-act",
        &act_key,
        leaf_spki.clone(),
        t,
    );
    trust.fulcio_authorities = vec![
        crate::trust::FulcioAuthority {
            root_der: trust.fulcio_root_der.clone(),
            intermediates_der: vec![ret_der.clone()],
            valid_from: Some(t - 1000),
            valid_until: Some(t - 10),
        },
        crate::trust::FulcioAuthority {
            root_der: trust.fulcio_root_der.clone(),
            intermediates_der: vec![act_der],
            valid_from: Some(t - 1000),
            valid_until: None,
        },
    ];
    let exts = vec![leaf_key_usage_extension(true), eku_code_signing_extension()];
    let leaf_direct = build_p384_cert(&root_key, "CN=leaf-dir", "CN=p384-root", leaf_spki, exts, t)
        .to_der()
        .expect("leaf dir");
    let ret_bundle = vec![leaf_ret, ret_der];
    assert!(crate::trust::chain::validate_chain(&ret_bundle, &trust, t - 30).is_ok());
    assert!(crate::trust::chain::validate_chain(&ret_bundle, &trust, t).is_err());
    assert!(crate::trust::chain::validate_chain(&[leaf_act], &trust, t).is_ok());
    assert!(crate::trust::chain::validate_chain(&[leaf_direct], &trust, t).is_err());
}

#[test]
fn cert_signature_algorithm_rejects_params_and_digest_mismatch() {
    use p384::ecdsa::{Signature as P384Signature, signature::Signer as _};
    let (f, root_key, _, trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let mut cert = build_p384_cert(
        &root_key,
        "CN=alg-leaf",
        "CN=p384-root",
        leaf_spki,
        vec![leaf_key_usage_extension(true), eku_code_signing_extension()],
        t,
    );
    let resign = |c: &mut Certificate, alg: AlgorithmIdentifierOwned| {
        c.tbs_certificate.signature = alg.clone();
        c.signature_algorithm = alg;
        let sig: P384Signature = root_key.sign(&c.tbs_certificate.to_der().expect("tbs"));
        c.signature = BitString::new(0, sig.to_der().as_bytes().to_vec()).expect("bits");
        c.to_der().expect("der")
    };
    let with_null_param = resign(
        &mut cert.clone(),
        AlgorithmIdentifierOwned {
            oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_384,
            parameters: Some(der::Any::null()),
        },
    );
    assert!(crate::trust::chain::validate_chain(&[with_null_param], &trust, t).is_err());
    let wrong_oid = resign(
        &mut cert.clone(),
        AlgorithmIdentifierOwned {
            oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.1"),
            parameters: None,
        },
    );
    assert!(crate::trust::chain::validate_chain(&[wrong_oid], &trust, t).is_err());
    let mismatch_digest = resign(&mut cert, ecdsa_sha256_alg());
    assert!(crate::trust::chain::validate_chain(&[mismatch_digest], &trust, t).is_err());
}

#[test]
fn duplicate_extension_oid_is_rejected() {
    let (f, root_key, _, trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let dup_der = build_p384_cert(
        &root_key,
        "CN=dup-ext",
        "CN=p384-root",
        leaf_spki,
        vec![
            leaf_key_usage_extension(true),
            eku_code_signing_extension(),
            eku_code_signing_extension(),
        ],
        t,
    )
    .to_der()
    .expect("der");
    assert!(crate::trust::chain::validate_chain(&[dup_der], &trust, t).is_err());
}
