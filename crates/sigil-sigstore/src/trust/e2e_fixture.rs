use crate::trust::types::TrustRoot;
use der::asn1::{BitString, Ia5String, OctetString, UtcTime};
use der::{Decode as _, Encode as _};
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
};
use p384::ecdsa::SigningKey as P384SigningKey;
use sha2::{Digest as _, Sha256};
use std::str::FromStr as _;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::certificate::{Certificate, Version};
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
    pub(crate) leaf_der: Vec<u8>,
    pub(crate) leaf_key: P384SigningKey,
    pub(crate) rekor_key: P256SigningKey,
    pub(crate) integrated_time: i64,
}

pub(crate) fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64
}

pub(crate) fn utc_time(secs: i64) -> Time {
    Time::UtcTime(
        UtcTime::from_unix_duration(Duration::from_secs(secs.max(0) as u64)).expect("time"),
    )
}

pub(crate) fn ecdsa_sha256_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_256,
        parameters: None,
    }
}

#[derive(der::Sequence)]
pub(crate) struct RawTbs {
    #[asn1(context_specific = "0", default = "Default::default")]
    pub(crate) version: Version,
    pub(crate) serial_number: SerialNumber,
    pub(crate) signature: AlgorithmIdentifierOwned,
    pub(crate) issuer: Name,
    pub(crate) validity: Validity,
    pub(crate) subject: Name,
    pub(crate) subject_public_key_info: SubjectPublicKeyInfoOwned,
    #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
    pub(crate) extensions: Option<Vec<Extension>>,
}

#[derive(der::Sequence)]
pub(crate) struct RawCert {
    pub(crate) tbs_certificate: RawTbs,
    pub(crate) signature_algorithm: AlgorithmIdentifierOwned,
    pub(crate) signature: BitString,
}

pub(crate) fn encode_signed_cert(
    tbs: RawTbs,
    alg: AlgorithmIdentifierOwned,
    sig_der: Vec<u8>,
) -> Certificate {
    let der = RawCert {
        tbs_certificate: tbs,
        signature_algorithm: alg,
        signature: BitString::new(0, sig_der).expect("bitstring"),
    }
    .to_der()
    .expect("cert der");
    Certificate::from_der(&der).expect("parse cert")
}

/// Sign a TBS with a P-256 issuer key. The signature is stored
/// DER-encoded — the X.509 ECDSA-Sig-Value encoding — which also
/// exercises `verify_cert_signature`'s DER parse path.
fn sign_tbs(tbs: RawTbs, issuer_key: &P256SigningKey) -> Certificate {
    let tbs_der = tbs.to_der().expect("tbs der");
    let signature: P256Signature = issuer_key.sign(&tbs_der);
    encode_signed_cert(
        tbs,
        ecdsa_sha256_alg(),
        signature.to_der().as_bytes().to_vec(),
    )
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
    let tbs = RawTbs {
        version: Version::V3,
        serial_number: SerialNumber::new(&[serial]).expect("serial"),
        signature: ecdsa_sha256_alg(),
        issuer: Name::from_str(issuer).expect("dn"),
        validity: Validity::new(utc_time(t - 3600), utc_time(t + 3600)),
        subject: Name::from_str(subject).expect("dn"),
        subject_public_key_info: spki,
        extensions: (!extensions.is_empty()).then_some(extensions),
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
fn leaf_tbs(spki: SubjectPublicKeyInfoOwned, extensions: Vec<Extension>) -> RawTbs {
    let t = now_secs();
    RawTbs {
        version: Version::V3,
        serial_number: SerialNumber::new(&[2]).expect("serial"),
        signature: ecdsa_sha256_alg(),
        issuer: Name::from_str("CN=sigil-test-root").expect("dn"),
        validity: Validity::new(utc_time(t - 3600), utc_time(t + 3600)),
        subject: Name::from_str("CN=sigil-test-leaf").expect("dn"),
        subject_public_key_info: spki,
        extensions: (!extensions.is_empty()).then_some(extensions),
    }
}

/// Build a real RFC 6962 v1 SCT extension: sign the precertificate
/// signature input with `sct_signer`, claiming `log_id`. Callers can
/// forge either half — an untrusted `log_id` or a `sct_signer` whose key
/// is not the one the log_id belongs to.
pub(crate) fn sct_extension(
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

pub(crate) fn ca_extensions() -> Vec<Extension> {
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

pub(crate) fn eku_code_signing_extension() -> Extension {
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

pub(crate) fn leaf_key_usage_extension(critical: bool) -> Extension {
    use x509_cert::ext::pkix::{KeyUsage, KeyUsages};
    let ku = KeyUsage(KeyUsages::DigitalSignature.into());
    Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.15"),
        critical,
        extn_value: OctetString::new(ku.to_der().expect("ku der")).expect("octets"),
    }
}

/// Build the leaf certificate. `sct_for_precert`, when given, receives the
/// precertificate TBS DER (final TBS minus the SCT extension) and returns
/// the SCT extension to embed — mirroring Fulcio's precertificate flow.
pub(crate) fn build_leaf(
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
    let mut tbs = leaf_tbs(leaf_spki.clone(), base_exts.clone());
    if let Some(make_sct) = sct_for_precert {
        let precert_der = tbs.to_der().expect("precert der");
        let sct = make_sct(&precert_der);
        let mut exts = base_exts;
        exts.push(sct);
        tbs.extensions = Some(exts);
    }
    sign_tbs(tbs, ca_key)
}

pub(crate) fn ct_log_id(ct_key: &P256SigningKey) -> ([u8; 32], Vec<u8>) {
    let spki_der = SubjectPublicKeyInfoOwned::from_key(ct_key.verifying_key())
        .expect("ct spki")
        .to_der()
        .expect("ct spki der");
    (Sha256::digest(&spki_der).into(), spki_der)
}

pub(crate) fn root_spki_der(trust: &TrustRoot) -> Vec<u8> {
    let root = Certificate::from_der(&trust.fulcio_root_der).expect("root");
    root.tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .expect("spki der")
}

pub(crate) fn fixture() -> Fixture {
    let ca_key = P256SigningKey::from_slice(&[3u8; 32]).expect("ca key");
    let ct_key = P256SigningKey::from_slice(&[7u8; 32]).expect("ct key");
    let leaf_key = P384SigningKey::from_slice(&[5u8; 48]).expect("leaf key");
    let rekor_key = P256SigningKey::from_slice(&[9u8; 32]).expect("rekor key");

    let ca_spki = SubjectPublicKeyInfoOwned::from_key(ca_key.verifying_key()).expect("ca spki");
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
        SubjectPublicKeyInfoOwned::from_key(leaf_key.verifying_key()).expect("leaf spki");
    let leaf = build_leaf(
        &ca_key,
        leaf_spki,
        Some(|precert_der: &[u8]| sct_extension(&ct_key, log_id, &ca_spki_der, precert_der)),
    );

    let rekor_spki_der = SubjectPublicKeyInfoOwned::from_key(rekor_key.verifying_key())
        .expect("rekor spki")
        .to_der()
        .expect("rekor spki der");
    let rekor_log_id = hex::encode(Sha256::digest(&rekor_spki_der));

    let rekor_pub = rekor_key
        .verifying_key()
        .to_sec1_point(false)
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
