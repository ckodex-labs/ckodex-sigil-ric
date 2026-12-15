use crate::bundle_ops::*;
use crate::bundle_types::*;
use p384::ecdsa::{Signature, SigningKey, signature::Signer as _};
use sigil_core::signing::SignatureVerifyError;
use x509_cert::spki::AlgorithmIdentifierOwned;

#[derive(der::Sequence)]
struct RawTbs {
    #[asn1(context_specific = "0", default = "Default::default")]
    version: x509_cert::certificate::Version,
    serial_number: x509_cert::serial_number::SerialNumber,
    signature: AlgorithmIdentifierOwned,
    issuer: x509_cert::name::Name,
    validity: x509_cert::time::Validity,
    subject: x509_cert::name::Name,
    subject_public_key_info: x509_cert::spki::SubjectPublicKeyInfoOwned,
}

#[derive(der::Sequence)]
struct RawCert {
    tbs_certificate: RawTbs,
    signature_algorithm: AlgorithmIdentifierOwned,
    signature: der::asn1::BitString,
}

#[test]
fn bundle_roundtrip_verifies_offline() {
    // Simulate the keyless shape: sign with a P-384 key and package the
    // "Fulcio certificate" — here a self-made certificate carrying the
    // same public key, built with the same x509-cert stack Fulcio uses.
    let signing_key = SigningKey::from_slice(&[9u8; 48]).expect("valid scalar");
    let message = b"bundle verification probe";

    let certificate_der = self_signed_certificate(&signing_key);
    let signature: Signature = signing_key.sign(message);

    let bundle = build_bundle(message, &signature.to_bytes(), &certificate_der).expect("bundle");
    assert_eq!(bundle.media_type, BUNDLE_MEDIA_TYPE);
    assert_eq!(
        bundle.message_signature.message_digest.algorithm,
        "SHA2_384"
    );

    // Offline verification: leaf-cert public key must verify the message.
    assert_eq!(verify_bundle(&bundle, message), Ok(()));

    // Tampered message must fail.
    assert_eq!(
        verify_bundle(&bundle, b"tampered message"),
        Err(SignatureVerifyError::Mismatch)
    );
}

fn p256_self_signed_certificate(key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    use der::Encode;
    use p256::ecdsa::{Signature as P256Sig, signature::Signer as _};
    use x509_cert::spki::SubjectPublicKeyInfoOwned;

    let spki = SubjectPublicKeyInfoOwned::from_key(key.verifying_key()).expect("spki");
    let alg = AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_256,
        parameters: None,
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock");
    let tbs = RawTbs {
        version: x509_cert::certificate::Version::V3,
        serial_number: x509_cert::serial_number::SerialNumber::new(&[2]).expect("serial"),
        signature: alg.clone(),
        issuer: x509_cert::name::Name::default(),
        validity: x509_cert::time::Validity::new(
            x509_cert::time::Time::UtcTime(
                der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(
                    now.as_secs() - 60,
                ))
                .expect("nb"),
            ),
            x509_cert::time::Time::UtcTime(
                der::asn1::UtcTime::from_unix_duration(std::time::Duration::from_secs(
                    now.as_secs() + 3600,
                ))
                .expect("na"),
            ),
        ),
        subject: x509_cert::name::Name::default(),
        subject_public_key_info: spki,
    };
    let self_sig: P256Sig = key.sign(b"self");
    RawCert {
        tbs_certificate: tbs,
        signature_algorithm: alg,
        signature: der::asn1::BitString::new(0, self_sig.to_der().as_bytes().to_vec())
            .expect("bits"),
    }
    .to_der()
    .expect("der")
}

#[test]
fn bundle_verifies_p256_der_signature_and_rejects_tampered_message_digest() {
    use base64::Engine as _;
    use p256::ecdsa::{Signature as P256Sig, SigningKey as P256Key, signature::Signer as _};
    use sha2::Digest as _;

    let key = P256Key::from_slice(&[11u8; 32]).expect("p256 key");
    let message = b"p256 der bundle payload";
    let cert_der = p256_self_signed_certificate(&key);
    let sig: P256Sig = key.sign(message);
    let mut bundle = SigstoreBundle {
        media_type: BUNDLE_MEDIA_TYPE.to_string(),
        verification_material: BundleVerificationMaterial {
            x509_certificate_chain: BundleX509Chain {
                certificates: vec![BundleCertificate {
                    raw_bytes: base64::engine::general_purpose::STANDARD.encode(&cert_der),
                }],
            },
        },
        message_signature: BundleMessageSignature {
            message_digest: BundleMessageDigest {
                algorithm: "SHA2_256".to_string(),
                digest: base64::engine::general_purpose::STANDARD
                    .encode(sha2::Sha256::digest(message)),
            },
            signature: base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes()),
        },
    };
    assert_eq!(verify_bundle(&bundle, message), Ok(()));

    bundle.message_signature.message_digest.digest =
        base64::engine::general_purpose::STANDARD.encode([0u8; 32]);
    assert_eq!(
        verify_bundle(&bundle, message),
        Err(SignatureVerifyError::Mismatch)
    );
}

#[test]
fn bundle_rejects_wrong_media_type() {
    let signing_key = SigningKey::from_slice(&[9u8; 48]).expect("valid scalar");
    let certificate_der = self_signed_certificate(&signing_key);
    let signature: Signature = signing_key.sign(b"probe");
    let mut bundle =
        build_bundle(b"probe", &signature.to_bytes(), &certificate_der).expect("bundle");
    bundle.media_type = "application/json".to_string();
    assert!(matches!(
        verify_bundle(&bundle, b"probe"),
        Err(SignatureVerifyError::UnsupportedAlgorithm(_))
    ));
}

/// Build a minimal self-signed X.509 certificate carrying the signing
/// key's public key — stands in for the Fulcio-issued leaf in offline
/// tests (the real leaf comes from the Fulcio exchange). Constructed
/// directly from the x509-cert 0.2 DER types (no builder module there).
fn self_signed_certificate(signing_key: &SigningKey) -> Vec<u8> {
    use der::Encode;
    use der::asn1::{BitString, UtcTime};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;
    use x509_cert::time::Time;
    use x509_cert::time::Validity;

    let public_key = p384::PublicKey::from(signing_key.verifying_key());
    let spki = SubjectPublicKeyInfoOwned::from_key(&public_key).expect("spki");
    let algorithm = AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_384,
        parameters: None,
    };
    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    let not_before =
        UtcTime::from_unix_duration(Duration::from_secs(now.as_secs() - 60)).expect("time");
    let not_after =
        UtcTime::from_unix_duration(Duration::from_secs(now.as_secs() + 3600)).expect("time");
    let signature: Signature = signing_key.sign(b"self-signature");

    RawCert {
        tbs_certificate: RawTbs {
            version: x509_cert::certificate::Version::V3,
            serial_number: SerialNumber::new(&[1]).expect("serial"),
            signature: algorithm.clone(),
            issuer: Name::default(),
            validity: Validity::new(Time::UtcTime(not_before), Time::UtcTime(not_after)),
            subject: Name::default(),
            subject_public_key_info: spki,
        },
        signature_algorithm: algorithm,
        signature: BitString::new(0, signature.to_bytes().to_vec()).expect("bitstring"),
    }
    .to_der()
    .expect("der")
}
