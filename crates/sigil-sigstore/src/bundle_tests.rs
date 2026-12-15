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

fn p384_der_self_signed_certificate(key: &SigningKey) -> Vec<u8> {
    self_signed_certificate(key)
}

#[test]
fn bundle_verifies_p384_der_signature_and_rejects_tampered_message_digest() {
    use base64::Engine as _;
    use sha2::Digest as _;

    let key = SigningKey::from_slice(&[11u8; 48]).expect("p384 key");
    let message = b"p384 der bundle payload";
    let cert_der = p384_der_self_signed_certificate(&key);
    let sig: Signature = key.sign(message);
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
                algorithm: "SHA2_384".to_string(),
                digest: base64::engine::general_purpose::STANDARD
                    .encode(sha2::Sha384::digest(message)),
            },
            signature: base64::engine::general_purpose::STANDARD.encode(sig.to_der().as_bytes()),
        },
    };
    assert_eq!(verify_bundle(&bundle, message), Ok(()));

    bundle.message_signature.message_digest.digest =
        base64::engine::general_purpose::STANDARD.encode([0u8; 48]);
    assert_eq!(
        verify_bundle(&bundle, message),
        Err(SignatureVerifyError::Mismatch)
    );
}

#[cfg(not(feature = "legacy-public-sigstore-p256"))]
#[test]
fn bundle_and_http_fail_closed_for_p256_and_insecure_endpoints() {
    use aws_lc_rs::encoding::AsDer as _;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair as _};
    use base64::Engine as _;

    assert!(crate::http::build_http_client("http://fulcio.example.com").is_err());
    assert!(crate::http::build_http_client("https://fulcio.example.com").is_ok());

    let p256 = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).expect("p256");
    let spki_der = p256.public_key().as_der().expect("spki");
    let sig = p256.sign(&SystemRandom::new(), b"probe").expect("sig");
    assert!(
        crate::trust::verify_ecdsa_spki_or_sec1(spki_der.as_ref(), b"probe", sig.as_ref()).is_err()
    );
    let sha256_bundle = SigstoreBundle {
        media_type: BUNDLE_MEDIA_TYPE.to_string(),
        verification_material: BundleVerificationMaterial {
            x509_certificate_chain: BundleX509Chain {
                certificates: vec![BundleCertificate {
                    raw_bytes: base64::engine::general_purpose::STANDARD.encode(spki_der.as_ref()),
                }],
            },
        },
        message_signature: BundleMessageSignature {
            message_digest: BundleMessageDigest {
                algorithm: "SHA2_256".to_string(),
                digest: base64::engine::general_purpose::STANDARD.encode([0u8; 32]),
            },
            signature: base64::engine::general_purpose::STANDARD.encode(sig.as_ref()),
        },
    };
    assert!(matches!(
        verify_bundle(&sha256_bundle, b"probe"),
        Err(SignatureVerifyError::UnsupportedAlgorithm(_))
    ));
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
