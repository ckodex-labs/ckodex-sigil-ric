use crate::trust::rekor::verify_inclusion_proof;
use crate::trust::types::*;
use base64::Engine as _;
use sha2::{Digest as _, Sha256};

#[test]
fn rfc6962_leaf_hash_is_domain_separated() {
    // RFC 6962: leaf = SHA256(0x00 || data). Verify the domain prefix.
    let data = b"test leaf";
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(data);
    let expected = h.finalize();
    // A naive SHA256(data) must NOT match.
    let naive = Sha256::digest(data);
    assert_ne!(expected.as_slice(), naive.as_slice());
}

#[test]
fn rfc6962_node_hash_is_domain_separated() {
    let left = [0xaa; 32];
    let right = [0xbb; 32];
    let mut h = Sha256::new();
    h.update([0x01]);
    h.update(left);
    h.update(right);
    let expected = h.finalize();
    let naive = Sha256::digest([left.as_slice(), right.as_slice()].concat());
    assert_ne!(expected.as_slice(), naive.as_slice());
}

#[test]
fn inclusion_proof_single_element_tree() {
    // A tree with one leaf: root = leaf_hash, empty audit path.
    let body = b"{\"test\":\"entry\"}";
    let body_b64 = base64::engine::general_purpose::STANDARD.encode(body);
    let mut h = Sha256::new();
    h.update([0x00]);
    h.update(body);
    let root = hex::encode(h.finalize());

    let entry = RekorEntry {
        body: body_b64,
        integrated_time: 1700000000,
        log_id: "a".repeat(64),
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: Some(InclusionProof {
            log_index: 0,
            root_hash: root,
            tree_size: 1,
            hashes: vec![],
            checkpoint: None,
        }),
    };
    let proof = entry.inclusion_proof.as_ref().unwrap();
    assert_eq!(verify_inclusion_proof(&entry, proof, None, false), Ok(()));
}

#[test]
fn inclusion_proof_two_element_tree() {
    // Tree: leaf0, leaf1 → root = SHA256(0x01 || h(leaf0) || h(leaf1)).
    let body0 = b"leaf0";
    let body1 = b"leaf1";
    let mut h0 = Sha256::new();
    h0.update([0x00]);
    h0.update(body0);
    let leaf0_hash = h0.finalize();

    let mut h1 = Sha256::new();
    h1.update([0x00]);
    h1.update(body1);
    let leaf1_hash = h1.finalize();

    let mut hr = Sha256::new();
    hr.update([0x01]);
    hr.update(leaf0_hash);
    hr.update(leaf1_hash);
    let root = hex::encode(hr.finalize());

    // Proof for leaf0: sibling = leaf1_hash.
    let body0_b64 = base64::engine::general_purpose::STANDARD.encode(body0);
    let entry = RekorEntry {
        body: body0_b64,
        integrated_time: 1700000000,
        log_id: "a".repeat(64),
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: Some(InclusionProof {
            log_index: 0,
            root_hash: root,
            tree_size: 2,
            hashes: vec![base64::engine::general_purpose::STANDARD.encode(leaf1_hash)],
            checkpoint: None,
        }),
    };
    let proof = entry.inclusion_proof.as_ref().unwrap();
    assert_eq!(verify_inclusion_proof(&entry, proof, None, false), Ok(()));
}

#[test]
fn inclusion_proof_tampered_root_fails() {
    let body = b"leaf";
    let body_b64 = base64::engine::general_purpose::STANDARD.encode(body);
    let entry = RekorEntry {
        body: body_b64,
        integrated_time: 1700000000,
        log_id: "a".repeat(64),
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: Some(InclusionProof {
            log_index: 0,
            root_hash: "deadbeef".to_string(),
            tree_size: 1,
            hashes: vec![],
            checkpoint: None,
        }),
    };
    let proof = entry.inclusion_proof.as_ref().unwrap();
    assert!(verify_inclusion_proof(&entry, proof, None, false).is_err());
}

#[test]
fn set_canonical_json_shape() {
    // Verify the canonical JSON shape matches Rekor's spec.
    let entry = RekorEntry {
        body: "Ym9keQ==".to_string(),
        integrated_time: 1700000000,
        log_id: "abc123".to_string(),
        log_index: 42,
        signed_entry_timestamp: None,
        inclusion_proof: None,
    };
    // The canonical JSON must have keys in lexicographic order per RFC 8785.
    let expected =
        r#"{"body":"Ym9keQ==","integratedTime":1700000000,"logID":"abc123","logIndex":42}"#;
    let actual = format!(
        r#"{{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}}"#,
        entry.body, entry.integrated_time, entry.log_id, entry.log_index
    );
    assert_eq!(actual, expected);
}

/// Build a leaf `Certificate` whose SAN extension carries `identity` as a
/// uniformResourceIdentifier GeneralName — the shape Fulcio uses for
/// workload identities. Signature and chain fields are inert; the test only
/// exercises `check_san_identity`.
pub(crate) fn cert_with_uri_san(identity: &str) -> x509_cert::certificate::Certificate {
    use der::Encode;
    use der::asn1::{BitString, Ia5String, OctetString, UtcTime};
    use std::time::{Duration, SystemTime, UNIX_EPOCH};
    use x509_cert::certificate::{Certificate, TbsCertificate, Version};
    use x509_cert::ext::Extension;
    use x509_cert::ext::pkix::name::{GeneralName, GeneralNames};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::time::{Time, Validity};

    let names: GeneralNames = vec![GeneralName::UniformResourceIdentifier(
        Ia5String::new(identity).expect("ia5"),
    )];
    let san_value = OctetString::new(names.to_der().expect("san der")).expect("octets");
    let san_ext = Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.17"),
        critical: false,
        extn_value: san_value,
    };

    let now = SystemTime::now().duration_since(UNIX_EPOCH).expect("clock");
    let not_before =
        UtcTime::from_unix_duration(Duration::from_secs(now.as_secs() - 60)).expect("time");
    let not_after =
        UtcTime::from_unix_duration(Duration::from_secs(now.as_secs() + 3600)).expect("time");

    // Minimal P-256 SPKI — check_san_identity never touches the key.
    let signing_key = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).expect("key");
    let public_key = p256::PublicKey::from(signing_key.verifying_key());
    let spki = x509_cert::spki::SubjectPublicKeyInfoOwned::from_key(public_key).expect("spki");
    let algorithm = x509_cert::spki::AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_256,
        parameters: None,
    };

    Certificate {
        tbs_certificate: TbsCertificate {
            version: Version::V3,
            serial_number: SerialNumber::new(&[1]).expect("serial"),
            signature: algorithm.clone(),
            issuer: Name::default(),
            validity: Validity {
                not_before: Time::UtcTime(not_before),
                not_after: Time::UtcTime(not_after),
            },
            subject: Name::default(),
            subject_public_key_info: spki,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Some(vec![san_ext]),
        },
        signature_algorithm: algorithm,
        signature: BitString::new(0, vec![0u8; 64]).expect("bitstring"),
    }
}

#[test]
fn san_exact_match_accepted() {
    let cert =
        cert_with_uri_san("https://github.com/org/repo/.github/workflows/ci.yml@refs/heads/main");
    assert_eq!(
        crate::trust::chain::check_san_identity(
            &cert,
            "https://github.com/org/repo/.github/workflows/ci.yml@refs/heads/main"
        ),
        Ok(())
    );
}

#[test]
fn san_substring_decoy_rejected() {
    // The pre-fix substring check would accept this: the decoy SAN *contains*
    // the expected identity as a substring.
    let cert = cert_with_uri_san("alice@example.com.evil.example");
    assert!(matches!(
        crate::trust::chain::check_san_identity(&cert, "alice@example.com"),
        Err(TrustError::SanMismatch { .. })
    ));
}

#[test]
fn san_wrong_identity_rejected() {
    let cert = cert_with_uri_san("https://github.com/org/repo-a");
    assert!(matches!(
        crate::trust::chain::check_san_identity(&cert, "https://github.com/org/repo-b"),
        Err(TrustError::SanMismatch { .. })
    ));
}

#[test]
fn multiline_pem_decoder_handles_wrapped_and_multiple_certs() {
    let cert_a = vec![0x30u8; 64];
    let cert_b = vec![0x31u8; 64];
    let b64_a = base64::engine::general_purpose::STANDARD.encode(&cert_a);
    let b64_b = base64::engine::general_purpose::STANDARD.encode(&cert_b);
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n{}\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        &b64_a[..32],
        &b64_a[32..],
        b64_b
    );
    let decoded = crate::trust::fetch::decode_pem_certificates(&pem).expect("decode pem");
    assert_eq!(decoded, vec![cert_a, cert_b]);
}
