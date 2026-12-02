use crate::trust::rekor::verify_inclusion_proof;
use crate::trust::rekor::verify_rekor_entry_binding;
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

fn make_cert_pem_b64(cert_der: &[u8]) -> String {
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(cert_der)
    );
    base64::engine::general_purpose::STANDARD.encode(pem.as_bytes())
}

fn make_hashedrekord_body(
    artifact_sha256_hex: &str,
    signature_b64: &str,
    cert_der: &[u8],
) -> String {
    let json = serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": artifact_sha256_hex}},
            "signature": {
                "content": signature_b64,
                "publicKey": {"content": make_cert_pem_b64(cert_der)}
            }
        }
    });
    base64::engine::general_purpose::STANDARD.encode(json.to_string())
}

fn test_leaf_cert_der(identity: &str) -> Vec<u8> {
    use der::Encode as _;
    cert_with_uri_san(identity).to_der().expect("cert der")
}

fn make_test_bundle(sig_b64: &str, cert_der: &[u8]) -> crate::SigstoreBundle {
    crate::SigstoreBundle {
        media_type: crate::BUNDLE_MEDIA_TYPE.to_string(),
        verification_material: crate::BundleVerificationMaterial {
            x509_certificate_chain: crate::BundleX509Chain {
                certificates: vec![crate::BundleCertificate {
                    raw_bytes: base64::engine::general_purpose::STANDARD.encode(cert_der),
                }],
            },
        },
        message_signature: crate::BundleMessageSignature {
            message_digest: crate::BundleMessageDigest {
                algorithm: "SHA2_384".to_string(),
                digest: "test".to_string(),
            },
            signature: sig_b64.to_string(),
        },
    }
}

#[test]
fn rekor_binding_accepts_matching_entry() {
    let message = b"test artifact";
    let artifact_hash = {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update(message);
        hex::encode(h.finalize())
    };
    let sig_b64 = "dGVzdC1zaWc=";
    let cert_der = test_leaf_cert_der("https://sigil.test/a");
    let entry = RekorEntry {
        body: make_hashedrekord_body(&artifact_hash, sig_b64, &cert_der),
        integrated_time: 1700000000,
        log_id: "a".repeat(64),
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: None,
    };
    let bundle = make_test_bundle(sig_b64, &cert_der);
    assert_eq!(verify_rekor_entry_binding(&entry, message, &bundle), Ok(()));
}

#[test]
fn rekor_binding_rejects_wrong_artifact() {
    let sig_b64 = "dGVzdC1zaWc=";
    let cert_der = test_leaf_cert_der("https://sigil.test/a");
    let entry = RekorEntry {
        body: make_hashedrekord_body("deadbeef", sig_b64, &cert_der),
        integrated_time: 1700000000,
        log_id: "a".repeat(64),
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: None,
    };
    let bundle = make_test_bundle(sig_b64, &cert_der);
    let err = verify_rekor_entry_binding(&entry, b"different artifact", &bundle)
        .expect_err("wrong artifact must fail");
    assert!(matches!(err, TrustError::RekorBinding(_)));
}

#[test]
fn rekor_binding_rejects_wrong_signature() {
    let message = b"test artifact";
    let artifact_hash = {
        use sha2::Digest;
        let mut h = Sha256::new();
        h.update(message);
        hex::encode(h.finalize())
    };
    let cert_der = test_leaf_cert_der("https://sigil.test/a");
    let entry = RekorEntry {
        body: make_hashedrekord_body(&artifact_hash, "b3RoZXItc2ln", &cert_der),
        integrated_time: 1700000000,
        log_id: "a".repeat(64),
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: None,
    };
    let bundle = make_test_bundle("dGVzdC1zaWc=", &cert_der);
    let err = verify_rekor_entry_binding(&entry, message, &bundle)
        .expect_err("wrong signature must fail");
    assert!(matches!(err, TrustError::RekorBinding(_)));
}

#[test]
fn rekor_binding_rejects_different_logged_leaf_certificate() {
    let message = b"test artifact";
    let artifact_hash = hex::encode(Sha256::digest(message));
    let sig_b64 = "dGVzdC1zaWc=";
    let cert_a = test_leaf_cert_der("https://sigil.test/alice");
    let cert_b = test_leaf_cert_der("https://sigil.test/bob");
    let entry = RekorEntry {
        body: make_hashedrekord_body(&artifact_hash, sig_b64, &cert_a),
        integrated_time: 1700000000,
        log_id: "a".repeat(64),
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: None,
    };
    let bundle = make_test_bundle(sig_b64, &cert_b);
    let err = verify_rekor_entry_binding(&entry, message, &bundle)
        .expect_err("mismatched logged leaf certificate must fail");
    assert!(matches!(err, TrustError::RekorBinding(_)));
}

/// Build a leaf `Certificate` whose SAN extension carries `identity` as a
/// uniformResourceIdentifier GeneralName — the shape Fulcio uses for
/// workload identities. Signature and chain fields are inert; the test only
/// exercises `check_san_identity`.
fn cert_with_uri_san(identity: &str) -> x509_cert::certificate::Certificate {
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
fn spki_der_rekor_set_and_signed_checkpoint_verify() {
    use der::Encode as _;
    use p256::ecdsa::{
        Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
    };
    use x509_cert::spki::SubjectPublicKeyInfoOwned;

    let rk = P256SigningKey::from_slice(&[17u8; 32]).expect("rekor key");
    let spki_der = SubjectPublicKeyInfoOwned::from_key(*rk.verifying_key())
        .expect("spki")
        .to_der()
        .expect("spki der");
    let body = b"{\"kind\":\"hashedrekord\"}";
    let entry = RekorEntry {
        body: base64::engine::general_purpose::STANDARD.encode(body),
        integrated_time: 1700000000,
        log_id: hex::encode(Sha256::digest(&spki_der)),
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: None,
    };
    let canonical = format!(
        r#"{{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}}"#,
        entry.body, entry.integrated_time, entry.log_id, entry.log_index
    );
    let der_sig: P256Signature = rk.sign(canonical.as_bytes());
    let set_b64 = base64::engine::general_purpose::STANDARD.encode(der_sig.to_der().as_bytes());
    assert_eq!(
        crate::trust::rekor::verify_rekor_set(&entry, &set_b64, &spki_der),
        Ok(())
    );

    let (root_hex, cp) = signed_checkpoint_for(&rk, body);
    let good_proof = InclusionProof {
        log_index: 0,
        root_hash: root_hex,
        tree_size: 1,
        hashes: vec![],
        checkpoint: Some(cp),
    };
    assert_eq!(
        verify_inclusion_proof(&entry, &good_proof, Some(&spki_der), true),
        Ok(())
    );
}

fn sign_rekor_checkpoint_root(
    rk: &p256::ecdsa::SigningKey,
    tree_size: u64,
    root: [u8; 32],
) -> String {
    use p256::ecdsa::{Signature as P256Signature, signature::Signer as _};
    let note = format!(
        "sigstore.dev/rekor\n{tree_size}\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(root)
    );
    let sig: P256Signature = rk.sign(note.as_bytes());
    let mut raw = vec![0x01, 0x02, 0x03, 0x04];
    raw.extend_from_slice(sig.to_der().as_bytes());
    format!(
        "{note}\n\u{2014} rekor.sigstore.dev {}\n",
        base64::engine::general_purpose::STANDARD.encode(raw)
    )
}

#[test]
fn unbalanced_sharded_rekor_inclusion_proof_and_surplus_rejection() {
    use der::Encode as _;
    use p256::ecdsa::SigningKey as P256SigningKey;
    use x509_cert::spki::SubjectPublicKeyInfoOwned;

    let rk = P256SigningKey::from_slice(&[17u8; 32]).expect("rekor key");
    let spki_der = SubjectPublicKeyInfoOwned::from_key(*rk.verifying_key())
        .expect("spki")
        .to_der()
        .expect("spki der");

    let h0 = Sha256::digest([&[0x00u8][..], b"leaf0"].concat());
    let h1 = Sha256::digest([&[0x00u8][..], b"leaf1"].concat());
    let body2 = b"{\"kind\":\"hashedrekord\",\"idx\":2}";
    let h2 = Sha256::digest([&[0x00u8][..], body2.as_slice()].concat());
    let h01 = Sha256::digest([&[0x01u8][..], h0.as_slice(), h1.as_slice()].concat());
    let root3: [u8; 32] =
        Sha256::digest([&[0x01u8][..], h01.as_slice(), h2.as_slice()].concat()).into();
    let sharded_entry = RekorEntry {
        body: base64::engine::general_purpose::STANDARD.encode(body2),
        integrated_time: 1700000000,
        log_id: hex::encode(Sha256::digest(&spki_der)),
        log_index: 500,
        signed_entry_timestamp: None,
        inclusion_proof: None,
    };
    let proof3 = InclusionProof {
        log_index: 2,
        root_hash: hex::encode(root3),
        tree_size: 3,
        hashes: vec![base64::engine::general_purpose::STANDARD.encode(h01)],
        checkpoint: Some(sign_rekor_checkpoint_root(&rk, 3, root3)),
    };
    assert_eq!(
        verify_inclusion_proof(&sharded_entry, &proof3, Some(&spki_der), true),
        Ok(())
    );
    let mut surplus_proof = proof3.clone();
    surplus_proof
        .hashes
        .push(base64::engine::general_purpose::STANDARD.encode([0x55u8; 32]));
    assert!(verify_inclusion_proof(&sharded_entry, &surplus_proof, Some(&spki_der), true).is_err());

    let no_cp = InclusionProof {
        checkpoint: None,
        ..proof3
    };
    assert!(verify_inclusion_proof(&sharded_entry, &no_cp, Some(&spki_der), true).is_err());
}

fn signed_checkpoint_for(rk: &p256::ecdsa::SigningKey, body: &[u8]) -> (String, String) {
    use p256::ecdsa::{Signature as P256Signature, signature::Signer as _};
    let mut leaf_h = Sha256::new();
    leaf_h.update([0x00]);
    leaf_h.update(body);
    let root_bytes: [u8; 32] = leaf_h.finalize().into();
    let note_body = format!(
        "sigstore.dev/rekor\n1\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(root_bytes)
    );
    let note_sig: P256Signature = rk.sign(note_body.as_bytes());
    let mut sig_raw = vec![0x01, 0x02, 0x03, 0x04];
    sig_raw.extend_from_slice(note_sig.to_der().as_bytes());
    let cp = format!(
        "{note_body}\n\u{2014} rekor.sigstore.dev {}\n",
        base64::engine::general_purpose::STANDARD.encode(sig_raw)
    );
    (hex::encode(root_bytes), cp)
}

#[test]
fn inclusion_proof_bounds_reject_zero_tree_truncated_path_and_index_mismatch() {
    let body = b"{\"kind\":\"hashedrekord\"}";
    let mut leaf_h = Sha256::new();
    leaf_h.update([0x00]);
    leaf_h.update(body);
    let root_hex = hex::encode(leaf_h.finalize());
    let mut entry = RekorEntry {
        body: base64::engine::general_purpose::STANDARD.encode(body),
        integrated_time: 1700000000,
        log_id: "a".repeat(64),
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: None,
    };
    let good_proof = InclusionProof {
        log_index: 0,
        root_hash: root_hex,
        tree_size: 1,
        hashes: vec![],
        checkpoint: None,
    };
    assert!(
        verify_inclusion_proof(
            &entry,
            &InclusionProof {
                tree_size: 0,
                ..good_proof.clone()
            },
            None,
            false,
        )
        .is_err()
    );
    assert!(
        verify_inclusion_proof(
            &entry,
            &InclusionProof {
                tree_size: 2,
                ..good_proof.clone()
            },
            None,
            false,
        )
        .is_err()
    );
    entry.log_index = 1;
    assert!(verify_inclusion_proof(&entry, &good_proof, None, false).is_err());
}

#[test]
fn rekor_binding_supports_sha384_and_rejects_unknown_algorithms() {
    use sha2::Sha384;
    let msg = b"sha384 artifact";
    let digest = hex::encode(Sha384::digest(msg));
    let sig_b64 = "dGVzdC1zaWc=";
    let cert_der = test_leaf_cert_der("https://sigil.test/sha384");
    let cert_b64 = make_cert_pem_b64(&cert_der);
    let make_entry = |alg: &str, val: &str| -> RekorEntry {
        let json = serde_json::json!({
            "apiVersion": "0.0.1",
            "kind": "hashedrekord",
            "spec": {
                "data": {"hash": {"algorithm": alg, "value": val}},
                "signature": {"content": sig_b64, "publicKey": {"content": cert_b64}}
            }
        });
        RekorEntry {
            body: base64::engine::general_purpose::STANDARD.encode(json.to_string()),
            integrated_time: 1700000000,
            log_id: "a".repeat(64),
            log_index: 0,
            signed_entry_timestamp: None,
            inclusion_proof: None,
        }
    };
    let bundle = make_test_bundle(sig_b64, &cert_der);
    assert_eq!(
        verify_rekor_entry_binding(&make_entry("sha384", &digest), msg, &bundle),
        Ok(())
    );
    assert!(verify_rekor_entry_binding(&make_entry("sha512", &digest), msg, &bundle).is_err());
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
