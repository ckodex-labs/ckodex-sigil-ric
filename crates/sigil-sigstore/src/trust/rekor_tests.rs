use super::tests::cert_with_uri_san;
use crate::trust::rekor::{verify_inclusion_proof, verify_rekor_entry_binding, verify_rekor_set};
use crate::trust::types::{InclusionProof, RekorEntry, TrustError};
use base64::Engine as _;
use sha2::{Digest as _, Sha256, Sha384};

fn make_cert_pem_b64(cert_der: &[u8]) -> String {
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(cert_der)
    );
    base64::engine::general_purpose::STANDARD.encode(pem.as_bytes())
}

fn make_hashedrekord_body(
    alg: &str,
    artifact_hash_hex: &str,
    signature_b64: &str,
    cert_der: &[u8],
) -> String {
    let json = serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": alg, "value": artifact_hash_hex}},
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

fn make_entry(body: String, log_id: String) -> RekorEntry {
    RekorEntry {
        body,
        integrated_time: 1700000000,
        log_id,
        log_index: 0,
        signed_entry_timestamp: None,
        inclusion_proof: None,
    }
}

#[test]
fn rekor_binding_accepts_matching_entry() {
    let message = b"test artifact";
    let artifact_hash = hex::encode(Sha256::digest(message));
    let sig_b64 = "dGVzdC1zaWc=";
    let cert_der = test_leaf_cert_der("https://sigil.test/a");
    let entry = make_entry(
        make_hashedrekord_body("sha256", &artifact_hash, sig_b64, &cert_der),
        "a".repeat(64),
    );
    let bundle = make_test_bundle(sig_b64, &cert_der);
    assert_eq!(verify_rekor_entry_binding(&entry, message, &bundle), Ok(()));
}

#[test]
fn rekor_binding_rejects_wrong_artifact() {
    let sig_b64 = "dGVzdC1zaWc=";
    let cert_der = test_leaf_cert_der("https://sigil.test/a");
    let entry = make_entry(
        make_hashedrekord_body("sha256", "deadbeef", sig_b64, &cert_der),
        "a".repeat(64),
    );
    let bundle = make_test_bundle(sig_b64, &cert_der);
    let err = verify_rekor_entry_binding(&entry, b"different artifact", &bundle)
        .expect_err("wrong artifact must fail");
    assert!(matches!(err, TrustError::RekorBinding(_)));
}

#[test]
fn rekor_binding_rejects_wrong_signature() {
    let message = b"test artifact";
    let artifact_hash = hex::encode(Sha256::digest(message));
    let cert_der = test_leaf_cert_der("https://sigil.test/a");
    let entry = make_entry(
        make_hashedrekord_body("sha256", &artifact_hash, "b3RoZXItc2ln", &cert_der),
        "a".repeat(64),
    );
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
    let entry = make_entry(
        make_hashedrekord_body("sha256", &artifact_hash, sig_b64, &cert_a),
        "a".repeat(64),
    );
    let bundle = make_test_bundle(sig_b64, &cert_b);
    let err = verify_rekor_entry_binding(&entry, message, &bundle)
        .expect_err("mismatched logged leaf certificate must fail");
    assert!(matches!(err, TrustError::RekorBinding(_)));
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
    let entry = make_entry(
        base64::engine::general_purpose::STANDARD.encode(body),
        hex::encode(Sha256::digest(&spki_der)),
    );
    let canonical = format!(
        r#"{{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}}"#,
        entry.body, entry.integrated_time, entry.log_id, entry.log_index
    );
    let der_sig: P256Signature = rk.sign(canonical.as_bytes());
    let set_b64 = base64::engine::general_purpose::STANDARD.encode(der_sig.to_der().as_bytes());
    assert_eq!(verify_rekor_set(&entry, &set_b64, &spki_der), Ok(()));

    let mut leaf_h = Sha256::new();
    leaf_h.update([0x00]);
    leaf_h.update(body);
    let root_bytes: [u8; 32] = leaf_h.finalize().into();
    let cp = sign_rekor_checkpoint_root(&rk, 1, root_bytes);
    let good_proof = InclusionProof {
        log_index: 0,
        root_hash: hex::encode(root_bytes),
        tree_size: 1,
        hashes: vec![],
        checkpoint: Some(cp),
    };
    assert_eq!(
        verify_inclusion_proof(&entry, &good_proof, Some(&spki_der), true),
        Ok(())
    );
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

#[test]
fn inclusion_proof_bounds_reject_zero_tree_truncated_path_and_index_mismatch() {
    let body = b"{\"kind\":\"hashedrekord\"}";
    let mut leaf_h = Sha256::new();
    leaf_h.update([0x00]);
    leaf_h.update(body);
    let root_hex = hex::encode(leaf_h.finalize());
    let mut entry = make_entry(
        base64::engine::general_purpose::STANDARD.encode(body),
        "a".repeat(64),
    );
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
    let msg = b"sha384 artifact";
    let digest = hex::encode(Sha384::digest(msg));
    let sig_b64 = "dGVzdC1zaWc=";
    let cert_der = test_leaf_cert_der("https://sigil.test/sha384");
    let bundle = make_test_bundle(sig_b64, &cert_der);
    let ok_entry = make_entry(
        make_hashedrekord_body("sha384", &digest, sig_b64, &cert_der),
        "a".repeat(64),
    );
    let bad_entry = make_entry(
        make_hashedrekord_body("sha512", &digest, sig_b64, &cert_der),
        "a".repeat(64),
    );
    assert_eq!(verify_rekor_entry_binding(&ok_entry, msg, &bundle), Ok(()));
    assert!(verify_rekor_entry_binding(&bad_entry, msg, &bundle).is_err());
}
