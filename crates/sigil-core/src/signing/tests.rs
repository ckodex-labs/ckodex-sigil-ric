use super::*;

fn signer() -> EcdsaP384Signer {
    EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("valid scalar")
}

fn message() -> Vec<u8> {
    let raw = "a".repeat(96);
    let canonical = "b".repeat(96);
    receipt_message(&raw, &canonical, "sha384", "nfc", "cl100k_base", 9)
}

fn signed_receipt_signature(s: &EcdsaP384Signer, msg: &[u8]) -> ReceiptSignature {
    ReceiptSignature {
        algorithm: s.algorithm(),
        key_id: s.key_id(),
        signature: hex_digest(&s.sign(msg)),
    }
}

#[test]
fn sign_and_verify_roundtrip() {
    let signer = signer();
    let receipt_signature = signed_receipt_signature(&signer, &message());
    assert_eq!(
        verify_receipt_signature(
            &message(),
            &receipt_signature,
            &signer.verification_key_hex()
        ),
        Ok(())
    );
    let pem = signer.public_key_pem().expect("valid pem");
    assert_eq!(
        verify_receipt_signature(&message(), &receipt_signature, &pem),
        Ok(())
    );
    let temp_dir = tempfile::tempdir().expect("temp dir");
    let pem_path = temp_dir.path().join("key.pub.pem");
    std::fs::write(&pem_path, &pem).expect("write pem");
    assert_eq!(
        verify_receipt_signature(
            &message(),
            &receipt_signature,
            pem_path.to_str().expect("valid path")
        ),
        Err(SignatureVerifyError::InvalidKey)
    );
}

#[test]
fn tampered_message_fails_verification() {
    let signer = signer();
    let receipt_signature = signed_receipt_signature(&signer, &message());
    let tampered = receipt_message(
        &"c".repeat(96),
        &"b".repeat(96),
        "sha384",
        "nfc",
        "cl100k_base",
        9,
    );
    assert_eq!(
        verify_receipt_signature(
            &tampered,
            &receipt_signature,
            &signer.verification_key_hex()
        ),
        Err(SignatureVerifyError::Mismatch)
    );
}

#[test]
fn wrong_key_fails_verification() {
    let signer = signer();
    let other = EcdsaP384Signer::from_private_key_bytes(&[7u8; 48]).expect("valid scalar");
    let receipt_signature = signed_receipt_signature(&signer, &message());
    assert_ne!(
        verify_receipt_signature(
            &message(),
            &receipt_signature,
            &other.verification_key_hex()
        ),
        Ok(())
    );
}

#[test]
fn garbage_signature_hex_is_rejected() {
    let signer = signer();
    let receipt_signature = ReceiptSignature {
        algorithm: "ecdsa-p384-sha384".to_string(),
        key_id: signer.key_id(),
        signature: "zz".to_string(),
    };
    assert_eq!(
        verify_receipt_signature(
            &message(),
            &receipt_signature,
            &signer.verification_key_hex()
        ),
        Err(SignatureVerifyError::InvalidSignature)
    );
}

#[test]
fn unsupported_algorithm_is_rejected() {
    let signer = signer();
    let receipt_signature = ReceiptSignature {
        algorithm: "ed25519".to_string(),
        key_id: signer.key_id(),
        signature: hex_digest(&signer.sign(&message())),
    };
    assert_eq!(
        verify_receipt_signature(
            &message(),
            &receipt_signature,
            &signer.verification_key_hex()
        ),
        Err(SignatureVerifyError::UnsupportedAlgorithm(
            "ed25519".to_string()
        ))
    );
}

#[test]
fn signatures_are_deterministic_and_key_ids_stable() {
    let signer = signer();
    assert_eq!(signer.sign(&message()), signer.sign(&message()));
    assert_eq!(
        signer.key_id(),
        EcdsaP384Signer::from_private_key_bytes(&[42u8; 48])
            .expect("valid scalar")
            .key_id()
    );
    assert_ne!(
        signer.key_id(),
        EcdsaP384Signer::from_private_key_bytes(&[43u8; 48])
            .expect("valid scalar")
            .key_id()
    );
}

#[test]
fn zero_scalar_is_rejected() {
    assert_eq!(
        EcdsaP384Signer::from_private_key_bytes(&[0u8; 48]).err(),
        Some(InvalidSigningKey)
    );
}

#[test]
fn pkcs8_pem_roundtrip_preserves_key_identity() {
    let signer = EcdsaP384Signer::generate().expect("generate");
    let pem = signer.to_pkcs8_pem().expect("pkcs8 pem");
    assert!(pem.contains("BEGIN PRIVATE KEY"));
    let reloaded = EcdsaP384Signer::from_pkcs8_pem(&pem).expect("parse pem");
    assert_eq!(signer.key_id(), reloaded.key_id());
    assert_eq!(
        signer.verification_key_hex(),
        reloaded.verification_key_hex()
    );
    // Signatures from the reloaded key verify against the original key.
    let msg = b"pkcs8 roundtrip";
    let receipt_signature = ReceiptSignature {
        algorithm: reloaded.algorithm(),
        key_id: reloaded.key_id(),
        signature: hex_digest(&reloaded.sign(msg)),
    };
    assert_eq!(
        verify_receipt_signature(msg, &receipt_signature, &signer.verification_key_hex()),
        Ok(())
    );
}

#[test]
fn public_key_pem_is_valid_spki() {
    let signer = EcdsaP384Signer::generate().expect("generate");
    let pem = signer.public_key_pem().expect("spki pem");
    assert!(pem.contains("BEGIN PUBLIC KEY"));
}

#[test]
fn generated_keys_are_unique() {
    let a = EcdsaP384Signer::generate().expect("generate");
    let b = EcdsaP384Signer::generate().expect("generate");
    assert_ne!(a.key_id(), b.key_id());
}

#[test]
fn malformed_unicode_signature_and_unicode_key_path_do_not_panic() {
    let s = signer();
    let mut sig = signed_receipt_signature(&s, &message());
    sig.signature = "🔥".repeat(48);
    assert_eq!(
        verify_receipt_signature(&message(), &sig, &s.verification_key_hex()),
        Err(SignatureVerifyError::InvalidSignature)
    );
    sig.signature = "éa".to_string();
    assert_eq!(
        verify_receipt_signature(&message(), &sig, &s.verification_key_hex()),
        Err(SignatureVerifyError::InvalidSignature)
    );

    let dir = tempfile::tempdir().expect("temp dir");
    let unicode_path = dir.path().join("éé.pub.pem");
    std::fs::write(&unicode_path, s.public_key_pem().expect("pem")).expect("write");
    let valid_sig = signed_receipt_signature(&s, &message());
    assert_eq!(
        verify_receipt_signature(&message(), &valid_sig, unicode_path.to_str().expect("utf8")),
        Err(SignatureVerifyError::InvalidKey)
    );
    assert_eq!(
        verifying_key_id(unicode_path.to_str().expect("utf8")),
        Err(SignatureVerifyError::InvalidKey)
    );
}
