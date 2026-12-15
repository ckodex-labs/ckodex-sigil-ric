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

#[test]
fn encrypt_pkcs8_rejects_empty_der_and_sec1_helper_normalizes_compressed_pem() {
    use p384::pkcs8::EncodePublicKey as _;

    assert_eq!(
        pkcs8_enc::encrypt_pkcs8_der_to_pem(
            &[],
            "strong-passphrase",
            pkcs8_enc::DEFAULT_PBKDF2_ITERATIONS
        ),
        Err(InvalidSigningKey)
    );

    let s = signer();
    let expected_sec1 =
        verifying_key_uncompressed_sec1_inline(&s.verification_key_hex()).expect("hex sec1");
    let uncompressed_pem = s.public_key_pem().expect("uncompressed pem");
    assert_eq!(
        verifying_key_uncompressed_sec1_inline(&uncompressed_pem).expect("uncompressed pem sec1"),
        expected_sec1
    );

    let compressed = s.signing_key.verifying_key().to_sec1_point(true);
    let mut spki_der = Vec::with_capacity(23 + 49);
    // RFC 5480 SPKI SEQUENCE header for secp384r1 with 49-byte compressed point (BIT STRING len 50 = 0x32)
    spki_der.extend_from_slice(&[
        0x30, 0x46, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05,
        0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x32, 0x00,
    ]);
    spki_der.extend_from_slice(compressed.as_bytes());
    let vk = p384::ecdsa::VerifyingKey::from_public_key_der(&spki_der).expect("compressed spki");
    let canonical_pem = vk.to_public_key_pem(LineEnding::LF).expect("pem");
    let compressed_pem = pem_rfc7468::encode_string("PUBLIC KEY", LineEnding::LF, &spki_der)
        .expect("compressed pem");
    assert_ne!(compressed_pem, canonical_pem);
    assert_eq!(
        verifying_key_uncompressed_sec1_inline(&compressed_pem).expect("compressed pem sec1"),
        expected_sec1
    );
}

#[test]
fn ml_dsa_65_signs_verifies_encrypts_and_attests_fail_closed() {
    let signer = MlDsa65Signer::from_seed(&[33u8; 32]);
    let msg = b"ml-dsa-65 receipt payload";
    let sig_bytes = signer.sign(msg);
    assert_eq!(sig_bytes.len(), ML_DSA_65_SIGNATURE_BYTES);
    let sig = ReceiptSignature {
        algorithm: ML_DSA_65_ALGORITHM.to_string(),
        key_id: signer.key_id(),
        signature: hex_digest(&sig_bytes),
    };
    let pem = signer.public_key_pem().expect("spki pem");
    let hex_key = signer.verification_key_hex();
    assert_eq!(verifying_key_id_inline(&pem), Ok(signer.key_id()));
    assert_eq!(verifying_key_id_inline(&hex_key), Ok(signer.key_id()));
    assert_eq!(
        verify_receipt_signature_inline_returning_key_id(msg, &sig, &pem),
        Ok(signer.key_id())
    );
    assert!(verify_receipt_signature(msg, &sig, &hex_key).is_ok());

    let mut wrong_alg = sig.clone();
    wrong_alg.algorithm = "ecdsa-p384-sha384".to_string();
    assert!(verify_receipt_signature(msg, &wrong_alg, &pem).is_err());
    assert!(verify_receipt_signature(b"tampered", &sig, &pem).is_err());

    let enc = signer
        .to_encrypted_pkcs8_pem("secret-pass")
        .expect("encrypt");
    assert!(MlDsa65Signer::from_pkcs8_pem_with_passphrase(&enc, Some("wrong")).is_err());
    let restored =
        MlDsa65Signer::from_pkcs8_pem_with_passphrase(&enc, Some("secret-pass")).expect("decrypt");
    assert_eq!(restored.key_id(), signer.key_id());

    let engine = crate::Sigil::new(
        crate::Vocab::tiktoken("cl100k_base"),
        crate::Policy::default(),
    )
    .expect("engine")
    .with_receipt_signer(std::sync::Arc::new(signer.clone()));
    let output = engine.scan_text("ml-dsa-65 engine receipt").expect("scan");
    let dsse = crate::attest_representation(&output.receipt, &signer).expect("attest");
    assert!(crate::verify_attestation(&dsse, &pem).is_ok());
}

#[test]
fn ml_dsa_87_signs_verifies_authenticated_custody_and_attests() {
    let signer = MlDsa87Signer::from_seed(&[44u8; 32]);
    let msg = b"ml-dsa-87 cnsa 2.0 receipt";
    let sig_bytes = signer.sign(msg);
    assert_eq!(sig_bytes.len(), ML_DSA_87_SIGNATURE_BYTES);
    let sig = ReceiptSignature {
        algorithm: ML_DSA_87_ALGORITHM.to_string(),
        key_id: signer.key_id(),
        signature: hex_digest(&sig_bytes),
    };
    let pem = signer.public_key_pem().expect("spki pem");
    let hex_key = signer.verification_key_hex();
    assert_eq!(verifying_key_id_inline(&pem), Ok(signer.key_id()));
    assert_eq!(verifying_key_id_inline(&hex_key), Ok(signer.key_id()));
    assert_eq!(
        verifying_key_algorithm_inline(&pem),
        Ok(ML_DSA_87_ALGORITHM)
    );
    assert!(verify_receipt_signature(msg, &sig, &pem).is_ok());
    assert!(verify_receipt_signature(msg, &sig, &hex_key).is_ok());
    assert!(verify_receipt_signature(b"tampered", &sig, &pem).is_err());

    let auth_pem = signer
        .to_authenticated_pkcs8_pem_with_iterations(
            "sovereign-pass",
            MIN_AUTHENTICATED_PBKDF2_ITERATIONS,
        )
        .expect("auth pem");
    assert!(auth_pem.contains("BEGIN SIGIL AUTHENTICATED PRIVATE KEY"));
    assert!(MlDsa87Signer::from_pkcs8_pem_with_passphrase(&auth_pem, None).is_err());
    assert!(MlDsa87Signer::from_pkcs8_pem_with_passphrase(&auth_pem, Some("wrong")).is_err());
    let loaded = MlDsa87Signer::from_pkcs8_pem_with_passphrase(&auth_pem, Some("sovereign-pass"))
        .expect("decrypt auth");
    assert_eq!(loaded.key_id(), signer.key_id());

    let engine = crate::Sigil::new(
        crate::Vocab::tiktoken("cl100k_base"),
        crate::Policy::default(),
    )
    .expect("engine")
    .with_receipt_signer(std::sync::Arc::new(signer.clone()));
    let output = engine.scan_text("ml-dsa-87 engine receipt").expect("scan");
    let dsse = crate::attest_representation(&output.receipt, &signer).expect("attest");
    assert!(crate::verify_attestation(&dsse, &pem).is_ok());
}

#[derive(der::Sequence)]
struct TestAlgId<'a> {
    oid: der::asn1::ObjectIdentifier,
    parameters: Option<der::AnyRef<'a>>,
}

#[derive(der::Sequence)]
struct TestPbkdf2Params<'a> {
    salt: &'a der::asn1::OctetStringRef,
    iteration_count: u32,
    key_length: Option<u32>,
    prf: Option<TestAlgId<'a>>,
}

#[derive(der::Sequence)]
struct TestPbes2Params<'a> {
    kdf: TestAlgId<'a>,
    scheme: TestAlgId<'a>,
}

#[derive(der::Sequence)]
struct TestEncInfo<'a> {
    algorithm: TestAlgId<'a>,
    encrypted_data: &'a der::asn1::OctetStringRef,
}

fn make_bad_pbes2(iters: u32, scheme_oid: &str) -> String {
    use der::asn1::{ObjectIdentifier, OctetStringRef};
    use der::{AnyRef, Decode as _, Encode as _};

    let salt = OctetStringRef::new(&[1u8; 16]).expect("salt");
    let iv_der = OctetStringRef::new(&[2u8; 16])
        .expect("iv")
        .to_der()
        .expect("der");
    let kdf_der = TestPbkdf2Params {
        salt,
        iteration_count: iters,
        key_length: None,
        prf: Some(TestAlgId {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.2.10"),
            parameters: Some(AnyRef::NULL),
        }),
    }
    .to_der()
    .expect("kdf");
    let pbes2_der = TestPbes2Params {
        kdf: TestAlgId {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12"),
            parameters: Some(AnyRef::from_der(&kdf_der).expect("any")),
        },
        scheme: TestAlgId {
            oid: ObjectIdentifier::new_unwrap(scheme_oid),
            parameters: Some(AnyRef::from_der(&iv_der).expect("any")),
        },
    }
    .to_der()
    .expect("pbes2");
    let ct = OctetStringRef::new(&[0u8; 16]).expect("ct");
    let der = TestEncInfo {
        algorithm: TestAlgId {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13"),
            parameters: Some(AnyRef::from_der(&pbes2_der).expect("any")),
        },
        encrypted_data: ct,
    }
    .to_der()
    .expect("enc");
    pem_rfc7468::encode_string("ENCRYPTED PRIVATE KEY", LineEnding::LF, &der).expect("pem")
}

#[test]
fn authenticated_custody_rejects_any_bit_flip_and_legacy_rejects_weak_params() {
    let p384 = EcdsaP384Signer::from_private_key_bytes(&[21u8; 48]).expect("p384");
    let auth_pem = p384
        .to_authenticated_pkcs8_pem_with_iterations("etm-pass", MIN_AUTHENTICATED_PBKDF2_ITERATIONS)
        .expect("auth pem");
    let (_, raw) = pem_rfc7468::decode_vec(auth_pem.as_bytes()).expect("decode pem");
    for idx in [0, 1, 17, 25, raw.len() / 2, raw.len() - 1] {
        let mut flipped = raw.clone();
        flipped[idx] ^= 0x01;
        let bad_pem =
            pem_rfc7468::encode_string("SIGIL AUTHENTICATED PRIVATE KEY", LineEnding::LF, &flipped)
                .expect("encode");
        assert!(
            EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&bad_pem, Some("etm-pass")).is_err(),
            "bit flip at byte {idx} must fail EtM MAC before decrypt"
        );
    }

    // Weak PBKDF2 count (< 10_000) and AES-128-CBC / AES-192-CBC must fail closed.
    let low_iter = make_bad_pbes2(5_000, "2.16.840.1.101.3.4.1.42");
    assert!(pkcs8_enc::decrypt_pkcs8_pem_to_der(&low_iter, "pass").is_err());
    let aes128 = make_bad_pbes2(210_000, "2.16.840.1.101.3.4.1.2");
    assert!(pkcs8_enc::decrypt_pkcs8_pem_to_der(&aes128, "pass").is_err());
    let aes192 = make_bad_pbes2(210_000, "2.16.840.1.101.3.4.1.22");
    assert!(pkcs8_enc::decrypt_pkcs8_pem_to_der(&aes192, "pass").is_err());
}
