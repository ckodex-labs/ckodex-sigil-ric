use der::asn1::{ObjectIdentifier, OctetStringRef};
use der::{AnyRef, Decode, Encode, Sequence};
use sigil_core::signing::{
    DEFAULT_PBKDF2_ITERATIONS, EcdsaP384Signer, ReceiptSignature, ReceiptSigner, hex_digest,
    receipt_message, verify_receipt_signature,
};

/// Generated offline once via:
/// `openssl ecparam -name secp384r1 -genkey -noout | openssl pkcs8 -topk8 -v2 aes256 -v2prf hmacWithSHA256 -iter 20000 -passout pass:sigil-interop-passphrase`
const OPENSSL_AES256_SHA256_PEM: &str = concat!(
    "-----BEGIN ENCRYPTED ",
    "PRIVATE KEY-----\n",
    "MIIBJDBfBgkqhkiG9w0BBQ0wUjAxBgkqhkiG9w0BBQwwJAQQ6gffOjqfCJfFVOry\n",
    "WuPnQgICTiAwDAYIKoZIhvcNAgkFADAdBglghkgBZQMEASoEEFqFRRrv7cEsCKS+\n",
    "WgNxC0AEgcACYf7gVSBYlbLY+srr5mWtbXygSeOgSa8u/G6smihaw0Vc9KzDw9Zm\n",
    "5BByyyAMlzzTv/ld9kyfU7lUnOhOuAUvWQTPahh6cDIwiqAYgcbByJfjmNTocWS4\n",
    "s6g76pV8hUMaORNYCzML5sSz7oL4RBAKzONEI7K1n895Qmd2K6HkbhEBPLOLF4wW\n",
    "ipRcY2oQf51DgplBBzu7mRhZPJCbDrZXKKBFSAX38D0XeqJRknDVYLo+ol+7Plj0\n",
    "lwYwVmCIUNo=\n",
    "-----END ENCRYPTED ",
    "PRIVATE KEY-----\n",
);

const OPENSSL_EXPECTED_SPKI_PEM: &str = "\
-----BEGIN PUBLIC KEY-----\n\
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEz/g9/ddKx1E5+R/PcFEQRt4l+LzNTsRt\n\
lJtnEfGv6xjusmgVbfvZwAvFyvqKU9L2j+o2wtLoHUVZ3U12nBbNpVmKVmQKGii3\n\
9aH00prMC+3/WVqxT2Ptci/aDoApIIB2\n\
-----END PUBLIC KEY-----\n";

/// Generated offline once via:
/// `openssl pkcs8 -topk8 -v2 aes256 -v2prf hmacWithSHA1 -iter 20000`
const OPENSSL_AES256_SHA1_PEM: &str = concat!(
    "-----BEGIN ENCRYPTED ",
    "PRIVATE KEY-----\n",
    "MIIBFjBRBgkqhkiG9w0BBQ0wRDAjBgkqhkiG9w0BBQwwFgQQVEHiJKJZBjaxGTUr\n",
    "oZ/BiAICTiAwHQYJYIZIAWUDBAEqBBCMuIyJVH5PtyGpU6cFo63+BIHApc7kvvCR\n",
    "dphLjZ6jmXjR0Y//rGyv9cJQsthU/+Zowd3mzwxoD40PPvyEedQyvLfUaWT1ZzlQ\n",
    "R2CqkIBnl3Twe9p/0K3h0cT7OPa/303iMKnkqYGe3mGNiZVB+JIXAhufbK7h01iS\n",
    "HxYirbtw+eCEEGDU2L06LLx4MMa7zRhz1Bxjq0EzWm9oHk5SUdLwa970VwYWAkBz\n",
    "7N9kOsOkbUNGIls+Ddg+PzQ7a5vCo0Yt6ZoTSsE4PkEPJt7G+RajoX6T\n",
    "-----END ENCRYPTED ",
    "PRIVATE KEY-----\n",
);

const OPENSSL_PASSPHRASE: &str = "sigil-interop-passphrase";

#[derive(Sequence)]
struct AlgId<'a> {
    oid: ObjectIdentifier,
    parameters: Option<AnyRef<'a>>,
}

#[derive(Sequence)]
struct Pbkdf2Params<'a> {
    salt: OctetStringRef<'a>,
    iteration_count: u32,
    key_length: Option<u32>,
    prf: Option<AlgId<'a>>,
}

#[derive(Sequence)]
struct Pbes2Params<'a> {
    kdf: AlgId<'a>,
    scheme: AlgId<'a>,
}

#[derive(Sequence)]
struct EncryptedPrivateKeyInfo<'a> {
    algorithm: AlgId<'a>,
    encrypted_data: OctetStringRef<'a>,
}

#[test]
fn encrypted_pkcs8_roundtrip_and_passphrase_contracts() {
    let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("valid scalar");
    let enc_pem = signer
        .to_encrypted_pkcs8_pem_with_iterations("correct-horse-battery", 12_000)
        .expect("encrypt");
    assert!(EcdsaP384Signer::is_encrypted_pkcs8_pem(&enc_pem));
    assert!(!EcdsaP384Signer::is_encrypted_pkcs8_pem(
        &signer.to_pkcs8_pem().expect("plain pem")
    ));

    let reloaded =
        EcdsaP384Signer::from_encrypted_pkcs8_pem(&enc_pem, "correct-horse-battery").expect("dec");
    assert_eq!(reloaded.key_id(), signer.key_id());
    assert_eq!(
        reloaded.verification_key_hex(),
        signer.verification_key_hex()
    );

    let via_opt =
        EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&enc_pem, Some("correct-horse-battery"))
            .expect("with passphrase");
    assert_eq!(via_opt.key_id(), signer.key_id());

    assert!(EcdsaP384Signer::from_encrypted_pkcs8_pem(&enc_pem, "wrong-pass").is_err());
    assert!(EcdsaP384Signer::from_encrypted_pkcs8_pem(&enc_pem, "").is_err());
    assert!(EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&enc_pem, None).is_err());
    assert!(EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&enc_pem, Some("")).is_err());
}

#[test]
fn unencrypted_pem_rejects_unexpected_passphrase_and_empty_encrypt_passphrase() {
    let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("valid scalar");
    let plain_pem = signer.to_pkcs8_pem().expect("plain pem");

    assert!(EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&plain_pem, Some("pass")).is_err());
    let loaded = EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&plain_pem, None).expect("plain");
    assert_eq!(loaded.key_id(), signer.key_id());

    assert!(signer.to_encrypted_pkcs8_pem("").is_err());
    assert!(
        signer
            .to_encrypted_pkcs8_pem_with_iterations("pass", 9_999)
            .is_err()
    );
    assert!(
        signer
            .to_encrypted_pkcs8_pem_with_iterations("pass", 5_000_001)
            .is_err()
    );
    assert_eq!(DEFAULT_PBKDF2_ITERATIONS, 210_000);
}

#[test]
fn tampered_ciphertext_and_sha1_prf_are_rejected_fail_closed() {
    let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("valid scalar");
    let enc_pem = signer
        .to_encrypted_pkcs8_pem_with_iterations("secret-key", 10_000)
        .expect("encrypt");
    let (label, der) = pem_rfc7468::decode_vec(enc_pem.as_bytes()).expect("pem decode");
    let info = EncryptedPrivateKeyInfo::from_der(&der).expect("der");
    let mut tampered_ct = info.encrypted_data.as_bytes().to_vec();
    tampered_ct[0] ^= 0x01;
    let tampered_info = EncryptedPrivateKeyInfo {
        algorithm: info.algorithm,
        encrypted_data: OctetStringRef::new(&tampered_ct).expect("octet"),
    };
    let tampered_pem = pem_rfc7468::encode_string(
        label,
        pem_rfc7468::LineEnding::LF,
        &tampered_info.to_der().expect("der"),
    )
    .expect("pem");
    assert!(EcdsaP384Signer::from_encrypted_pkcs8_pem(&tampered_pem, "secret-key").is_err());

    assert!(
        EcdsaP384Signer::from_encrypted_pkcs8_pem(OPENSSL_AES256_SHA1_PEM, OPENSSL_PASSPHRASE)
            .is_err()
    );
}

#[test]
fn omitted_prf_and_short_salt_are_rejected_fail_closed() {
    let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("valid scalar");
    let enc_pem = signer
        .to_encrypted_pkcs8_pem_with_iterations("secret-key", 10_000)
        .expect("encrypt");
    let (label, der) = pem_rfc7468::decode_vec(enc_pem.as_bytes()).expect("pem decode");
    let info = EncryptedPrivateKeyInfo::from_der(&der).expect("der");
    let pbes2 = info
        .algorithm
        .parameters
        .expect("params")
        .decode_as::<Pbes2Params<'_>>()
        .expect("pbes2");
    let pbkdf2 = pbes2
        .kdf
        .parameters
        .expect("kdf params")
        .decode_as::<Pbkdf2Params<'_>>()
        .expect("pbkdf2");
    let omitted_prf = Pbkdf2Params {
        salt: pbkdf2.salt,
        iteration_count: pbkdf2.iteration_count,
        key_length: pbkdf2.key_length,
        prf: None,
    };
    let bad_pem = rebuild_pbes2_pem(label, &omitted_prf, &pbes2, info.encrypted_data);
    assert!(EcdsaP384Signer::from_encrypted_pkcs8_pem(&bad_pem, "secret-key").is_err());

    let short_salt = Pbkdf2Params {
        salt: OctetStringRef::new(&[1u8; 4]).expect("short salt"),
        iteration_count: pbkdf2.iteration_count,
        key_length: pbkdf2.key_length,
        prf: pbkdf2.prf,
    };
    let short_salt_pem = rebuild_pbes2_pem(label, &short_salt, &pbes2, info.encrypted_data);
    assert!(EcdsaP384Signer::from_encrypted_pkcs8_pem(&short_salt_pem, "secret-key").is_err());
}

fn rebuild_pbes2_pem(
    label: &str,
    pbkdf2: &Pbkdf2Params<'_>,
    pbes2: &Pbes2Params<'_>,
    encrypted_data: OctetStringRef<'_>,
) -> String {
    let pbkdf2_der = pbkdf2.to_der().expect("pbkdf2 der");
    let mutated_pbes2 = Pbes2Params {
        kdf: AlgId {
            oid: pbes2.kdf.oid,
            parameters: Some(AnyRef::from_der(&pbkdf2_der).expect("any")),
        },
        scheme: AlgId {
            oid: pbes2.scheme.oid,
            parameters: pbes2.scheme.parameters,
        },
    };
    let pbes2_der = mutated_pbes2.to_der().expect("pbes2 der");
    let mutated_info = EncryptedPrivateKeyInfo {
        algorithm: AlgId {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13"),
            parameters: Some(AnyRef::from_der(&pbes2_der).expect("any")),
        },
        encrypted_data,
    };
    pem_rfc7468::encode_string(
        label,
        pem_rfc7468::LineEnding::LF,
        &mutated_info.to_der().expect("info der"),
    )
    .expect("pem")
}

#[test]
fn openssl_aes256_sha256_fixture_decrypts_and_matches_spki() {
    assert!(EcdsaP384Signer::is_encrypted_pkcs8_pem(
        OPENSSL_AES256_SHA256_PEM
    ));
    let signer =
        EcdsaP384Signer::from_encrypted_pkcs8_pem(OPENSSL_AES256_SHA256_PEM, OPENSSL_PASSPHRASE)
            .expect("decrypt openssl fixture");
    assert_eq!(
        signer.public_key_pem().expect("spki").trim(),
        OPENSSL_EXPECTED_SPKI_PEM.trim()
    );
    let msg = receipt_message(
        &"a".repeat(96),
        &"b".repeat(96),
        "sha384",
        "nfc",
        "cl100k_base",
        7,
    );
    let sig = ReceiptSignature {
        algorithm: signer.algorithm(),
        key_id: signer.key_id(),
        signature: hex_digest(&signer.sign(&msg)),
    };
    assert_eq!(
        verify_receipt_signature(&msg, &sig, OPENSSL_EXPECTED_SPKI_PEM),
        Ok(())
    );
}

#[test]
fn ecdsa_p384_signer_remains_deterministic_rfc6979() {
    let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("valid scalar");
    let msg = b"deterministic-rfc6979-invariant";
    assert_eq!(signer.sign(msg), signer.sign(msg));
}

#[cfg(feature = "aws-lc-p384")]
mod aws_lc_interop {
    use super::*;
    use base64::Engine as _;
    use sigil_core::signing::{
        AwsLcP384Signer, verify_receipt_signature_aws_lc,
        verify_receipt_signature_aws_lc_returning_key_id,
        verify_receipt_signature_returning_key_id,
    };
    use sigil_core::{attest_receipt, verify_attestation};

    #[test]
    fn bidirectional_signature_spki_and_key_id_interop() {
        let scalar = [42u8; 48];
        let rust_signer = EcdsaP384Signer::from_private_key_bytes(&scalar).expect("rust");
        let aws_signer = AwsLcP384Signer::from_private_key_bytes(&scalar).expect("aws");

        assert_eq!(rust_signer.algorithm(), aws_signer.algorithm());
        assert_eq!(rust_signer.key_id(), aws_signer.key_id());
        assert_eq!(
            rust_signer.verification_key_hex(),
            aws_signer.verification_key_hex()
        );
        assert_eq!(
            rust_signer.public_key_pem().expect("rust spki"),
            aws_signer.public_key_pem().expect("aws spki")
        );

        let msg = b"bidirectional-p384-interop";
        let rust_sig = ReceiptSignature {
            algorithm: rust_signer.algorithm(),
            key_id: rust_signer.key_id(),
            signature: hex_digest(&rust_signer.sign(msg)),
        };
        let aws_sig = ReceiptSignature {
            algorithm: aws_signer.algorithm(),
            key_id: aws_signer.key_id(),
            signature: hex_digest(&aws_signer.sign(msg)),
        };

        let spki_pem = rust_signer.public_key_pem().expect("spki");
        let hex_key = rust_signer.verification_key_hex();
        assert_eq!(
            verify_receipt_signature_aws_lc_returning_key_id(msg, &rust_sig, &spki_pem),
            Ok(rust_signer.key_id())
        );
        assert_eq!(
            verify_receipt_signature_aws_lc_returning_key_id(msg, &rust_sig, &hex_key),
            Ok(rust_signer.key_id())
        );
        assert_eq!(
            verify_receipt_signature_returning_key_id(msg, &aws_sig, &spki_pem),
            Ok(aws_signer.key_id())
        );
        assert_eq!(
            verify_receipt_signature_returning_key_id(msg, &aws_sig, &hex_key),
            Ok(aws_signer.key_id())
        );
    }

    #[test]
    fn pkcs8_encrypted_interop() {
        let aws_signer = AwsLcP384Signer::generate().expect("generate");
        let enc_pem = aws_signer
            .to_encrypted_pkcs8_pem_with_iterations("aws-custody-pass", 12_000)
            .expect("encrypt");
        let rust_loaded =
            EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&enc_pem, Some("aws-custody-pass"))
                .expect("rust decrypt");
        assert_eq!(rust_loaded.key_id(), aws_signer.key_id());

        let rust_enc = rust_loaded
            .to_encrypted_pkcs8_pem_with_iterations("roundtrip-pass", 12_000)
            .expect("rust encrypt");
        let aws_loaded =
            AwsLcP384Signer::from_pkcs8_pem_with_passphrase(&rust_enc, Some("roundtrip-pass"))
                .expect("aws decrypt");
        assert_eq!(aws_loaded.key_id(), aws_signer.key_id());
    }

    #[test]
    fn dsse_envelope_interop() {
        let aws_signer = AwsLcP384Signer::generate().expect("generate");
        let rust_signer =
            EcdsaP384Signer::from_pkcs8_pem(&aws_signer.to_pkcs8_pem().expect("pkcs8"))
                .expect("rust");
        let raw = "a".repeat(96);
        let canonical = "b".repeat(96);
        let aws_env = attest_receipt(
            &raw,
            &canonical,
            "sha384",
            "nfc",
            "cl100k_base",
            5,
            &aws_signer,
        )
        .expect("aws attest");
        assert_eq!(
            verify_attestation(&aws_env, &rust_signer.verification_key_hex()),
            Ok(())
        );

        let rust_env = attest_receipt(
            &raw,
            &canonical,
            "sha384",
            "nfc",
            "cl100k_base",
            5,
            &rust_signer,
        )
        .expect("rust attest");
        verify_dsse_with_aws_lc(&rust_env, &aws_signer.public_key_pem().expect("spki"));
    }

    fn verify_dsse_with_aws_lc(env: &sigil_core::DsseEnvelope, spki_pem: &str) {
        let payload = base64::engine::general_purpose::STANDARD
            .decode(&env.payload)
            .expect("payload");
        let pae = format!(
            "DSSEv1 {} {} {} ",
            env.payload_type.len(),
            env.payload_type,
            payload.len()
        );
        let mut pae_bytes = pae.into_bytes();
        pae_bytes.extend_from_slice(&payload);
        let sig_bytes = base64::engine::general_purpose::STANDARD
            .decode(&env.signatures[0].sig)
            .expect("sig");
        let receipt_sig = ReceiptSignature {
            algorithm: "ecdsa-p384-sha384".to_string(),
            key_id: env.signatures[0].keyid.clone(),
            signature: hex_digest(&sig_bytes),
        };
        assert_eq!(
            verify_receipt_signature_aws_lc(&pae_bytes, &receipt_sig, spki_pem),
            Ok(())
        );
    }
}
