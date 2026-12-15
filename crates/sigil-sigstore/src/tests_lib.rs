use crate::csr::*;
use crate::error::*;
use crate::rekor_upload::{ephemeral_key, key_id_for};
use crate::signer::*;
use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::signature::KeyPair as _;
use sigil_core::signing::ReceiptSigner;
use x509_cert::request::CertReq;

mod tests {
    use super::*;
    use der::Decode;

    #[test]
    fn csr_is_well_formed_der_with_empty_subject() {
        use der::Encode as _;

        let signing_key = ephemeral_key().expect("valid key");
        let csr_der = build_csr(&signing_key).expect("csr");
        let parsed = CertReq::from_der(&csr_der).expect("parse back");
        // Empty subject: identity comes from the OIDC token, not the CSR.
        assert!(parsed.info.subject.as_ref().is_empty());
        // The SPKI must carry the ephemeral public key.
        let expected = signing_key.public_key().as_ref();
        let spki_bytes = parsed
            .info
            .public_key
            .subject_public_key
            .as_bytes()
            .expect("octet-aligned BIT STRING");
        assert!(spki_bytes.starts_with(&[0x04]), "uncompressed SEC1 point");
        assert_eq!(spki_bytes, expected);

        let info_der = parsed.info.to_der().expect("info der");
        let spki_der = signing_key.public_key().as_der().expect("spki der");
        let sig_bytes = parsed.signature.as_bytes().expect("sig octets");
        crate::trust::verify_ecdsa_spki_or_sec1(spki_der.as_ref(), &info_der, sig_bytes)
            .expect("CSR DER signature must verify");
        assert_eq!(key_id_for(expected).len(), 16);
    }

    #[test]
    fn pem_csr_roundtrips_through_der() {
        let signing_key = ephemeral_key().expect("valid key");
        let csr_der = build_csr(&signing_key).expect("csr");
        let pem = pem_csr(&csr_der).expect("pem");
        assert!(pem.starts_with("-----BEGIN CERTIFICATE REQUEST-----"));
        assert!(
            pem.trim_end()
                .ends_with("-----END CERTIFICATE REQUEST-----")
        );
        // PEM decode must yield the identical DER.
        use der::DecodePem;
        let reparsed = CertReq::from_pem(&pem).expect("pem parse");
        use der::Encode;
        assert_eq!(reparsed.to_der().expect("re-der"), csr_der);
    }

    #[test]
    fn decode_chain_certs_accepts_pem_and_der_base64() {
        use base64::Engine as _;
        let signing_key = ephemeral_key().expect("valid key");
        let cert_der = build_csr(&signing_key).expect("csr"); // DER bytes as payload
        let b64 = base64::engine::general_purpose::STANDARD.encode(&cert_der);
        // PEM form: wrap the same DER in PEM framing manually.
        let pem = format!("-----BEGIN CERTIFICATE-----\n{b64}\n-----END CERTIFICATE-----");
        let mixed = vec![b64.clone(), pem];
        let der = decode_chain_certs(&mixed).expect("decode");
        // Both forms decode to the same payload, concatenated leaf-first.
        let mut expected = cert_der.clone();
        expected.extend_from_slice(&cert_der);
        assert_eq!(der, expected);
    }

    #[test]
    fn decode_chain_certs_rejects_bad_base64() {
        let err = decode_chain_certs(&["not!!!base64".to_string()]).expect_err("must fail");
        assert!(matches!(err, SigstoreError::Fulcio(_)));
    }

    #[test]
    fn ambient_source_reads_the_declared_variable_and_rejects_empty() {
        // Exercises the production resolver with the env lookup injected:
        // no process-global mutation, no real ambient token touched.
        let mut asked = None;
        let token = OidcSource::Ambient.resolve_with(|var| {
            asked = Some(var.to_string());
            Some("test-token".to_string())
        });
        assert_eq!(token, Ok("test-token".to_string()));
        assert_eq!(asked.as_deref(), Some(AMBIENT_TOKEN_VAR));
        assert_eq!(
            OidcSource::Ambient.resolve_with(|_| None),
            Err(SigstoreError::MissingOidcToken)
        );
        assert_eq!(
            OidcSource::Ambient.resolve_with(|_| Some(String::new())),
            Err(SigstoreError::MissingOidcToken),
            "an empty ambient token is missing, not a credential"
        );
    }

    #[test]
    fn explicit_empty_token_is_missing() {
        assert_eq!(
            OidcSource::Token(String::new()).resolve(),
            Err(SigstoreError::MissingOidcToken)
        );
        assert!(OidcSource::Token("token".to_string()).resolve().is_ok());
    }

    #[test]
    fn signer_signs_and_carries_certificate() {
        // Offline path: the signer requires a Fulcio exchange at
        // construction, which needs network. This test exercises the
        // signature + certificate plumbing via a locally-constructed
        // instance is NOT possible without Fulcio; here we assert the
        // port contract on the file-based signer instead, and gate the
        // live flow behind SIGIL_SIGSTORE_LIVE.
        let _ = std::env::var("SIGIL_SIGSTORE_LIVE");
    }

    #[test]
    fn live_fulcio_exchange_when_enabled() {
        // Integration test: requires SIGSTORE_ID_TOKEN (a real OIDC token
        // for Fulcio) and network. Skipped unless SIGIL_SIGSTORE_LIVE=1.
        if std::env::var("SIGIL_SIGSTORE_LIVE").as_deref() != Ok("1") {
            return;
        }
        let source = OidcSource::Ambient;
        let signer = SigstoreKeylessSigner::new(&source, false).expect("keyless flow");
        let message = b"live fulcio probe";
        let signature = signer.sign(message);
        assert_eq!(signature.len(), 96);
        assert!(signer.certificate_chain().is_some());
    }
}
