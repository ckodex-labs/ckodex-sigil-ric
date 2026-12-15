use super::types::TrustError;
use sha2::{Digest as _, Sha256};
use sigil_core::signing::{
    EcdsaP384Signer, MlDsa65Signer, MlDsa87Signer, hex_digest,
    verifying_key_ml_dsa65_spki_der_inline, verifying_key_ml_dsa87_spki_der_inline,
    verifying_key_uncompressed_sec1_inline,
};

const PEM_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_END: &str = "-----END PUBLIC KEY-----";

/// RFC 5480 SubjectPublicKeyInfo DER header for NIST P-384 (`id-ecPublicKey`,
/// `secp384r1`) preceding a 97-byte uncompressed SEC1 point.
const P384_SPKI_HEADER: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// Compute lowercase hex SHA-256 over the canonical SPKI DER encoding for an
/// ECDSA P-384 key (`P384_SPKI_HEADER || uncompressed_sec1_97`) or an RFC 9881
/// `ML-DSA-65` / `ML-DSA-87` public key.
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if the input is not a supported key.
pub fn spki_key_id(public_key: &str) -> Result<String, TrustError> {
    if let Ok(point) = verifying_key_uncompressed_sec1_inline(public_key) {
        let mut der = Vec::with_capacity(P384_SPKI_HEADER.len() + point.len());
        der.extend_from_slice(&P384_SPKI_HEADER);
        der.extend_from_slice(&point);
        let digest = Sha256::digest(&der);
        return Ok(hex_digest(&digest));
    }
    if let Ok(der) = verifying_key_ml_dsa65_spki_der_inline(public_key) {
        let digest = Sha256::digest(&der);
        return Ok(hex_digest(&digest));
    }
    if let Ok(der) = verifying_key_ml_dsa87_spki_der_inline(public_key) {
        let digest = Sha256::digest(&der);
        return Ok(hex_digest(&digest));
    }
    Err(TrustError::InvalidKey(String::new()))
}

/// Compute the `spki_key_id` for an [`MlDsa65Signer`].
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if the key fails SPKI derivation.
pub fn spki_key_id_for_ml_dsa65_signer(signer: &MlDsa65Signer) -> Result<String, TrustError> {
    spki_key_id(&signer.verification_key_hex())
}

/// Compute the `spki_key_id` for an [`MlDsa87Signer`].
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if the key fails SPKI derivation.
pub fn spki_key_id_for_ml_dsa87_signer(signer: &MlDsa87Signer) -> Result<String, TrustError> {
    spki_key_id(&signer.verification_key_hex())
}

/// Compute the `spki_key_id` for an [`EcdsaP384Signer`].
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if the key fails SPKI derivation.
pub fn spki_key_id_for_signer(signer: &EcdsaP384Signer) -> Result<String, TrustError> {
    spki_key_id(&signer.verification_key_hex())
}

/// Compute the `spki_key_id` for an SPKI PEM public key.
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if `pem` is not a valid P-384 SPKI PEM.
pub fn spki_key_id_for_public_key_pem(pem: &str) -> Result<String, TrustError> {
    let trimmed = pem.trim();
    if !trimmed.starts_with(PEM_BEGIN) || !trimmed.ends_with(PEM_END) {
        return Err(TrustError::InvalidKey(String::new()));
    }
    spki_key_id(trimmed)
}

/// Compute the `spki_key_id` for an [`sigil_core::AwsLcP384Signer`].
///
/// # Errors
/// Returns [`TrustError::InvalidKey`] if the key fails SPKI derivation.
#[cfg(feature = "aws-lc-p384")]
pub fn spki_key_id_for_aws_lc_signer(
    signer: &sigil_core::AwsLcP384Signer,
) -> Result<String, TrustError> {
    spki_key_id(&signer.verification_key_hex())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64ct::{Base64, Encoding as _};
    use sigil_core::signing::verifying_key_uncompressed_sec1_inline;

    #[test]
    fn spki_key_id_for_public_key_pem_matches_signer_and_rejects_non_pem() {
        let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("signer");
        let pem = signer.public_key_pem().expect("spki pem");
        let expected = spki_key_id_for_signer(&signer).expect("spki");
        assert_eq!(spki_key_id_for_public_key_pem(&pem), Ok(expected));
        assert!(spki_key_id_for_public_key_pem(&signer.verification_key_hex()).is_err());
    }

    #[test]
    fn spki_key_id_normalizes_compressed_p384_pem() {
        let signer = EcdsaP384Signer::from_private_key_bytes(&[42u8; 48]).expect("signer");
        let expected = spki_key_id_for_signer(&signer).expect("spki");
        let sec1 = verifying_key_uncompressed_sec1_inline(&signer.verification_key_hex())
            .expect("uncompressed sec1");
        let parity = 0x02u8 | (sec1[96] & 1);
        let mut compressed_der = vec![
            0x30, 0x46, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06,
            0x05, 0x2b, 0x81, 0x04, 0x00, 0x22, 0x03, 0x32, 0x00, parity,
        ];
        compressed_der.extend_from_slice(&sec1[1..49]);
        let b64 = Base64::encode_string(&compressed_der);
        let wrapped = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).expect("ascii"))
            .collect::<Vec<_>>()
            .join("\n");
        let compressed_pem = format!("{PEM_BEGIN}\n{wrapped}\n{PEM_END}\n");
        assert_eq!(
            spki_key_id_for_public_key_pem(&compressed_pem),
            Ok(expected)
        );
    }

    #[cfg(feature = "aws-lc-p384")]
    #[test]
    fn spki_key_id_for_aws_lc_signer_matches_pure_rust() {
        let scalar = [42u8; 48];
        let rust_signer = EcdsaP384Signer::from_private_key_bytes(&scalar).expect("rust");
        let aws_signer = sigil_core::AwsLcP384Signer::from_private_key_bytes(&scalar).expect("aws");
        assert_eq!(
            spki_key_id_for_aws_lc_signer(&aws_signer),
            spki_key_id_for_signer(&rust_signer)
        );
    }

    fn build_ml_dsa_verified_snap(
        root: &dyn sigil_core::ReceiptSigner,
        root_pem: String,
        leaf: &dyn sigil_core::ReceiptSigner,
        leaf_pem: String,
        spki: &str,
    ) -> crate::TrustSnapshot {
        use crate::{
            RevocationStatus, RootTrustKey, SignedTrustSnapshot, TrustRootPolicy, TrustSnapshot,
            TrustedKey,
        };

        assert_eq!(
            spki_key_id_for_public_key_pem(&leaf_pem),
            Ok(spki.to_string())
        );
        let snap = TrustSnapshot {
            snapshot_id: "snap-mldsa".into(),
            version: 1,
            issued_at_unix: 1_000,
            expires_unix: 2_000,
            max_age_secs: 1_000,
            keys: vec![TrustedKey {
                key_id: leaf.key_id(),
                spki_key_id: spki.to_string(),
                algorithm: leaf.algorithm(),
                public_key: leaf_pem,
                revocation: RevocationStatus::Good,
                valid_from_unix: 900,
                valid_until_unix: Some(3_000),
                revoked_at_unix: None,
            }],
        };
        let policy = TrustRootPolicy {
            threshold: 1,
            root_keys: vec![RootTrustKey {
                key_id: root.key_id(),
                algorithm: root.algorithm(),
                public_key: root_pem,
            }],
        };
        SignedTrustSnapshot::sign(&snap, &[root])
            .expect("sign")
            .verify(&policy)
            .expect("verify")
    }

    #[test]
    fn ml_dsa_65_spki_and_session_receipt_roundtrip() {
        use crate::{
            ArtifactRole, AttemptOutcome, Disposition, EvidenceClaim, EvidenceKind,
            ExpectedBinding, TerminalStatus, TrustTier, issue_session_receipt,
            verify_session_receipt,
        };

        let (root, leaf) = (
            MlDsa65Signer::from_seed(&[1u8; 32]),
            MlDsa65Signer::from_seed(&[2u8; 32]),
        );
        let spki = spki_key_id_for_ml_dsa65_signer(&leaf).expect("spki");
        let verified = build_ml_dsa_verified_snap(
            &root,
            root.public_key_pem().expect("root"),
            &leaf,
            leaf.public_key_pem().expect("pem"),
            &spki,
        );
        let outcome = AttemptOutcome {
            tenant_id: "t-pqc".into(),
            session_id: "s-pqc".into(),
            turn_id: "turn-1".into(),
            attempt_id: "att-1".into(),
            artifact_role: ArtifactRole::Original,
            effective_input_digest: sigil_core::signing::sha384_hex(b"in"),
            model_id: "m".into(),
            runtime_id: "r".into(),
            terminal_status: TerminalStatus::Completed,
            parent: None,
            representation_receipt_digest: None,
            evidence_claims: vec![EvidenceClaim {
                kind: EvidenceKind::GatewayObserved,
                verifier_id: "gw".into(),
                result_digest: None,
                tier: TrustTier::Affirming,
            }],
        };
        let receipt =
            issue_session_receipt(outcome, b"art", 1_500, &leaf, &spki, None).expect("issue");
        let report = verify_session_receipt(
            &receipt,
            b"art",
            &ExpectedBinding::default(),
            &verified,
            1_500,
        );
        assert_eq!(report.disposition, Disposition::Accept);
    }

    fn sample_outcome() -> crate::AttemptOutcome {
        use crate::{
            ArtifactRole, AttemptOutcome, EvidenceClaim, EvidenceKind, TerminalStatus, TrustTier,
        };
        AttemptOutcome {
            tenant_id: "t-cnsa".into(),
            session_id: "s-cnsa".into(),
            turn_id: "turn-1".into(),
            attempt_id: "att-1".into(),
            artifact_role: ArtifactRole::Original,
            effective_input_digest: sigil_core::signing::sha384_hex(b"in"),
            model_id: "m".into(),
            runtime_id: "r".into(),
            terminal_status: TerminalStatus::Completed,
            parent: None,
            representation_receipt_digest: None,
            evidence_claims: vec![EvidenceClaim {
                kind: EvidenceKind::GatewayObserved,
                verifier_id: "gw".into(),
                result_digest: None,
                tier: TrustTier::Affirming,
            }],
        }
    }

    #[test]
    fn ml_dsa_87_root_signs_snapshot_for_ml_dsa_65_leaf_and_verifies_receipt() {
        use crate::{Disposition, ExpectedBinding, issue_session_receipt, verify_session_receipt};

        let root = MlDsa87Signer::from_seed(&[9u8; 32]);
        let leaf = MlDsa65Signer::from_seed(&[7u8; 32]);
        let leaf87 = MlDsa87Signer::from_seed(&[8u8; 32]);
        let root_pem = root.public_key_pem().expect("root");
        let spki = spki_key_id_for_ml_dsa65_signer(&leaf).expect("spki");
        let spki87 = spki_key_id_for_ml_dsa87_signer(&leaf87).expect("spki87");
        let v65 = build_ml_dsa_verified_snap(
            &root,
            root_pem.clone(),
            &leaf,
            leaf.public_key_pem().expect("p"),
            &spki,
        );
        let v87 = build_ml_dsa_verified_snap(
            &root,
            root_pem,
            &leaf87,
            leaf87.public_key_pem().expect("p"),
            &spki87,
        );
        let outcome = sample_outcome();
        let r65 =
            issue_session_receipt(outcome.clone(), b"art", 1_500, &leaf, &spki, None).expect("65");
        let r87 =
            issue_session_receipt(outcome, b"art", 1_500, &leaf87, &spki87, None).expect("87");
        assert_eq!(
            verify_session_receipt(&r65, b"art", &ExpectedBinding::default(), &v65, 1_500)
                .disposition,
            Disposition::Accept
        );
        assert_eq!(
            verify_session_receipt(&r87, b"art", &ExpectedBinding::default(), &v87, 1_500)
                .disposition,
            Disposition::Accept
        );
    }
}
