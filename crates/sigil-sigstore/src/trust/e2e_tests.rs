pub(crate) use super::e2e_fixture::{Fixture, IDENTITY, fixture};
use super::e2e_fixture::{build_leaf, ct_log_id, root_spki_der, sct_extension};
use crate::trust::types::{InclusionProof, RekorEntry, TrustError};
use crate::trust::verify::verify_bundle_with_trust;
use crate::{SigstoreBundle, build_bundle};
use base64::Engine as _;
use der::Encode as _;
use p256::ecdsa::{
    Signature as P256Signature, SigningKey as P256SigningKey, signature::Signer as _,
};
use sha2::{Digest as _, Sha256};
use x509_cert::ext::Extension;
use x509_cert::spki::SubjectPublicKeyInfoOwned;

fn leaf_pem_b64(bundle: &SigstoreBundle) -> String {
    let der = base64::engine::general_purpose::STANDARD
        .decode(
            &bundle
                .verification_material
                .x509_certificate_chain
                .certificates[0]
                .raw_bytes,
        )
        .expect("leaf der");
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(der)
    );
    base64::engine::general_purpose::STANDARD.encode(pem.as_bytes())
}

fn hashedrekord_body(artifact_sha256_hex: &str, signature_b64: &str, cert_pem_b64: &str) -> String {
    let json = serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "hashedrekord",
        "spec": {
            "data": {"hash": {"algorithm": "sha256", "value": artifact_sha256_hex}},
            "signature": {"content": signature_b64, "publicKey": {"content": cert_pem_b64}}
        }
    });
    base64::engine::general_purpose::STANDARD.encode(json.to_string())
}

/// Sign `message` with the leaf key and wrap it in a bundle carrying the
/// leaf cert — the same shape `sign_with_sigstore` produces.
pub(crate) fn make_bundle(f: &Fixture, message: &[u8]) -> SigstoreBundle {
    let signature: p384::ecdsa::Signature = f.leaf_key.sign(message);
    build_bundle(message, &signature.to_bytes(), &f.leaf_der).expect("bundle")
}

/// Construct the Rekor entry Rekor would return for `bundle`: hashedrekord
/// body bound to the artifact hash, signature, and leaf cert, a real SET over
/// the canonical entry JSON, and a signed RFC 6962 inclusion proof + checkpoint.
pub(crate) fn make_entry(f: &Fixture, message: &[u8], bundle: &SigstoreBundle) -> RekorEntry {
    let artifact_hash = hex::encode(Sha256::digest(message));
    let body = hashedrekord_body(
        &artifact_hash,
        &bundle.message_signature.signature,
        &leaf_pem_b64(bundle),
    );
    let canonical = format!(
        r#"{{"body":"{}","integratedTime":{},"logID":"{}","logIndex":{}}}"#,
        body, f.integrated_time, f.trust.rekor_log_id, 0
    );
    let set: P256Signature = f.rekor_key.sign(canonical.as_bytes());
    let body_bytes = base64::engine::general_purpose::STANDARD
        .decode(&body)
        .expect("body decode");
    let mut leaf_hasher = Sha256::new();
    leaf_hasher.update([0x00]);
    leaf_hasher.update(&body_bytes);
    let root_bytes: [u8; 32] = leaf_hasher.finalize().into();
    let note_body = format!(
        "sigstore.dev/rekor\n1\n{}\n",
        base64::engine::general_purpose::STANDARD.encode(root_bytes)
    );
    let cp_sig: P256Signature = f.rekor_key.sign(note_body.as_bytes());
    let mut cp_sig_raw = vec![0x01, 0x02, 0x03, 0x04];
    cp_sig_raw.extend_from_slice(cp_sig.to_der().as_bytes());
    let checkpoint = format!(
        "{note_body}\n\u{2014} rekor.sigstore.dev {}\n",
        base64::engine::general_purpose::STANDARD.encode(cp_sig_raw)
    );
    RekorEntry {
        body,
        integrated_time: f.integrated_time,
        log_id: f.trust.rekor_log_id.clone(),
        log_index: 0,
        signed_entry_timestamp: Some(
            base64::engine::general_purpose::STANDARD.encode(set.to_bytes()),
        ),
        inclusion_proof: Some(InclusionProof {
            log_index: 0,
            root_hash: hex::encode(root_bytes),
            tree_size: 1,
            hashes: vec![],
            checkpoint: Some(checkpoint),
        }),
    }
}

#[test]
fn verify_bundle_with_trust_full_chain_passes() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let entry = make_entry(&f, message, &bundle);
    assert_eq!(
        verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY),
        Ok(())
    );
}

#[test]
fn orchestrator_rejects_wrong_identity() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let entry = make_entry(&f, message, &bundle);
    let err = verify_bundle_with_trust(
        &bundle,
        message,
        &f.trust,
        &entry,
        "alice@example.com.evil.example",
    )
    .expect_err("wrong identity must fail at the SAN step");
    assert!(matches!(err, TrustError::SanMismatch { .. }));
}

#[test]
fn orchestrator_rejects_foreign_log_id() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let mut entry = make_entry(&f, message, &bundle);
    entry.log_id = "d".repeat(64);
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("foreign log id must fail");
    assert!(matches!(err, TrustError::LogIdMismatch { .. }));
}

#[test]
fn orchestrator_rejects_tampered_artifact() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let entry = make_entry(&f, message, &bundle);
    let err = verify_bundle_with_trust(&bundle, b"tampered", &f.trust, &entry, IDENTITY)
        .expect_err("tampered message must fail signature binding");
    assert!(matches!(err, TrustError::SignatureFailed(_)));
}

#[test]
fn orchestrator_rejects_missing_set() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let mut entry = make_entry(&f, message, &bundle);
    entry.signed_entry_timestamp = None;
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("missing SET must fail");
    assert!(matches!(err, TrustError::MissingSet));
}

#[test]
fn orchestrator_rejects_tampered_inclusion_root() {
    let f = fixture();
    let message = b"sigil test artifact";
    let bundle = make_bundle(&f, message);
    let mut entry = make_entry(&f, message, &bundle);
    if let Some(proof) = entry.inclusion_proof.as_mut() {
        proof.root_hash = "0".repeat(64);
    }
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("tampered proof must fail");
    assert!(matches!(err, TrustError::InclusionProofFailed(_)));
}

/// Rebuild a leaf cert with a caller-controlled SCT extension (or none)
/// and a fresh bundle+entry pair for it. Lets negative tests forge the
/// SCT without duplicating the fixture.
fn leaf_variant_fixture(
    f: &Fixture,
    sct: Option<Extension>,
    message: &[u8],
) -> (SigstoreBundle, RekorEntry) {
    let ca_key = P256SigningKey::from_slice(&[3u8; 32]).expect("ca key");
    let leaf_spki =
        SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf spki");
    let leaf = build_leaf(&ca_key, leaf_spki, sct.map(|ext| move |_: &[u8]| ext));
    let leaf_der = leaf.to_der().expect("leaf der");
    let signature: p384::ecdsa::Signature = f.leaf_key.sign(message);
    let bundle = build_bundle(message, &signature.to_bytes(), &leaf_der).expect("bundle");
    let entry = make_entry(f, message, &bundle);
    (bundle, entry)
}

#[test]
fn orchestrator_rejects_leaf_without_sct() {
    let f = fixture();
    let message = b"sigil test artifact";
    // The trust root provisions CT keys, so a leaf with no SCT extension
    // was never CT-logged — reject.
    let (bundle, entry) = leaf_variant_fixture(&f, None, message);
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("leaf without SCT must fail");
    assert!(matches!(err, TrustError::MissingSct));
}

#[test]
fn orchestrator_rejects_sct_signed_by_rogue_key() {
    let f = fixture();
    let message = b"sigil test artifact";
    // SCT claims the trusted CT log_id but is signed by a rogue key.
    let rogue = P256SigningKey::from_slice(&[11u8; 32]).expect("rogue key");
    let trusted_log_id: [u8; 32] = f.trust.ctfe_keys[0].0.clone().try_into().expect("32 bytes");
    let ca_spki_der = root_spki_der(&f.trust);
    // Rebuild with the forged SCT.
    let ca_key = P256SigningKey::from_slice(&[3u8; 32]).expect("ca key");
    let leaf_spki =
        SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf spki");
    let leaf = build_leaf(
        &ca_key,
        leaf_spki,
        Some(|precert: &[u8]| sct_extension(&rogue, trusted_log_id, &ca_spki_der, precert)),
    );
    let leaf_der = leaf.to_der().expect("leaf der");
    let signature: p384::ecdsa::Signature = f.leaf_key.sign(message);
    let bundle = build_bundle(message, &signature.to_bytes(), &leaf_der).expect("bundle");
    let entry = make_entry(&f, message, &bundle);
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("SCT signed by a non-log key must fail");
    assert!(matches!(err, TrustError::SctFailed(_)));
}

#[test]
fn orchestrator_rejects_sct_from_untrusted_ct_log() {
    let f = fixture();
    let message = b"sigil test artifact";
    // SCT is well-formed but the claimed log_id is not in the trust root.
    let rogue = P256SigningKey::from_slice(&[13u8; 32]).expect("rogue key");
    let (rogue_log_id, _) = ct_log_id(&rogue);
    let ca_key = P256SigningKey::from_slice(&[3u8; 32]).expect("ca key");
    let ca_spki_der = root_spki_der(&f.trust);
    let leaf_spki =
        SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf spki");
    let leaf = build_leaf(
        &ca_key,
        leaf_spki,
        Some(|precert: &[u8]| sct_extension(&rogue, rogue_log_id, &ca_spki_der, precert)),
    );
    let leaf_der = leaf.to_der().expect("leaf der");
    let signature: p384::ecdsa::Signature = f.leaf_key.sign(message);
    let bundle = build_bundle(message, &signature.to_bytes(), &leaf_der).expect("bundle");
    let entry = make_entry(&f, message, &bundle);
    let err = verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY)
        .expect_err("SCT from an untrusted CT log must fail");
    assert!(matches!(err, TrustError::SctFailed(_)));
}

#[test]
fn oidc_issuer_and_empty_ctfe_keys_enforce_policy() {
    use crate::trust::verify::verify_bundle_with_trust_and_issuer;

    let mut f = fixture();
    let message = b"oidc + ctfe probe";
    let bundle = make_bundle(&f, message);
    let entry = make_entry(&f, message, &bundle);

    assert_eq!(
        verify_bundle_with_trust_and_issuer(
            &bundle,
            message,
            &f.trust,
            &entry,
            IDENTITY,
            Some("https://accounts.google.com"),
        ),
        Ok(())
    );
    assert!(matches!(
        verify_bundle_with_trust_and_issuer(
            &bundle,
            message,
            &f.trust,
            &entry,
            IDENTITY,
            Some("https://evil.issuer.example"),
        ),
        Err(TrustError::SanMismatch { .. })
    ));

    f.trust.ctfe_keys.clear();
    assert!(matches!(
        verify_bundle_with_trust(&bundle, message, &f.trust, &entry, IDENTITY),
        Err(TrustError::SctFailed(_))
    ));
}
