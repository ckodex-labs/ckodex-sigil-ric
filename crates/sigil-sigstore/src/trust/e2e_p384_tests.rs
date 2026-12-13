use super::e2e_fixture::{
    Fixture, ca_extensions, ecdsa_sha256_alg, eku_code_signing_extension, fixture,
    leaf_key_usage_extension, now_secs, utc_time,
};
use crate::trust::types::TrustRoot;
use der::Encode as _;
use der::asn1::{BitString, OctetString};
use p384::ecdsa::{
    Signature as P384Signature, SigningKey as P384SigningKey, signature::Signer as _,
};
use std::str::FromStr as _;
use x509_cert::certificate::{Certificate, TbsCertificate, Version};
use x509_cert::ext::Extension;
use x509_cert::name::Name;
use x509_cert::serial_number::SerialNumber;
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::Validity;

fn build_p384_cert(
    ca: &P384SigningKey,
    subject: &str,
    issuer: &str,
    spki: SubjectPublicKeyInfoOwned,
    extensions: Vec<Extension>,
    t: i64,
) -> Certificate {
    let alg384 = AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_384,
        parameters: None,
    };
    let tbs = TbsCertificate {
        version: Version::V3,
        serial_number: SerialNumber::new(&[1]).expect("serial"),
        signature: alg384.clone(),
        issuer: Name::from_str(issuer).expect("dn"),
        validity: Validity {
            not_before: utc_time(t - 60),
            not_after: utc_time(t + 3600),
        },
        subject: Name::from_str(subject).expect("dn"),
        subject_public_key_info: spki,
        issuer_unique_id: None,
        subject_unique_id: None,
        extensions: Some(extensions),
    };
    let sig: P384Signature = ca.sign(&tbs.to_der().expect("tbs"));
    Certificate {
        tbs_certificate: tbs,
        signature_algorithm: alg384,
        signature: BitString::new(0, sig.to_der().as_bytes().to_vec()).expect("bits"),
    }
}

fn p384_ca_fixture() -> (
    Fixture,
    P384SigningKey,
    SubjectPublicKeyInfoOwned,
    TrustRoot,
    i64,
) {
    let f = fixture();
    let t = now_secs();
    let ca384 = P384SigningKey::from_slice(&[21u8; 48]).expect("p384 ca");
    let ca_spki = SubjectPublicKeyInfoOwned::from_key(*ca384.verifying_key()).expect("spki");
    let root384_der = build_p384_cert(
        &ca384,
        "CN=p384-root",
        "CN=p384-root",
        ca_spki.clone(),
        ca_extensions(),
        t,
    )
    .to_der()
    .expect("root");
    let p384_trust = TrustRoot {
        fulcio_root_der: root384_der.clone(),
        fulcio_roots_der: vec![root384_der],
        fulcio_intermediates_der: vec![],
        fulcio_authorities: vec![],
        rekor_public_key: f.trust.rekor_public_key.clone(),
        rekor_log_id: f.trust.rekor_log_id.clone(),
        rekor_keys: f.trust.rekor_keys.clone(),
        ctfe_keys: vec![],
    };
    (f, ca384, ca_spki, p384_trust, t)
}

#[test]
fn p384_fulcio_v2_ca_and_rfc5280_validity_enforce_constraints() {
    let (f, ca384, ca_spki, mut p384_trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let leaf384 = build_p384_cert(
        &ca384,
        "CN=p384-leaf",
        "CN=p384-root",
        leaf_spki,
        vec![leaf_key_usage_extension(true), eku_code_signing_extension()],
        t,
    )
    .to_der()
    .expect("leaf");
    assert!(
        crate::trust::chain::validate_chain(std::slice::from_ref(&leaf384), &p384_trust, t).is_ok()
    );
    assert!(
        crate::trust::chain::validate_chain(
            std::slice::from_ref(&leaf384),
            &p384_trust,
            t + 99_999
        )
        .is_err()
    );
    let non_ca_der = build_p384_cert(&ca384, "CN=p384-root", "CN=p384-root", ca_spki, vec![], t)
        .to_der()
        .expect("non-ca root");
    p384_trust.fulcio_root_der = non_ca_der.clone();
    p384_trust.fulcio_roots_der = vec![non_ca_der];
    assert!(crate::trust::chain::validate_chain(&[leaf384], &p384_trust, t).is_err());
}

#[test]
fn p384_leaf_ku_and_critical_extension_constraints() {
    let (_, ca384, ca_spki, p384_trust, t) = p384_ca_fixture();
    let check = |name: &str, exts: Vec<Extension>| {
        let c = build_p384_cert(&ca384, name, "CN=p384-root", ca_spki.clone(), exts, t);
        assert!(
            crate::trust::chain::validate_chain(&[c.to_der().unwrap()], &p384_trust, t).is_err()
        );
    };
    check("CN=no-eku", vec![leaf_key_usage_extension(true)]);
    let enc_only_ku =
        x509_cert::ext::pkix::KeyUsage(x509_cert::ext::pkix::KeyUsages::KeyEncipherment.into());
    let ku_ext = Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.15"),
        critical: true,
        extn_value: OctetString::new(enc_only_ku.to_der().unwrap()).unwrap(),
    };
    check("CN=bad-ku", vec![eku_code_signing_extension(), ku_ext]);
    let crit_nc = Extension {
        extn_id: const_oid::ObjectIdentifier::new_unwrap("2.5.29.30"),
        critical: true,
        extn_value: OctetString::new(vec![0x30, 0x00]).unwrap(),
    };
    check(
        "CN=crit-nc",
        vec![
            leaf_key_usage_extension(true),
            eku_code_signing_extension(),
            crit_nc,
        ],
    );
}

#[test]
fn p384_leaf_requires_critical_key_usage() {
    let (_, ca384, ca_spki, p384_trust, t) = p384_ca_fixture();
    let no_ku_leaf = build_p384_cert(
        &ca384,
        "CN=no-ku",
        "CN=p384-root",
        ca_spki.clone(),
        vec![eku_code_signing_extension()],
        t,
    );
    assert!(
        crate::trust::chain::validate_chain(&[no_ku_leaf.to_der().unwrap()], &p384_trust, t)
            .is_err()
    );
    let noncrit_ku_leaf = build_p384_cert(
        &ca384,
        "CN=noncrit-ku",
        "CN=p384-root",
        ca_spki,
        vec![
            eku_code_signing_extension(),
            leaf_key_usage_extension(false),
        ],
        t,
    );
    assert!(
        crate::trust::chain::validate_chain(&[noncrit_ku_leaf.to_der().unwrap()], &p384_trust, t)
            .is_err()
    );
}

#[test]
fn retired_fulcio_authority_window_rejects_signatures_after_valid_until() {
    let (f, ca384, _, mut p384_trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let leaf_der = build_p384_cert(
        &ca384,
        "CN=p384-leaf",
        "CN=p384-root",
        leaf_spki,
        vec![leaf_key_usage_extension(true), eku_code_signing_extension()],
        t,
    )
    .to_der()
    .expect("leaf");
    p384_trust.fulcio_authorities = vec![crate::trust::FulcioAuthority {
        root_der: p384_trust.fulcio_root_der.clone(),
        intermediates_der: vec![],
        valid_from: Some(t - 1000),
        valid_until: Some(t - 10),
    }];
    assert!(
        crate::trust::chain::validate_chain(std::slice::from_ref(&leaf_der), &p384_trust, t - 30)
            .is_ok()
    );
    assert!(crate::trust::chain::validate_chain(&[leaf_der], &p384_trust, t).is_err());
}

fn inter_and_leaf(
    root: &P384SigningKey,
    cn_inter: &str,
    cn_leaf: &str,
    inter_key: &P384SigningKey,
    leaf_spki: SubjectPublicKeyInfoOwned,
    t: i64,
) -> (Vec<u8>, Vec<u8>) {
    let inter_spki = SubjectPublicKeyInfoOwned::from_key(*inter_key.verifying_key()).expect("spki");
    let inter_der = build_p384_cert(
        root,
        cn_inter,
        "CN=p384-root",
        inter_spki,
        ca_extensions(),
        t,
    )
    .to_der()
    .expect("inter");
    let exts = vec![leaf_key_usage_extension(true), eku_code_signing_extension()];
    let leaf_der = build_p384_cert(inter_key, cn_leaf, cn_inter, leaf_spki, exts, t)
        .to_der()
        .expect("leaf");
    (inter_der, leaf_der)
}

#[test]
fn shared_anchor_retired_intermediate_cannot_borrow_active_authority_window() {
    let (f, root_key, _, mut trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let ret_key = P384SigningKey::from_slice(&[22u8; 48]).expect("retired inter");
    let act_key = P384SigningKey::from_slice(&[23u8; 48]).expect("active inter");
    let (ret_der, leaf_ret) = inter_and_leaf(
        &root_key,
        "CN=ret-inter",
        "CN=leaf-ret",
        &ret_key,
        leaf_spki.clone(),
        t,
    );
    let (act_der, leaf_act) = inter_and_leaf(
        &root_key,
        "CN=act-inter",
        "CN=leaf-act",
        &act_key,
        leaf_spki.clone(),
        t,
    );
    trust.fulcio_authorities = vec![
        crate::trust::FulcioAuthority {
            root_der: trust.fulcio_root_der.clone(),
            intermediates_der: vec![ret_der.clone()],
            valid_from: Some(t - 1000),
            valid_until: Some(t - 10),
        },
        crate::trust::FulcioAuthority {
            root_der: trust.fulcio_root_der.clone(),
            intermediates_der: vec![act_der],
            valid_from: Some(t - 1000),
            valid_until: None,
        },
    ];
    let exts = vec![leaf_key_usage_extension(true), eku_code_signing_extension()];
    let leaf_direct = build_p384_cert(&root_key, "CN=leaf-dir", "CN=p384-root", leaf_spki, exts, t)
        .to_der()
        .expect("leaf dir");
    let ret_bundle = vec![leaf_ret, ret_der];
    assert!(crate::trust::chain::validate_chain(&ret_bundle, &trust, t - 30).is_ok());
    assert!(crate::trust::chain::validate_chain(&ret_bundle, &trust, t).is_err());
    assert!(crate::trust::chain::validate_chain(&[leaf_act], &trust, t).is_ok());
    assert!(crate::trust::chain::validate_chain(&[leaf_direct], &trust, t).is_err());
}

#[test]
fn cert_signature_algorithm_rejects_params_and_digest_mismatch() {
    let (f, root_key, _, trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let mut cert = build_p384_cert(
        &root_key,
        "CN=alg-leaf",
        "CN=p384-root",
        leaf_spki,
        vec![leaf_key_usage_extension(true), eku_code_signing_extension()],
        t,
    );
    let resign = |c: &mut Certificate, alg: AlgorithmIdentifierOwned| {
        c.tbs_certificate.signature = alg.clone();
        c.signature_algorithm = alg;
        let sig: P384Signature = root_key.sign(&c.tbs_certificate.to_der().expect("tbs"));
        c.signature = BitString::new(0, sig.to_der().as_bytes().to_vec()).expect("bits");
        c.to_der().expect("der")
    };
    let with_null_param = resign(
        &mut cert.clone(),
        AlgorithmIdentifierOwned {
            oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_384,
            parameters: Some(der::Any::null()),
        },
    );
    assert!(crate::trust::chain::validate_chain(&[with_null_param], &trust, t).is_err());
    let wrong_oid = resign(
        &mut cert.clone(),
        AlgorithmIdentifierOwned {
            oid: const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.1"),
            parameters: None,
        },
    );
    assert!(crate::trust::chain::validate_chain(&[wrong_oid], &trust, t).is_err());
    let mismatch_digest = resign(&mut cert, ecdsa_sha256_alg());
    assert!(crate::trust::chain::validate_chain(&[mismatch_digest], &trust, t).is_err());
}

#[test]
fn duplicate_extension_oid_is_rejected() {
    let (f, root_key, _, trust, t) = p384_ca_fixture();
    let leaf_spki = SubjectPublicKeyInfoOwned::from_key(*f.leaf_key.verifying_key()).expect("leaf");
    let dup_der = build_p384_cert(
        &root_key,
        "CN=dup-ext",
        "CN=p384-root",
        leaf_spki,
        vec![
            leaf_key_usage_extension(true),
            eku_code_signing_extension(),
            eku_code_signing_extension(),
        ],
        t,
    )
    .to_der()
    .expect("der");
    assert!(crate::trust::chain::validate_chain(&[dup_der], &trust, t).is_err());
}
