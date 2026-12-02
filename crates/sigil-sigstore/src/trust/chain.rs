use crate::trust::types::{TrustError, TrustRoot};
use const_oid::ObjectIdentifier;
use der::asn1::Utf8StringRef;
use der::{Decode as _, Encode as _};
use p256::ecdsa::{
    Signature as P256Signature, VerifyingKey as P256VerifyingKey,
    signature::{Verifier as _, hazmat::PrehashVerifier as _},
};
use p384::ecdsa::{Signature as P384Signature, VerifyingKey as P384VerifyingKey};
use sha2::{Digest as _, Sha256, Sha384};
use x509_cert::certificate::Certificate;
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
use x509_cert::time::Time;

const BASIC_CONSTRAINTS_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const KEY_USAGE_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.15");
const EKU_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const SAN_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const CODE_SIGNING_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");
const FULCIO_ISSUER_V1_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.1");
const FULCIO_ISSUER_V2_OID: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.3.6.1.4.1.57264.1.8");
const ID_EC_PUBLIC_KEY_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const SECP256R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const SECP384R1_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.132.0.34");
const ECDSA_WITH_SHA256_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.2");
const ECDSA_WITH_SHA384_OID: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");

fn spki_point_and_curve(key_bytes: &[u8]) -> Result<(Vec<u8>, Option<ObjectIdentifier>), String> {
    if key_bytes.first() != Some(&0x30) {
        return Ok((key_bytes.to_vec(), None));
    }
    let spki =
        SubjectPublicKeyInfoOwned::from_der(key_bytes).map_err(|e| format!("SPKI parse: {e}"))?;
    if spki.algorithm.oid != ID_EC_PUBLIC_KEY_OID {
        return Err(format!("unsupported SPKI algorithm {}", spki.algorithm.oid));
    }
    let curve_oid = spki
        .algorithm
        .parameters
        .as_ref()
        .ok_or_else(|| "SPKI EC key missing curve parameter".to_string())?
        .decode_as::<ObjectIdentifier>()
        .map_err(|e| format!("SPKI curve OID parse: {e}"))?;
    let point = spki
        .subject_public_key
        .as_bytes()
        .ok_or_else(|| "SPKI public key not octet-aligned".to_string())?
        .to_vec();
    Ok((point, Some(curve_oid)))
}

/// Verify an ECDSA P-256 or P-384 signature given either an X.509 SPKI DER key
/// or a raw SEC1 point, supporting both ASN.1 DER and fixed-width raw signatures.
pub(crate) fn verify_ecdsa_spki_or_sec1(
    key_bytes: &[u8],
    msg: &[u8],
    sig_bytes: &[u8],
) -> Result<(), String> {
    let (point, curve_oid) = spki_point_and_curve(key_bytes)?;
    match (curve_oid, point.len()) {
        (None | Some(SECP256R1_OID), 33 | 65) => {
            let vk = P256VerifyingKey::from_sec1_bytes(&point)
                .map_err(|e| format!("P-256 key parse: {e}"))?;
            let sig = P256Signature::from_der(sig_bytes)
                .or_else(|_| P256Signature::from_slice(sig_bytes))
                .map_err(|_| "P-256 signature parse failed".to_string())?;
            vk.verify(msg, &sig)
                .map_err(|e| format!("P-256 verify: {e}"))
        }
        (None | Some(SECP384R1_OID), 49 | 97) => {
            let vk = P384VerifyingKey::from_sec1_bytes(&point)
                .map_err(|e| format!("P-384 key parse: {e}"))?;
            let sig = P384Signature::from_der(sig_bytes)
                .or_else(|_| P384Signature::from_slice(sig_bytes))
                .map_err(|_| "P-384 signature parse failed".to_string())?;
            vk.verify(msg, &sig)
                .map_err(|e| format!("P-384 verify: {e}"))
        }
        (Some(oid), len) => Err(format!("SPKI curve {oid} mismatches point length {len}")),
        (None, other) => Err(format!("unsupported ECDSA point length: {other}")),
    }
}

fn parse_certs(ders: &[Vec<u8>], label: &str) -> Result<Vec<Certificate>, TrustError> {
    ders.iter()
        .map(|der| Certificate::from_der(der))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| TrustError::CertParse(format!("{label}: {e}")))
}

fn validate_with_authorities(
    leaf: &Certificate,
    _bundle_inters: &[Certificate],
    trust: &TrustRoot,
    at_time: i64,
) -> Result<Vec<Certificate>, TrustError> {
    let mut last_err = TrustError::ChainValidation(
        "no Fulcio authority trust window covers signing time".to_string(),
    );
    for auth in &trust.fulcio_authorities {
        let in_window = auth.valid_from.is_none_or(|s| at_time >= s)
            && auth.valid_until.is_none_or(|e| at_time <= e);
        if !in_window {
            continue;
        }
        let root = parse_certs(std::slice::from_ref(&auth.root_der), "root")?;
        let auth_inters = parse_certs(&auth.intermediates_der, "intermediate")?;
        match build_validated_path(leaf.clone(), &auth_inters, &root, at_time).and_then(|path| {
            if path.len() != auth_inters.len() + 2 {
                return Err(TrustError::ChainValidation(
                    "certificate chain does not match configured authority intermediates"
                        .to_string(),
                ));
            }
            validate_path_constraints(&path, at_time).map(|()| path)
        }) {
            Ok(path) => return Ok(path),
            Err(err) => last_err = err,
        }
    }
    Err(last_err)
}

/// Validate the bundle's certificate chain against any trusted Fulcio root
/// at `at_time` and return the validated path `[leaf, ..intermediates, root]`.
pub(crate) fn validate_chain(
    chain_der: &[Vec<u8>],
    trust: &TrustRoot,
    at_time: i64,
) -> Result<Vec<Certificate>, TrustError> {
    let bundle_certs = parse_certs(chain_der, "bundle")?;
    let leaf = bundle_certs.first().ok_or(TrustError::EmptyChain)?.clone();
    if !trust.fulcio_authorities.is_empty() {
        return validate_with_authorities(&leaf, &bundle_certs[1..], trust, at_time);
    }
    let mut candidates = bundle_certs[1..].to_vec();
    candidates.extend(parse_certs(
        &trust.fulcio_intermediates_der,
        "intermediate",
    )?);
    let root_ders: Vec<Vec<u8>> = if trust.fulcio_roots_der.is_empty() {
        vec![trust.fulcio_root_der.clone()]
    } else {
        trust.fulcio_roots_der.clone()
    };
    let roots = parse_certs(&root_ders, "root")?;

    let path = build_validated_path(leaf, &candidates, &roots, at_time)?;
    validate_path_constraints(&path, at_time)?;
    Ok(path)
}

fn find_matching_root(
    current: &Certificate,
    roots: &[Certificate],
    at_time: i64,
) -> Option<Certificate> {
    roots
        .iter()
        .find(|root| {
            current.tbs_certificate.issuer == root.tbs_certificate.subject
                && verify_cert_signature(root, root).is_ok()
                && verify_cert_signature(current, root).is_ok()
                && check_validity_at(root, at_time).is_ok()
        })
        .cloned()
}

fn build_validated_path(
    leaf: Certificate,
    candidates: &[Certificate],
    roots: &[Certificate],
    at_time: i64,
) -> Result<Vec<Certificate>, TrustError> {
    let mut path = vec![leaf];
    let mut used = vec![false; candidates.len()];
    for _ in 0..8 {
        let current = path.last().expect("path non-empty");
        if let Some(root) = find_matching_root(current, roots, at_time) {
            path.push(root);
            return Ok(path);
        }
        let next = candidates.iter().enumerate().find(|(idx, cand)| {
            !used[*idx]
                && cand.tbs_certificate.subject == current.tbs_certificate.issuer
                && verify_cert_signature(current, cand).is_ok()
        });
        let Some((idx, issuer)) = next else {
            break;
        };
        used[idx] = true;
        path.push(issuer.clone());
    }
    Err(TrustError::ChainValidation(
        "certificate chain does not reach trusted Fulcio root".to_string(),
    ))
}

fn validate_path_constraints(path: &[Certificate], at_time: i64) -> Result<(), TrustError> {
    for cert in path {
        check_validity_at(cert, at_time)?;
    }
    check_critical_extensions(&path[0], false)?;
    check_leaf_constraints(&path[0])?;
    for (idx, ca) in path.iter().enumerate().skip(1) {
        check_critical_extensions(ca, true)?;
        check_ca_constraints(ca, idx - 1)?;
    }
    Ok(())
}

fn check_critical_extensions(cert: &Certificate, is_ca: bool) -> Result<(), TrustError> {
    let exts = cert.tbs_certificate.extensions.as_deref().unwrap_or(&[]);
    let mut seen_oids = std::collections::HashSet::with_capacity(exts.len());
    for ext in exts {
        if !seen_oids.insert(ext.extn_id) {
            return Err(TrustError::ChainValidation(format!(
                "duplicate certificate extension {}",
                ext.extn_id
            )));
        }
        if !ext.critical {
            continue;
        }
        let handled = if is_ca {
            ext.extn_id == BASIC_CONSTRAINTS_OID || ext.extn_id == KEY_USAGE_OID
        } else {
            ext.extn_id == BASIC_CONSTRAINTS_OID
                || ext.extn_id == KEY_USAGE_OID
                || ext.extn_id == EKU_OID
                || ext.extn_id == SAN_OID
        };
        if !handled {
            return Err(TrustError::ChainValidation(format!(
                "unhandled critical extension {}",
                ext.extn_id
            )));
        }
    }
    Ok(())
}

fn find_ext_entry(cert: &Certificate, oid: ObjectIdentifier) -> Option<&x509_cert::ext::Extension> {
    cert.tbs_certificate
        .extensions
        .as_ref()?
        .iter()
        .find(|ext| ext.extn_id == oid)
}

fn find_ext(cert: &Certificate, oid: ObjectIdentifier) -> Option<&[u8]> {
    find_ext_entry(cert, oid).map(|ext| ext.extn_value.as_bytes())
}

fn check_leaf_constraints(leaf: &Certificate) -> Result<(), TrustError> {
    if let Some(bc_der) = find_ext(leaf, BASIC_CONSTRAINTS_OID) {
        let bc = BasicConstraints::from_der(bc_der)
            .map_err(|e| TrustError::ChainValidation(format!("leaf BasicConstraints: {e}")))?;
        if bc.ca {
            return Err(TrustError::ChainValidation(
                "leaf certificate has BasicConstraints cA=true".to_string(),
            ));
        }
    }
    let ku_ext = find_ext_entry(leaf, KEY_USAGE_OID).ok_or_else(|| {
        TrustError::ChainValidation("leaf certificate missing KeyUsage".to_string())
    })?;
    if !ku_ext.critical {
        return Err(TrustError::ChainValidation(
            "leaf certificate KeyUsage extension must be critical".to_string(),
        ));
    }
    let ku = KeyUsage::from_der(ku_ext.extn_value.as_bytes())
        .map_err(|e| TrustError::ChainValidation(format!("leaf KeyUsage: {e}")))?;
    if !ku.digital_signature() {
        return Err(TrustError::ChainValidation(
            "leaf certificate KeyUsage lacks digitalSignature".to_string(),
        ));
    }
    let eku_der = find_ext(leaf, EKU_OID).ok_or_else(|| {
        TrustError::ChainValidation("leaf certificate missing ExtendedKeyUsage".to_string())
    })?;
    let eku = ExtendedKeyUsage::from_der(eku_der)
        .map_err(|e| TrustError::ChainValidation(format!("leaf ExtendedKeyUsage: {e}")))?;
    if !eku.0.contains(&CODE_SIGNING_OID) {
        return Err(TrustError::ChainValidation(
            "leaf certificate ExtendedKeyUsage lacks id-kp-codeSigning".to_string(),
        ));
    }
    Ok(())
}

fn check_ca_constraints(ca: &Certificate, inters_below: usize) -> Result<(), TrustError> {
    let bc_der = find_ext(ca, BASIC_CONSTRAINTS_OID).ok_or_else(|| {
        TrustError::ChainValidation("CA certificate missing BasicConstraints".to_string())
    })?;
    let bc = BasicConstraints::from_der(bc_der)
        .map_err(|e| TrustError::ChainValidation(format!("CA BasicConstraints: {e}")))?;
    if !bc.ca {
        return Err(TrustError::ChainValidation(
            "CA certificate has BasicConstraints cA=false".to_string(),
        ));
    }
    if let Some(max_inter) = bc.path_len_constraint
        && inters_below > max_inter as usize
    {
        return Err(TrustError::ChainValidation(format!(
            "CA pathLenConstraint exceeded ({inters_below} > {max_inter})"
        )));
    }
    if let Some(ku_der) = find_ext(ca, KEY_USAGE_OID) {
        let ku = KeyUsage::from_der(ku_der)
            .map_err(|e| TrustError::ChainValidation(format!("CA KeyUsage: {e}")))?;
        if !ku.key_cert_sign() {
            return Err(TrustError::ChainValidation(
                "CA certificate KeyUsage lacks keyCertSign".to_string(),
            ));
        }
    }
    Ok(())
}

fn cert_signature_digest(
    alg: &AlgorithmIdentifierOwned,
    tbs: &[u8],
) -> Result<Vec<u8>, TrustError> {
    if alg.parameters.is_some() {
        return Err(TrustError::ChainValidation(
            "ECDSA signature algorithm must omit parameters".to_string(),
        ));
    }
    if alg.oid == ECDSA_WITH_SHA256_OID {
        return Ok(Sha256::digest(tbs).to_vec());
    }
    if alg.oid == ECDSA_WITH_SHA384_OID {
        return Ok(Sha384::digest(tbs).to_vec());
    }
    Err(TrustError::ChainValidation(format!(
        "unsupported certificate signature algorithm {}",
        alg.oid
    )))
}

pub(crate) fn verify_cert_prehash(
    spki_der: &[u8],
    digest: &[u8],
    sig_der: &[u8],
) -> Result<(), String> {
    let (point, curve_oid) = spki_point_and_curve(spki_der)?;
    match (curve_oid, point.len()) {
        (Some(SECP256R1_OID), 33 | 65) => {
            let vk = P256VerifyingKey::from_sec1_bytes(&point)
                .map_err(|e| format!("P-256 key parse: {e}"))?;
            let sig =
                P256Signature::from_der(sig_der).map_err(|e| format!("P-256 DER sig: {e}"))?;
            vk.verify_prehash(digest, &sig)
                .map_err(|e| format!("P-256 verify: {e}"))
        }
        (Some(SECP384R1_OID), 49 | 97) => {
            let vk = P384VerifyingKey::from_sec1_bytes(&point)
                .map_err(|e| format!("P-384 key parse: {e}"))?;
            let sig =
                P384Signature::from_der(sig_der).map_err(|e| format!("P-384 DER sig: {e}"))?;
            vk.verify_prehash(digest, &sig)
                .map_err(|e| format!("P-384 verify: {e}"))
        }
        (oid, len) => Err(format!("unsupported issuer SPKI {oid:?} ({len} bytes)")),
    }
}

/// Verify that `cert` is signed by `issuer`'s public key using the declared
/// signature algorithm OID and DER signature bytes.
fn verify_cert_signature(cert: &Certificate, issuer: &Certificate) -> Result<(), TrustError> {
    if cert.signature_algorithm != cert.tbs_certificate.signature {
        return Err(TrustError::ChainValidation(
            "certificate outer/inner signature algorithm mismatch".to_string(),
        ));
    }
    let tbs_der = cert
        .tbs_certificate
        .to_der()
        .map_err(|e| TrustError::ChainValidation(format!("encode tbs: {e}")))?;
    let digest = cert_signature_digest(&cert.signature_algorithm, &tbs_der)?;
    let sig_bytes = cert
        .signature
        .as_bytes()
        .ok_or(TrustError::ChainValidation(
            "signature not octet-aligned".into(),
        ))?;
    let issuer_spki = issuer
        .tbs_certificate
        .subject_public_key_info
        .to_der()
        .map_err(|e| TrustError::ChainValidation(format!("issuer spki: {e}")))?;
    verify_cert_prehash(&issuer_spki, &digest, sig_bytes)
        .map_err(|e| TrustError::ChainValidation(format!("cert signature: {e}")))
}

/// Verify Fulcio OIDC issuer extension (v2 UTF8String OID `...57264.1.8` or v1 raw UTF-8 `...57264.1.1`).
pub(crate) fn check_oidc_issuer(leaf: &Certificate, expected: &str) -> Result<(), TrustError> {
    let got = if let Some(v2) = find_ext(leaf, FULCIO_ISSUER_V2_OID) {
        Utf8StringRef::from_der(v2)
            .map(|s| s.as_str().to_string())
            .map_err(|e| TrustError::SanMismatch {
                expected: expected.to_string(),
                got: format!("invalid OIDC issuer v2 extension: {e}"),
            })?
    } else if let Some(v1) = find_ext(leaf, FULCIO_ISSUER_V1_OID) {
        std::str::from_utf8(v1)
            .map(str::to_string)
            .map_err(|e| TrustError::SanMismatch {
                expected: expected.to_string(),
                got: format!("invalid OIDC issuer v1 extension: {e}"),
            })?
    } else {
        return Err(TrustError::SanMismatch {
            expected: expected.to_string(),
            got: "missing Fulcio OIDC issuer extension".to_string(),
        });
    };
    if got == expected {
        Ok(())
    } else {
        Err(TrustError::SanMismatch {
            expected: expected.to_string(),
            got,
        })
    }
}
/// Check the leaf certificate's SAN (Subject Alternative Name) matches the
/// expected identity. Fulcio places the OIDC identity (email or URI) in the
/// SAN extension.
pub(crate) fn check_san_identity(leaf: &Certificate, expected: &str) -> Result<(), TrustError> {
    // Extract SAN from extensions. The SAN extension OID is 2.5.29.17.
    let extensions = match &leaf.tbs_certificate.extensions {
        Some(exts) => exts,
        None => {
            return Err(TrustError::SanMismatch {
                expected: expected.to_string(),
                got: "no extensions".to_string(),
            });
        }
    };
    let san_oid = const_oid::ObjectIdentifier::new_unwrap("2.5.29.17");
    let san_ext =
        extensions
            .iter()
            .find(|ext| ext.extn_id == san_oid)
            .ok_or(TrustError::SanMismatch {
                expected: expected.to_string(),
                got: "no SAN extension".to_string(),
            })?;
    // The SAN extension value is a DER-encoded GeneralNames sequence
    // (RFC 5280 §4.2.1.6). Parse it and require an exact match against a
    // string-bearing GeneralName — substring matching would let a
    // certificate for `alice@x.com.evil.com` satisfy an expected identity of
    // `alice@x.com`. Fulcio encodes the OIDC identity as a
    // uniformResourceIdentifier (workload) or rfc822Name (email) SAN.
    use der::Decode as _;
    use x509_cert::ext::pkix::name::GeneralName;
    let names: Vec<GeneralName> =
        Vec::from_der(san_ext.extn_value.as_bytes()).map_err(|e| TrustError::SanMismatch {
            expected: expected.to_string(),
            got: format!("unparseable SAN extension: {e}"),
        })?;
    let matched = names.iter().any(|name| {
        let value: &str = match name {
            GeneralName::Rfc822Name(s)
            | GeneralName::DnsName(s)
            | GeneralName::UniformResourceIdentifier(s) => s.as_ref(),
            _ => return false,
        };
        value == expected
    });
    if matched {
        Ok(())
    } else {
        Err(TrustError::SanMismatch {
            expected: expected.to_string(),
            got: "no SAN entry exactly matches".to_string(),
        })
    }
}
/// Check the leaf certificate was valid at the given Unix timestamp.
pub(crate) fn check_validity_at(leaf: &Certificate, timestamp: i64) -> Result<(), TrustError> {
    let validity = &leaf.tbs_certificate.validity;
    let not_before = extract_unix_time(&validity.not_before)?;
    let not_after = extract_unix_time(&validity.not_after)?;
    if timestamp < not_before {
        return Err(TrustError::NotYetValid);
    }
    if timestamp > not_after {
        return Err(TrustError::Expired);
    }
    Ok(())
}
/// Extract a Unix timestamp from an x509 Time value, using the der
/// crate's `to_unix_duration()` (no manual date parsing).
pub(crate) fn extract_unix_time(time: &Time) -> Result<i64, TrustError> {
    let duration = match time {
        Time::UtcTime(utc) => utc.to_unix_duration(),
        Time::GeneralTime(gt) => gt.to_unix_duration(),
    };
    Ok(duration.as_secs() as i64)
}
