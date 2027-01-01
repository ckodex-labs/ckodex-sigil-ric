//! X.509 leaf certificate SPKI policy and attribute extraction helpers.

use crate::authz::AuthzError;
use der::asn1::{Ia5StringRef, ObjectIdentifier, PrintableStringRef, Utf8StringRef};
use der::{Decode as _, Tag, Tagged as _};
use x509_cert::Certificate;
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::ext::pkix::name::{GeneralName, GeneralNames};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage};

const OID_COMMON_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.4.3");
const OID_BASIC_CONSTRAINTS: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.19");
const OID_SUBJECT_ALT_NAME: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.17");
const OID_EXTENDED_KEY_USAGE: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.5.29.37");
const OID_KP_CLIENT_AUTH: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.2");
const OID_EC_PUBLIC_KEY: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.2.1");
const OID_SECP256R1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.10045.3.1.7");
const OID_ED25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.112");
const OID_X25519: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.101.110");
const OID_RSA_ENCRYPTION: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.1");
const OID_RSASSA_PSS: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10");

#[derive(der::Sequence)]
struct RsaPublicKey<'a> {
    modulus: der::asn1::UintRef<'a>,
    _exponent: der::asn1::UintRef<'a>,
}

pub(crate) fn validate_leaf_spki(cert: &Certificate) -> Result<(), AuthzError> {
    let spki = cert.tbs_certificate().subject_public_key_info();
    let alg = &spki.algorithm;
    if alg.oid == OID_ED25519 || alg.oid == OID_X25519 {
        return Err(AuthzError::InvalidClientCert(
            "256-bit ECC leaf certificate key (Ed25519/X25519) is forbidden".into(),
        ));
    }
    if alg.oid == OID_EC_PUBLIC_KEY
        && let Some(params) = &alg.parameters
        && let Ok(curve_oid) = params.decode_as::<ObjectIdentifier>()
        && curve_oid == OID_SECP256R1
    {
        return Err(AuthzError::InvalidClientCert(
            "256-bit ECC leaf certificate key (P-256) is forbidden".into(),
        ));
    }
    if alg.oid == OID_RSA_ENCRYPTION || alg.oid == OID_RSASSA_PSS {
        let key_bytes = spki.subject_public_key.as_bytes().ok_or_else(|| {
            AuthzError::InvalidClientCert("RSA leaf certificate key not octet-aligned".into())
        })?;
        let rsa = RsaPublicKey::from_der(key_bytes)
            .map_err(|e| AuthzError::InvalidClientCert(format!("invalid RSA leaf SPKI: {e}")))?;
        let bytes = rsa.modulus.as_bytes();
        let leading = usize::try_from(bytes.first().map_or(0, |b| b.leading_zeros())).unwrap_or(0);
        let modulus_bits = bytes.len().saturating_mul(8).saturating_sub(leading);
        if modulus_bits < 3072 {
            return Err(AuthzError::InvalidClientCert(
                "RSA leaf certificate key < 3072 bits is forbidden".into(),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_leaf_spki_der(cert_der: &[u8]) -> Result<(), AuthzError> {
    let cert = Certificate::from_der(cert_der)
        .map_err(|e| AuthzError::InvalidClientCert(e.to_string()))?;
    validate_leaf_spki(&cert)
}

pub(crate) fn validate_leaf_constraints_and_eku(cert: &Certificate) -> Result<(), AuthzError> {
    let extensions = cert.tbs_certificate().extensions().ok_or_else(|| {
        AuthzError::InvalidClientCert("client certificate missing required X.509 extensions".into())
    })?;
    let mut has_client_auth_eku = false;
    for ext in extensions {
        if ext.extn_id == OID_BASIC_CONSTRAINTS {
            let bc = BasicConstraints::from_der(ext.extn_value.as_bytes())
                .map_err(|e| AuthzError::InvalidClientCert(format!("BasicConstraints: {e}")))?;
            if bc.ca {
                return Err(AuthzError::InvalidClientCert(
                    "CA certificate rejected as client leaf identity".into(),
                ));
            }
        } else if ext.extn_id == OID_EXTENDED_KEY_USAGE {
            let eku = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes())
                .map_err(|e| AuthzError::InvalidClientCert(format!("EKU: {e}")))?;
            if eku.0.contains(&OID_KP_CLIENT_AUTH) {
                has_client_auth_eku = true;
            }
        }
    }
    if !has_client_auth_eku {
        return Err(AuthzError::InvalidClientCert(
            "client certificate missing id-kp-clientAuth EKU".into(),
        ));
    }
    Ok(())
}

pub(crate) fn extract_subject_cn(cert: &Certificate) -> Option<String> {
    for atv in cert.tbs_certificate().subject().iter() {
        if atv.oid == OID_COMMON_NAME
            && let Some(text) = decode_attr_string(atv)
        {
            return Some(text);
        }
    }
    None
}

fn decode_attr_string(atv: &AttributeTypeAndValue) -> Option<String> {
    let raw = match atv.value.tag() {
        Tag::PrintableString => PrintableStringRef::try_from(&atv.value)
            .ok()
            .map(|s| s.as_str()),
        Tag::Utf8String => Utf8StringRef::try_from(&atv.value).ok().map(|s| s.as_str()),
        Tag::Ia5String => Ia5StringRef::try_from(&atv.value).ok().map(|s| s.as_str()),
        _ => None,
    };
    raw.map(ToString::to_string)
}

pub(crate) fn extract_uri_sans(cert: &Certificate) -> Result<Vec<String>, AuthzError> {
    let mut uris = Vec::new();
    let Some(extensions) = cert.tbs_certificate().extensions() else {
        return Ok(uris);
    };
    for ext in extensions {
        if ext.extn_id != OID_SUBJECT_ALT_NAME {
            continue;
        }
        let names = GeneralNames::from_der(ext.extn_value.as_bytes())
            .map_err(|e| AuthzError::InvalidClientCert(format!("SAN: {e}")))?;
        for name in names {
            if let GeneralName::UniformResourceIdentifier(uri) = name {
                uris.push(uri.as_str().to_string());
            }
        }
    }
    Ok(uris)
}
