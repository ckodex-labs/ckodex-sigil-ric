//! RFC 6962 v1 embedded-SCT verification for Fulcio leaf certificates.
//!
//! Fulcio issues certificates via precertificates: the leaf carries an
//! embedded SignedCertificateTimestampList (OID 1.3.6.1.4.1.11129.2.4.2).
//! The SCT binds the certificate to a Certificate Transparency log that
//! observed the precertificate — a certificate chaining to the Fulcio root
//! that was never CT-logged must be rejected.
//!
//! Upstream status: `sigstore-rs` performs SCT verification inside its
//! cosign `verify` feature; `sigstore-types`/`sigstore-crypto` (already in
//! this tree via `sigstore-trust-root`) expose no standalone SCT helper,
//! so the RFC 6962 plumbing lives here. The CT keys themselves come from
//! `sigstore-trust-root` (`TrustedRoot::ctfe_keys_with_ids`), not from a
//! hand-maintained key set.

use crate::trust::ecdsa::verify_cert_prehash;
use crate::trust::types::{TrustError, TrustRoot};
use der::asn1::OctetString;
use der::{Decode as _, Encode as _};
use sha2::{Digest as _, Sha256, Sha384};
use x509_cert::certificate::Certificate;

/// OID 1.3.6.1.4.1.11129.2.4.2 — embedded SCT list extension (RFC 6962 §3.3).
const SCT_LIST_OID: const_oid::ObjectIdentifier =
    const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.11129.2.4.2");

#[derive(Clone, Copy)]
enum SctHashAlg {
    #[cfg(feature = "legacy-public-sigstore-p256")]
    Sha256,
    Sha384,
}

/// A parsed RFC 6962 v1 SCT.
struct Sct {
    log_id: [u8; 32],
    timestamp_ms: u64,
    extensions: Vec<u8>,
    hash_alg: SctHashAlg,
    signature_der: Vec<u8>,
}

fn sct_err(msg: impl Into<String>) -> TrustError {
    TrustError::SctFailed(msg.into())
}

/// Parse the SCT list extension: extn_value is a DER OCTET STRING wrapping
/// a SerializedSCTList (`u16 total_len || [u16 entry_len || SCT]*`).
fn parse_sct_list(ext: &x509_cert::ext::Extension) -> Result<Vec<Sct>, TrustError> {
    let inner = OctetString::from_der(ext.extn_value.as_bytes()).map_err(|e| {
        sct_err(format!(
            "SCT list extn_value is not a DER OCTET STRING: {e}"
        ))
    })?;
    let list = inner.as_bytes();
    if list.len() < 2 {
        return Err(sct_err("SCT list truncated"));
    }
    let declared = u16::from_be_bytes([list[0], list[1]]) as usize;
    if declared != list.len() - 2 {
        return Err(sct_err("SCT list length mismatch"));
    }
    let mut scts = Vec::new();
    let mut pos = 2;
    while pos < list.len() {
        if pos + 2 > list.len() {
            return Err(sct_err("SCT entry length field truncated"));
        }
        let entry_len = u16::from_be_bytes([list[pos], list[pos + 1]]) as usize;
        pos += 2;
        let end = pos
            .checked_add(entry_len)
            .filter(|end| *end <= list.len())
            .ok_or_else(|| sct_err("SCT entry overruns list"))?;
        scts.push(parse_sct(&list[pos..end])?);
        pos = end;
    }
    Ok(scts)
}

/// Parse one SCT (RFC 6962 v1 wire format):
/// `version(1) || log_id(32) || timestamp_ms(8) || ext_len(2) || exts ||
///  hash_alg(1) || sig_alg(1) || sig_len(2) || signature`.
fn parse_sct(bytes: &[u8]) -> Result<Sct, TrustError> {
    const MIN_LEN: usize = 1 + 32 + 8 + 2 + 4;
    if bytes.len() < MIN_LEN {
        return Err(sct_err("SCT truncated"));
    }
    if bytes[0] != 0 {
        return Err(sct_err("unsupported SCT version (only v1)"));
    }
    let log_id: [u8; 32] = bytes[1..33]
        .try_into()
        .map_err(|_| sct_err("log_id slice length"))?;
    let timestamp_ms = u64::from_be_bytes(
        bytes[33..41]
            .try_into()
            .map_err(|_| sct_err("timestamp slice length"))?,
    );
    let ext_len = u16::from_be_bytes([bytes[41], bytes[42]]) as usize;
    let ds = 43usize
        .checked_add(ext_len)
        .filter(|d| *d + 4 <= bytes.len())
        .ok_or_else(|| sct_err("SCT extensions overrun entry"))?;
    let extensions = bytes[43..ds].to_vec();
    let hash_alg = match bytes[ds] {
        #[cfg(feature = "legacy-public-sigstore-p256")]
        4 => SctHashAlg::Sha256,
        5 => SctHashAlg::Sha384,
        #[cfg(not(feature = "legacy-public-sigstore-p256"))]
        4 => return Err(sct_err("SCT SHA-256 hash disabled in sovereign mode")),
        _ => return Err(sct_err("unsupported SCT hash algorithm")),
    };
    if bytes[ds + 1] != 3 {
        return Err(sct_err("SCT signature algorithm is not ECDSA"));
    }
    let sig_len = u16::from_be_bytes([bytes[ds + 2], bytes[ds + 3]]) as usize;
    if ds + 4 + sig_len != bytes.len() {
        return Err(sct_err("SCT signature length mismatch"));
    }
    Ok(Sct {
        log_id,
        timestamp_ms,
        extensions,
        hash_alg,
        signature_der: bytes[ds + 4..].to_vec(),
    })
}

/// DER-encode the leaf's TBS with the SCT extension removed — the
/// precertificate the CT log actually signed (RFC 6962 §3.5).
fn precert_tbs_der(leaf: &Certificate) -> Result<Vec<u8>, TrustError> {
    #[derive(der::Sequence)]
    struct RawTbs {
        #[asn1(context_specific = "0", default = "Default::default")]
        version: x509_cert::certificate::Version,
        serial_number: x509_cert::serial_number::SerialNumber,
        signature: x509_cert::spki::AlgorithmIdentifierOwned,
        issuer: x509_cert::name::Name,
        validity: x509_cert::time::Validity,
        subject: x509_cert::name::Name,
        subject_public_key_info: x509_cert::spki::SubjectPublicKeyInfoOwned,
        #[asn1(context_specific = "1", tag_mode = "IMPLICIT", optional = "true")]
        issuer_unique_id: Option<der::asn1::BitString>,
        #[asn1(context_specific = "2", tag_mode = "IMPLICIT", optional = "true")]
        subject_unique_id: Option<der::asn1::BitString>,
        #[asn1(context_specific = "3", tag_mode = "EXPLICIT", optional = "true")]
        extensions: Option<Vec<x509_cert::ext::Extension>>,
    }

    let tbs = leaf.tbs_certificate();
    let extensions = tbs.extensions().and_then(|exts| {
        let kept: Vec<_> = exts
            .iter()
            .filter(|e| e.extn_id != SCT_LIST_OID)
            .cloned()
            .collect();
        (!kept.is_empty()).then_some(kept)
    });
    RawTbs {
        version: tbs.version(),
        serial_number: tbs.serial_number().clone(),
        signature: tbs.signature().clone(),
        issuer: tbs.issuer().clone(),
        validity: *tbs.validity(),
        subject: tbs.subject().clone(),
        subject_public_key_info: tbs.subject_public_key_info().clone(),
        issuer_unique_id: tbs.issuer_unique_id().clone(),
        subject_unique_id: tbs.subject_unique_id().clone(),
        extensions,
    }
    .to_der()
    .map_err(|e| sct_err(format!("precert TBS encode: {e}")))
}

/// RFC 6962 §3.2 / §3.5 digitally-signed input for a precertificate entry:
/// `version || signature_type || timestamp || entry_type(0x0001) ||
///  issuer_key_hash(32) || tbs_len(3) || tbs_precert || extensions_len(2) || extensions`.
fn sct_signature_input(
    sct: &Sct,
    issuer_spki_der: &[u8],
    precert_tbs: &[u8],
) -> Result<Vec<u8>, TrustError> {
    if precert_tbs.is_empty() || precert_tbs.len() >= (1 << 24) {
        return Err(sct_err("invalid precertificate TBS length for RFC 6962"));
    }
    let tbs_len_be = (precert_tbs.len() as u32).to_be_bytes();
    let mut input =
        Vec::with_capacity(1 + 1 + 8 + 2 + 32 + 3 + precert_tbs.len() + 2 + sct.extensions.len());
    input.push(0u8); // Version::v1
    input.push(0u8); // SignatureType::certificate_timestamp
    input.extend_from_slice(&sct.timestamp_ms.to_be_bytes());
    input.extend_from_slice(&[0x00, 0x01]); // LogEntryType::precert_entry
    input.extend_from_slice(&Sha256::digest(issuer_spki_der));
    input.extend_from_slice(&tbs_len_be[1..4]); // opaque TBSCertificate<1..2^24-1>
    input.extend_from_slice(precert_tbs);
    input.extend_from_slice(&(sct.extensions.len() as u16).to_be_bytes());
    input.extend_from_slice(&sct.extensions);
    Ok(input)
}

/// Verify the leaf certificate's embedded SCTs against the CT log keys in
/// `trust`. Fails closed when `trust.ctfe_keys` is empty or no SCT verifies.
pub(crate) fn verify_embedded_scts(
    leaf: &Certificate,
    issuer: &Certificate,
    trust: &TrustRoot,
) -> Result<(), TrustError> {
    if trust.ctfe_keys.is_empty() {
        return Err(sct_err("trust root has no CT log keys"));
    }
    let scts = embedded_scts(leaf)?;
    let issuer_spki_der = issuer
        .tbs_certificate()
        .subject_public_key_info()
        .to_der()
        .map_err(|e| sct_err(format!("issuer SPKI encode: {e}")))?;
    let precert = precert_tbs_der(leaf)?;
    check_sct_timestamps(leaf, &scts)?;
    let mut verified = false;
    for sct in &scts {
        if sct_verifies(sct, trust, &issuer_spki_der, &precert)? {
            verified = true;
        }
    }
    if verified {
        Ok(())
    } else {
        Err(sct_err(
            "no embedded SCT verifies against a trusted CT log key",
        ))
    }
}

/// Parse the leaf's embedded SCT list; a missing or empty list is
/// [`TrustError::MissingSct`].
fn embedded_scts(leaf: &Certificate) -> Result<Vec<Sct>, TrustError> {
    let exts = leaf
        .tbs_certificate()
        .extensions()
        .ok_or(TrustError::MissingSct)?;
    let sct_ext = exts
        .iter()
        .find(|e| e.extn_id == SCT_LIST_OID)
        .ok_or(TrustError::MissingSct)?;
    let scts = parse_sct_list(sct_ext)?;
    if scts.is_empty() {
        return Err(TrustError::MissingSct);
    }
    Ok(scts)
}

/// Sanity: the SCT timestamp should sit inside the certificate's
/// validity window, allowing for precert logging before issuance.
fn check_sct_timestamps(leaf: &Certificate, scts: &[Sct]) -> Result<(), TrustError> {
    let validity = leaf.tbs_certificate().validity();
    let not_before = crate::trust::chain::extract_unix_time(&validity.not_before)?;
    let not_after = crate::trust::chain::extract_unix_time(&validity.not_after)?;
    for sct in scts {
        let ts_secs = (sct.timestamp_ms / 1000) as i64;
        if ts_secs < not_before - 3600 || ts_secs > not_after {
            return Err(sct_err("SCT timestamp outside certificate validity window"));
        }
    }
    Ok(())
}

/// Check one SCT against the trusted CT log keys. An SCT from a log the
/// trust root does not know is not an error, just not a verification.
fn sct_verifies(
    sct: &Sct,
    trust: &TrustRoot,
    issuer_spki_der: &[u8],
    precert: &[u8],
) -> Result<bool, TrustError> {
    let Some((_, key_der)) = trust
        .ctfe_keys
        .iter()
        .find(|(id, _)| id.as_slice() == sct.log_id)
    else {
        return Ok(false);
    };
    let input = sct_signature_input(sct, issuer_spki_der, precert)?;
    let digest: Vec<u8> = match sct.hash_alg {
        #[cfg(feature = "legacy-public-sigstore-p256")]
        SctHashAlg::Sha256 => Sha256::digest(&input).to_vec(),
        SctHashAlg::Sha384 => Sha384::digest(&input).to_vec(),
    };
    Ok(verify_cert_prehash(key_der, &digest, &sct.signature_der).is_ok())
}

#[cfg(test)]
mod sct_encoding_tests {
    use super::*;

    #[test]
    fn rfc6962_precert_encoding_uses_entry_type_1_and_3byte_tbs_length() {
        let sct = Sct {
            log_id: [0u8; 32],
            timestamp_ms: 1_700_000_000_000,
            extensions: vec![],
            hash_alg: SctHashAlg::Sha384,
            signature_der: vec![],
        };
        let precert = [0x30u8; 300];
        let encoded = sct_signature_input(&sct, b"issuer-spki", &precert).expect("encode");
        assert_eq!(&encoded[10..12], &[0x00, 0x01]);
        assert_eq!(&encoded[44..47], &[0x00, 0x01, 0x2c]);
    }
}
