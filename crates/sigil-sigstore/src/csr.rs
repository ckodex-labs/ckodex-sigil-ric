use crate::error::*;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use x509_cert::attr::Attributes;
use x509_cert::name::RdnSequence;
use x509_cert::request::{CertReq, CertReqInfo};
use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};

#[derive(der::Sequence)]
struct EcdsaSigValue<'a> {
    r: der::asn1::UintRef<'a>,
    s: der::asn1::UintRef<'a>,
}

fn encode_fixed_p384_sig_to_der(fixed: &[u8]) -> Result<Vec<u8>, SigstoreError> {
    use der::Encode as _;
    use der::asn1::UintRef;

    if fixed.len() != 96 {
        return Err(SigstoreError::CsrFailed);
    }
    let (r_bytes, s_bytes) = fixed.split_at(48);
    let sig = EcdsaSigValue {
        r: UintRef::new(r_bytes).map_err(|_| SigstoreError::CsrFailed)?,
        s: UintRef::new(s_bytes).map_err(|_| SigstoreError::CsrFailed)?,
    };
    sig.to_der().map_err(|_| SigstoreError::CsrFailed)
}

pub(crate) fn build_csr(signing_key: &EcdsaKeyPair) -> Result<Vec<u8>, SigstoreError> {
    use der::asn1::BitString;
    use der::{Decode as _, Encode as _};

    let spki_der = signing_key
        .public_key()
        .as_der()
        .map_err(|_| SigstoreError::CsrFailed)?;
    let spki = SubjectPublicKeyInfoOwned::from_der(spki_der.as_ref())
        .map_err(|_| SigstoreError::CsrFailed)?;
    let info = CertReqInfo {
        version: x509_cert::request::Version::V1,
        subject: RdnSequence::default(),
        public_key: spki,
        attributes: Attributes::default(),
    };
    let info_der = info.to_der().map_err(|_| SigstoreError::CsrFailed)?;

    let fixed_sig = signing_key
        .sign(&SystemRandom::new(), &info_der)
        .map_err(|_| SigstoreError::CsrFailed)?;
    let der_sig = encode_fixed_p384_sig_to_der(fixed_sig.as_ref())?;
    let algorithm = AlgorithmIdentifierOwned {
        oid: const_oid::db::rfc5912::ECDSA_WITH_SHA_384,
        parameters: None,
    };
    let cert_req = CertReq {
        info,
        algorithm,
        signature: BitString::new(0, der_sig).map_err(|_| SigstoreError::CsrFailed)?,
    };
    cert_req.to_der().map_err(|_| SigstoreError::CsrFailed)
}

/// Wrap a DER PKCS#10 CSR in PEM framing (Fulcio v2 expects PEM-encoded
/// CSRs in the `certificateSigningRequest` bytes field).
pub(crate) fn pem_csr(csr_der: &[u8]) -> Result<String, SigstoreError> {
    use der::pem::LineEnding;
    use der::{Decode, EncodePem};
    use x509_cert::request::CertReq;
    let cert_req = CertReq::from_der(csr_der).map_err(|_| SigstoreError::CsrFailed)?;
    cert_req
        .to_pem(LineEnding::LF)
        .map_err(|_| SigstoreError::CsrFailed)
}

// Fulcio v2 (fulcio.proto CreateSigningCertificateRequest): the OIDC
// token travels in the body (credentials.oidcIdentityToken); the CSR is
// PKCS#10 PEM-encoded, base64'd again by the proto-JSON bytes mapping.
// Verified against sigstore/fulcio fulcio.proto (main, 2026-09).
#[derive(Serialize)]
struct FulcioCredentials<'a> {
    #[serde(rename = "oidcIdentityToken")]
    oidc_identity_token: &'a str,
}

#[derive(Serialize)]
struct FulcioRequest<'a> {
    credentials: FulcioCredentials<'a>,
    #[serde(rename = "certificateSigningRequest")]
    certificate_signing_request: &'a str,
}

#[derive(Deserialize)]
struct FulcioResponse {
    #[serde(rename = "signedCertificateEmbeddedSct")]
    signed_certificate_embedded_sct: Option<FulcioSignedCertificate>,
    #[serde(rename = "signedCertificate")]
    signed_certificate: Option<FulcioSignedCertificate>,
}

#[derive(Deserialize)]
struct FulcioSignedCertificate {
    chain: FulcioChain,
}

#[derive(Deserialize)]
struct FulcioChain {
    certificates: Vec<String>,
}

/// Exchange the CSR + OIDC token for a Fulcio certificate chain (DER).
pub(crate) fn fulcio_exchange(
    fulcio_url: &str,
    oidc_token: &str,
    csr_der: &[u8],
) -> Result<Vec<u8>, SigstoreError> {
    let client = reqwest::blocking::Client::builder()
        .build()
        .map_err(|err| SigstoreError::Fulcio(format!("client: {err}")))?;
    let csr_pem = pem_csr(csr_der)?;
    let body = FulcioRequest {
        credentials: FulcioCredentials {
            oidc_identity_token: oidc_token,
        },
        certificate_signing_request: &base64::engine::general_purpose::STANDARD
            .encode(csr_pem.as_bytes()),
    };
    let response = client
        .post(format!("{fulcio_url}/api/v2/signingCert"))
        .json(&body)
        .send()
        .map_err(|err| SigstoreError::Fulcio(format!("request: {err}")))?;

    if !response.status().is_success() {
        return Err(SigstoreError::Fulcio(format!(
            "status {}",
            response.status()
        )));
    }
    let parsed: FulcioResponse = response
        .json()
        .map_err(|err| SigstoreError::Fulcio(format!("parse: {err}")))?;
    let signed = parsed
        .signed_certificate_embedded_sct
        .or(parsed.signed_certificate)
        .ok_or_else(|| SigstoreError::Fulcio("no certificate in response".to_string()))?;

    decode_chain_certs(&signed.chain.certificates)
}

/// Chain certificates: per fulcio.proto these are DER bytes (base64 in
/// JSON); some deployments return PEM strings — accept both. Leaf first.
pub(crate) fn decode_chain_certs(certificates: &[String]) -> Result<Vec<u8>, SigstoreError> {
    let mut der = Vec::new();
    for cert in certificates {
        let trimmed = cert.trim();
        if trimmed.starts_with("-----BEGIN CERTIFICATE-----") {
            for line in trimmed.lines() {
                let line = line.trim();
                if line.starts_with("-----") || line.is_empty() {
                    continue;
                }
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(line)
                    .map_err(|err| SigstoreError::Fulcio(format!("cert base64: {err}")))?;
                der.extend(decoded);
            }
        } else {
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(trimmed)
                .map_err(|err| SigstoreError::Fulcio(format!("cert base64: {err}")))?;
            der.extend(decoded);
        }
    }
    Ok(der)
}

#[cfg(test)]
mod tests {
    use super::*;
    use der::Decode as _;

    #[test]
    fn encode_fixed_p384_sig_handles_leading_zero_and_msb_set() {
        let mut raw = [0x11u8; 96];
        raw[0] = 0x00;
        raw[1] = 0x80; // MSB set after stripping leading zero -> requires 0x00 pad in DER INTEGER
        raw[48] = 0x00;
        raw[49] = 0x00;
        raw[50] = 0x42; // MSB clear -> no pad byte after stripping leading zeros
        let der = encode_fixed_p384_sig_to_der(&raw).expect("encode der");
        let decoded = EcdsaSigValue::from_der(&der).expect("canonical der");
        assert_eq!(decoded.r.as_bytes(), &raw[1..48]);
        assert_eq!(decoded.s.as_bytes(), &raw[50..96]);
        assert!(encode_fixed_p384_sig_to_der(&[0u8; 95]).is_err());
    }
}
