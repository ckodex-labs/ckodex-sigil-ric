use crate::SigstoreError;
use crate::trust::types::TrustError;
use base64::Engine as _;
use serde::Deserialize;
use x509_cert::certificate::Certificate;
pub(crate) fn parse_cert(der: &[u8]) -> Result<Certificate, TrustError> {
    use der::Decode;
    Certificate::from_der(der).map_err(|e| TrustError::CertParse(format!("{e}")))
}
/// Fetch the Fulcio trust bundle (root + intermediate PEMs) from
/// `GET /api/v2/trustBundle`. Returns DER-encoded certificates.
pub fn fetch_trust_bundle(fulcio_url: &str) -> Result<Vec<Vec<u8>>, SigstoreError> {
    #[derive(Deserialize)]
    struct TrustBundleResponse {
        chains: Vec<TrustChain>,
    }
    #[derive(Deserialize)]
    struct TrustChain {
        certificates: Vec<String>,
    }
    let client = reqwest::blocking::Client::builder()
        .build()
        .map_err(|e| SigstoreError::Fulcio(format!("client: {e}")))?;
    let response = client
        .get(format!("{fulcio_url}/api/v2/trustBundle"))
        .send()
        .map_err(|e| SigstoreError::Fulcio(format!("request: {e}")))?;
    if !response.status().is_success() {
        return Err(SigstoreError::Fulcio(format!(
            "status {}",
            response.status()
        )));
    }
    let parsed: TrustBundleResponse = response
        .json()
        .map_err(|e| SigstoreError::Fulcio(format!("parse: {e}")))?;
    let mut der_certs = Vec::new();
    for chain in &parsed.chains {
        for pem in &chain.certificates {
            der_certs.extend(decode_pem_certificates(pem)?);
        }
    }
    if der_certs.is_empty() {
        return Err(SigstoreError::Fulcio("empty trust bundle".to_string()));
    }
    Ok(der_certs)
}

/// Decode one or more multi-line PEM-encoded certificates into DER byte vectors.
pub(crate) fn decode_pem_certificates(pem: &str) -> Result<Vec<Vec<u8>>, SigstoreError> {
    let mut certs = Vec::new();
    let mut b64 = String::new();
    let mut in_block = false;
    for raw_line in pem.lines() {
        let line = raw_line.trim();
        if line == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            b64.clear();
        } else if line == "-----END CERTIFICATE-----" {
            if in_block && !b64.is_empty() {
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(&b64)
                    .map_err(|e| SigstoreError::Fulcio(format!("cert base64: {e}")))?;
                certs.push(decoded);
            }
            in_block = false;
            b64.clear();
        } else if in_block && !line.is_empty() {
            b64.push_str(line);
        }
    }
    if in_block {
        return Err(SigstoreError::Fulcio("unterminated PEM certificate".into()));
    }
    Ok(certs)
}
