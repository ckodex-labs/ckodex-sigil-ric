//! Hardened HTTP client builder for Fulcio / Rekor endpoints (`P0-02`).
//!
//! Default (sovereign) builds pin outbound HTTPS to TLS 1.3 only,
//! `TLS13_AES_256_GCM_SHA384`, `MLKEM1024` / `SECP384R1MLKEM1024`, and zero
//! 256-bit ECC signature verification algorithms.
//!
//! When compiled with `--features legacy-public-sigstore-p256` (explicit
//! external third-party boundary derogation for public `fulcio.sigstore.dev` /
//! `rekor.sigstore.dev`), `reqwest` uses default TLS 1.3 negotiation.

use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg_attr(feature = "legacy-public-sigstore-p256", allow(dead_code))]
static SOVEREIGN_SIG_ALGS: rustls::crypto::WebPkiSupportedAlgorithms =
    rustls::crypto::WebPkiSupportedAlgorithms {
        all: &[
            webpki::aws_lc_rs::ECDSA_P384_SHA384,
            webpki::aws_lc_rs::ECDSA_P384_SHA512,
            webpki::aws_lc_rs::ECDSA_P521_SHA512,
            webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY,
            webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY,
            webpki::aws_lc_rs::RSA_PKCS1_3072_8192_SHA384,
            webpki::aws_lc_rs::ML_DSA_87,
        ],
        mapping: &[
            (
                rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
                &[
                    webpki::aws_lc_rs::ECDSA_P384_SHA384,
                    webpki::aws_lc_rs::ECDSA_P521_SHA384,
                ],
            ),
            (
                rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
                &[
                    webpki::aws_lc_rs::ECDSA_P521_SHA512,
                    webpki::aws_lc_rs::ECDSA_P384_SHA512,
                ],
            ),
            (
                rustls::SignatureScheme::RSA_PSS_SHA512,
                &[webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA512_LEGACY_KEY],
            ),
            (
                rustls::SignatureScheme::RSA_PSS_SHA384,
                &[webpki::aws_lc_rs::RSA_PSS_2048_8192_SHA384_LEGACY_KEY],
            ),
            (
                rustls::SignatureScheme::RSA_PKCS1_SHA384,
                &[webpki::aws_lc_rs::RSA_PKCS1_3072_8192_SHA384],
            ),
            (
                rustls::SignatureScheme::ML_DSA_87,
                &[webpki::aws_lc_rs::ML_DSA_87],
            ),
        ],
    };

#[cfg_attr(feature = "legacy-public-sigstore-p256", allow(dead_code))]
pub(crate) fn sovereign_tls_provider() -> std::sync::Arc<rustls::crypto::CryptoProvider> {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider.cipher_suites =
        vec![rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_256_GCM_SHA384];
    provider.kx_groups = vec![
        rustls::crypto::aws_lc_rs::kx_group::MLKEM1024,
        rustls::crypto::aws_lc_rs::kx_group::SECP384R1MLKEM1024,
    ];
    provider.signature_verification_algorithms = SOVEREIGN_SIG_ALGS;
    std::sync::Arc::new(provider)
}

#[cfg_attr(feature = "legacy-public-sigstore-p256", allow(dead_code))]
fn build_sovereign_client_tls() -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    for cert in loaded.certs {
        let _ = roots.add(cert);
    }
    if roots.is_empty() {
        return Err("no OS root certificates loaded for sovereign TLS".to_string());
    }
    rustls::ClientConfig::builder_with_provider(sovereign_tls_provider())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| format!("tls13 pin: {err}"))?
        .with_root_certificates(roots)
        .with_no_client_auth()
        .pipe(Ok)
}

#[cfg_attr(feature = "legacy-public-sigstore-p256", allow(dead_code))]
trait Pipe: Sized {
    fn pipe<T>(self, f: impl FnOnce(Self) -> T) -> T {
        f(self)
    }
}

impl<T> Pipe for T {}

pub(crate) fn build_http_client(base_url: &str) -> Result<reqwest::blocking::Client, String> {
    if std::env::var("SIGIL_AIRGAP").as_deref() == Ok("1") {
        return Err("network egress blocked because SIGIL_AIRGAP=1".to_string());
    }
    let trimmed = base_url.trim();
    if !is_allowed_scheme(trimmed) {
        return Err(format!(
            "refusing non-HTTPS Sigstore endpoint scheme: {trimmed}"
        ));
    }
    let builder = reqwest::blocking::Client::builder()
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    #[cfg(not(feature = "legacy-public-sigstore-p256"))]
    let builder = builder.tls_backend_preconfigured(build_sovereign_client_tls()?);
    #[cfg(feature = "legacy-public-sigstore-p256")]
    let builder = builder.min_tls_version(reqwest::tls::Version::TLS_1_3);
    builder.build().map_err(|err| format!("client: {err}"))
}

fn is_allowed_scheme(url: &str) -> bool {
    url.starts_with("https://")
        || (cfg!(test) && (url.starts_with("http://127.0.0.1") || url.starts_with("http://[::1]")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{CipherSuite, NamedGroup, SignatureScheme};

    #[test]
    fn sovereign_tls_provider_enforces_closed_cnsa2_list() {
        let p = sovereign_tls_provider();
        assert_eq!(p.cipher_suites.len(), 1);
        assert_eq!(
            p.cipher_suites[0].suite(),
            CipherSuite::TLS13_AES_256_GCM_SHA384
        );
        assert_eq!(p.kx_groups.len(), 2);
        assert!(p.kx_groups.iter().all(|g| matches!(
            g.name(),
            NamedGroup::MLKEM1024 | NamedGroup::secp384r1MLKEM1024
        )));
        let schemes: Vec<_> = p
            .signature_verification_algorithms
            .mapping
            .iter()
            .map(|(s, _)| *s)
            .collect();
        assert!(schemes.contains(&SignatureScheme::ML_DSA_87));
        assert!(!schemes.contains(&SignatureScheme::ML_DSA_65));
        assert!(!schemes.contains(&SignatureScheme::ED25519));
        assert!(!schemes.contains(&SignatureScheme::ECDSA_NISTP256_SHA256));
    }
}
