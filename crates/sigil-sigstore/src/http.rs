//! Hardened HTTP client builder for Fulcio / Rekor endpoints (`P0-02`).

use std::time::Duration;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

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
    reqwest::blocking::Client::builder()
        .min_tls_version(reqwest::tls::Version::TLS_1_3)
        .connect_timeout(CONNECT_TIMEOUT)
        .timeout(REQUEST_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|err| format!("client: {err}"))
}

fn is_allowed_scheme(url: &str) -> bool {
    url.starts_with("https://")
        || (cfg!(test) && (url.starts_with("http://127.0.0.1") || url.starts_with("http://[::1]")))
}
