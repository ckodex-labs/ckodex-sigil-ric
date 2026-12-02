//! TUF root distribution for Sigstore keyless verification.
//!
//! The Sigstore trust root (Fulcio certificates, Rekor public keys, CT log
//! keys, TSA certificates) is distributed via TUF (The Update Framework)
//! from `https://tuf-repo-cdn.sigstore.dev/`. The `sigstore-trust-root`
//! crate embeds a verified snapshot of `trusted_root.json` (the TUF
//! target) so verification can proceed without network access.
//!
//! This module bridges `sigstore_trust_root::TrustedRoot` (the official
//! Rust parsing crate) to our `crate::trust::TrustRoot` (the struct our
//! verification code consumes).
//!
//! **Trust anchor (decided: embedded snapshot only):** the embedded root
//! is pinned at `sigstore-trust-root` crate build time. Online TUF refresh
//! via `TrustedRoot::production()` (the crate's `tuf` feature) is
//! deliberately NOT adopted: a network-fetchable trust root turns a
//! verification boundary into a live-update surface whose integrity then
//! depends on transport + TUF metadata freshness at verify time — the
//! wrong default for a library that must verify offline and reproducibly.
//! Freshness is delivered by bumping the `sigstore-trust-root` dependency,
//! which is reviewable, signable, and bisectable. The embedded root is
//! sufficient for offline verification of signatures created while the
//! embedded root was current; operators needing fresher roots should pin
//! a newer crate version rather than fetch at runtime.

use base64::Engine as _;
use sigstore_trust_root::SigstoreInstance;
use sigstore_trust_root::TrustedRoot as SigstoreTrustedRoot;

use crate::SigstoreError;
use crate::trust::{FulcioAuthority, TrustRoot};

/// Load the embedded production trust root and convert it to our
/// `TrustRoot` struct. No network access required.
///
/// The embedded root is a verified snapshot of `trusted_root.json` from
/// `https://tuf-repo-cdn.sigstore.dev/`, pinned at `sigstore-trust-root`
/// crate build time. It contains the Fulcio root + intermediate
/// certificates and the Rekor P-256 public key(s).
pub fn trust_root_from_embedded() -> Result<TrustRoot, SigstoreError> {
    let trusted = SigstoreTrustedRoot::from_embedded(SigstoreInstance::PublicGood)
        .map_err(|e| SigstoreError::Fulcio(format!("embedded trust root: {e}")))?;
    convert_trusted_root(&trusted)
}

/// Load the embedded staging trust root (for testing against the
/// Sigstore staging instance).
pub fn trust_root_from_embedded_staging() -> Result<TrustRoot, SigstoreError> {
    let trusted = SigstoreTrustedRoot::from_embedded(SigstoreInstance::Staging)
        .map_err(|e| SigstoreError::Fulcio(format!("embedded staging trust root: {e}")))?;
    convert_trusted_root(&trusted)
}

struct SplitFulcioCerts {
    roots: Vec<Vec<u8>>,
    intermediates: Vec<Vec<u8>>,
}

/// Convert a `sigstore_trust_root::TrustedRoot` into our `TrustRoot`.
///
/// Extracts:
/// - Fulcio root certificates (self-signed CAs)
/// - Fulcio intermediate certificates (all others)
/// - Rekor public key + log ID (first active key)
fn split_fulcio_root_and_intermediates<T: AsRef<[u8]>>(
    fulcio_certs: &[T],
) -> Result<SplitFulcioCerts, SigstoreError> {
    use der::Decode as _;
    use x509_cert::certificate::Certificate;

    let mut roots = Vec::new();
    let mut intermediates = Vec::new();
    for raw in fulcio_certs {
        let der_bytes = raw.as_ref().to_vec();
        if let Ok(cert) = Certificate::from_der(&der_bytes)
            && cert.tbs_certificate.subject == cert.tbs_certificate.issuer
        {
            roots.push(der_bytes);
            continue;
        }
        intermediates.push(der_bytes);
    }
    if roots.is_empty() {
        let fallback = intermediates
            .pop()
            .ok_or_else(|| SigstoreError::Fulcio("no Fulcio certificates in trust root".into()))?;
        roots.push(fallback);
    }
    Ok(SplitFulcioCerts {
        roots,
        intermediates,
    })
}

fn extract_fulcio_authorities(
    trusted: &SigstoreTrustedRoot,
) -> Result<Vec<FulcioAuthority>, SigstoreError> {
    let mut authorities = Vec::new();
    for ca in &trusted.certificate_authorities {
        let valid_from = ca
            .valid_for
            .as_ref()
            .map(|vf| vf.start())
            .transpose()
            .map_err(|e| SigstoreError::Fulcio(format!("fulcio validFor.start: {e}")))?
            .flatten()
            .map(|t| t.as_second());
        let valid_until = ca
            .valid_for
            .as_ref()
            .map(|vf| vf.end())
            .transpose()
            .map_err(|e| SigstoreError::Fulcio(format!("fulcio validFor.end: {e}")))?
            .flatten()
            .map(|t| t.as_second());
        let certs: Vec<Vec<u8>> = ca
            .cert_chain
            .certificates
            .iter()
            .map(|c| c.raw_bytes.as_bytes().to_vec())
            .collect();
        if certs.is_empty() {
            continue;
        }
        let split = split_fulcio_root_and_intermediates(&certs)?;
        for root_der in split.roots {
            authorities.push(FulcioAuthority {
                root_der,
                intermediates_der: split.intermediates.clone(),
                valid_from,
                valid_until,
            });
        }
    }
    if authorities.is_empty() {
        return Err(SigstoreError::Fulcio(
            "no Fulcio certificate authorities in trust root".to_string(),
        ));
    }
    Ok(authorities)
}

fn convert_trusted_root(trusted: &SigstoreTrustedRoot) -> Result<TrustRoot, SigstoreError> {
    let fulcio_authorities = extract_fulcio_authorities(trusted)?;
    let mut fulcio_roots_der = Vec::new();
    let mut fulcio_intermediates_der = Vec::new();
    for auth in &fulcio_authorities {
        if !fulcio_roots_der.contains(&auth.root_der) {
            fulcio_roots_der.push(auth.root_der.clone());
        }
        for inter in &auth.intermediates_der {
            if !fulcio_intermediates_der.contains(inter) {
                fulcio_intermediates_der.push(inter.clone());
            }
        }
    }
    let fulcio_root_der = fulcio_roots_der.last().cloned().unwrap_or_default();

    let raw_rekor_keys = trusted
        .rekor_keys()
        .map_err(|e| SigstoreError::Fulcio(format!("rekor_keys: {e}")))?;
    if raw_rekor_keys.is_empty() {
        return Err(SigstoreError::Fulcio(
            "no Rekor public keys in trust root".to_string(),
        ));
    }

    let mut rekor_keys: Vec<(String, Vec<u8>)> = raw_rekor_keys
        .iter()
        .map(|(log_id_b64, key)| {
            let log_id_bytes = base64::engine::general_purpose::STANDARD
                .decode(log_id_b64)
                .map_err(|e| SigstoreError::Fulcio(format!("rekor log ID base64: {e}")))?;
            Ok((hex::encode(&log_id_bytes), key.clone()))
        })
        .collect::<Result<Vec<_>, SigstoreError>>()?;
    rekor_keys.sort_by(|a, b| a.0.cmp(&b.0));
    let (rekor_log_id, rekor_public_key) = rekor_keys[0].clone();

    let ctfe_keys = trusted
        .ctfe_keys_with_ids()
        .map_err(|e| SigstoreError::Fulcio(format!("ctfe_keys: {e}")))?
        .into_iter()
        .map(|(log_id, key)| (log_id, key.as_bytes().to_vec()))
        .collect();

    Ok(TrustRoot {
        fulcio_root_der,
        fulcio_roots_der,
        fulcio_intermediates_der,
        fulcio_authorities,
        rekor_public_key,
        rekor_log_id,
        rekor_keys,
        ctfe_keys,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_production_root_loads() {
        let root = trust_root_from_embedded().expect("embedded root");
        assert!(!root.fulcio_root_der.is_empty());
        assert!(!root.rekor_public_key.is_empty());
        assert!(!root.rekor_log_id.is_empty());
        // Log ID is a hex SHA-256 (64 chars).
        assert_eq!(root.rekor_log_id.len(), 64);
        // Rekor public key is a DER-encoded SPKI (starts with 0x30 SEQUENCE).
        assert_eq!(root.rekor_public_key[0], 0x30);
        // The production root provisions CT log keys — SCT verification
        // is mandatory for Fulcio-issued certs.
        assert!(!root.ctfe_keys.is_empty());
    }

    #[test]
    fn embedded_staging_root_loads() {
        let root = trust_root_from_embedded_staging().expect("staging root");
        assert!(!root.fulcio_root_der.is_empty());
        assert!(!root.rekor_public_key.is_empty());
    }

    #[test]
    fn fulcio_root_is_der_certificate() {
        let root = trust_root_from_embedded().expect("root");
        // DER certificate starts with SEQUENCE tag (0x30).
        assert_eq!(root.fulcio_root_der[0], 0x30);
    }

    #[test]
    fn rekor_log_id_is_hex_sha256() {
        let root = trust_root_from_embedded().expect("root");
        // Log ID must be valid hex.
        assert!(
            root.rekor_log_id.chars().all(|c| c.is_ascii_hexdigit()),
            "log ID contains non-hex chars: {}",
            root.rekor_log_id
        );
        assert_eq!(root.rekor_log_id.len(), 64, "SHA-256 hex = 64 chars");
    }

    #[test]
    fn embedded_trust_root_retains_multiple_fulcio_roots_for_active_intermediate() {
        use der::Decode as _;
        let root = trust_root_from_embedded().expect("embedded root");
        assert!(
            root.fulcio_roots_der.len() >= 2,
            "expected retired and active Fulcio roots, got {}",
            root.fulcio_roots_der.len()
        );
        let active_inter = root
            .fulcio_intermediates_der
            .first()
            .expect("active Fulcio intermediate");
        let inter_cert =
            x509_cert::certificate::Certificate::from_der(active_inter).expect("inter");
        let matched = root.fulcio_roots_der.iter().any(|r| {
            x509_cert::certificate::Certificate::from_der(r)
                .map(|rc| rc.tbs_certificate.subject == inter_cert.tbs_certificate.issuer)
                .unwrap_or(false)
        });
        assert!(
            matched,
            "embedded intermediate must chain to a retained root"
        );
        assert!(
            root.fulcio_authorities
                .iter()
                .any(|a| a.valid_until.is_some()),
            "retired Fulcio authority must preserve validFor.end"
        );
    }
}
