mod chain;
mod ecdsa;
mod fetch;
mod rekor;
mod sct;
mod types;
mod verify;

pub(crate) use ecdsa::verify_ecdsa_spki_or_sec1;
pub use fetch::fetch_trust_bundle;
pub use types::{FulcioAuthority, InclusionProof, RekorEntry, TrustError, TrustRoot};
pub use verify::{
    verify_bundle_with_trust, verify_bundle_with_trust_and_issuer, verify_upstream_bundle,
    verify_upstream_bundle_with_issuer,
};

#[cfg(test)]
pub(crate) mod e2e_fixture;
#[cfg(test)]
mod e2e_p384_tests;
#[cfg(test)]
pub(crate) mod e2e_tests;
#[cfg(test)]
mod interop_tests;
#[cfg(test)]
mod rekor_tests;
#[cfg(test)]
mod tests;
