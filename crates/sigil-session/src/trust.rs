//! Separately provisioned trust material for offline verification.
//!
//! A verifier looks the receipt's `key_id` up in a [`TrustSnapshot`] and
//! verifies with the key found there. A key carried by the receipt itself is
//! never used. Snapshots are versioned, expiring, and wrapped in a DSSE-style
//! [`SignedTrustSnapshot`] verified against a k-of-n [`TrustRootPolicy`], with
//! a monotonic [`HighWaterMarkStore`] preventing rollback.

mod envelope;
mod hwm;
mod spki;
mod types;

pub(crate) use envelope::dsse_pae;
pub use hwm::{FileHighWaterMarkStore, HighWaterMarkStore, MonotonicWitness, SnapshotCommitment};
#[cfg(feature = "aws-lc-p384")]
pub use spki::spki_key_id_for_aws_lc_signer;
pub use spki::{
    spki_key_id, spki_key_id_for_ml_dsa65_signer, spki_key_id_for_ml_dsa87_signer,
    spki_key_id_for_public_key_pem, spki_key_id_for_signer,
};
pub use types::{
    Freshness, KeyValidity, RevocationStatus, RootTrustKey, SignedTrustSnapshot, SnapshotSignature,
    TRUST_SNAPSHOT_PAYLOAD_TYPE, TrustError, TrustRootPolicy, TrustSnapshot, TrustedKey,
};
