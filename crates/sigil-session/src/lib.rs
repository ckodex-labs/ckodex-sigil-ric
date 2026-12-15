//! Session receipts for SIGIL (v2).
//!
//! A session receipt records what one inference attempt produced: the
//! session, turn and attempt, the retained artifact bytes (by digest), the
//! effective model input (by digest), the model and runtime identity, and how
//! the attempt ended. SIGIL signs and verifies these receipts. It does not own
//! sessions and does not authorise tool actions.
//!
//! Session receipts sign in their own domain (`sigil-session-receipt-v2`),
//! separate from representation receipts (`sigil-receipt-v2`), so a signature
//! made for one kind can never verify as the other. The signed bytes are the
//! domain label, a newline, and the RFC 8785 (JCS) encoding of the body. A
//! representation-admission receipt is linked by digest, never reused as a
//! session outcome.
//!
//! Verification is offline: the verifier takes a separately provisioned
//! [`TrustSnapshot`] (verified via [`SignedTrustSnapshot`] and
//! [`HighWaterMarkStore`]) and never trusts a key carried by the receipt.

mod dsse;
mod jcs;
mod receipt;
mod sign;
mod trust;
mod validate;
mod verify;

pub use dsse::{
    SESSION_PREDICATE_TYPE_V2, append_dsse_signature, project_session_receipt_to_dsse,
    verify_dsse_session_receipt,
};
pub use jcs::{CanonicalError, canonicalize};
pub use receipt::{
    ArtifactRole, AttemptOutcome, DIGEST_ALGORITHM, EvidenceClaim, EvidenceKind, ParentKind,
    ParentRef, SESSION_RECEIPT_VERSION, SESSION_SIGNING_DOMAIN, SessionReceiptBody,
    SignedSessionReceipt, TerminalStatus, TrustTier,
};
pub use sigil_core::attestation::{DsseEnvelope, DsseSignature};
pub use sign::{issue_session_receipt, signing_message};
#[cfg(feature = "aws-lc-p384")]
pub use trust::spki_key_id_for_aws_lc_signer;
pub use trust::{
    FileHighWaterMarkStore, Freshness, HighWaterMarkStore, KeyValidity, MonotonicWitness,
    RevocationStatus, RootTrustKey, SignedTrustSnapshot, SnapshotCommitment, SnapshotSignature,
    TRUST_SNAPSHOT_PAYLOAD_TYPE, TrustError, TrustRootPolicy, TrustSnapshot, TrustedKey,
    spki_key_id, spki_key_id_for_ml_dsa65_signer, spki_key_id_for_ml_dsa87_signer,
    spki_key_id_for_public_key_pem, spki_key_id_for_signer,
};
pub use validate::{
    MAX_EVIDENCE_CLAIMS, MAX_ID_LEN, MAX_IDENTITY_LEN, SessionReceiptError, validate_body,
    validate_outcome,
};
pub use verify::{
    Disposition, ExpectedBinding, Rejection, RejectionDetail, VerificationReport,
    trust_disposition, verify_session_receipt,
};
