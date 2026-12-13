//! Session receipts for SIGIL.
//!
//! A session receipt records what one inference attempt produced: the
//! session, turn and attempt, the retained artifact bytes (by digest), the
//! effective model input (by digest), the model and runtime identity, and how
//! the attempt ended. SIGIL signs and verifies these receipts. It does not own
//! sessions and does not authorise tool actions.
//!
//! Session receipts sign in their own domain (`sigil-session-receipt-v1`),
//! separate from representation receipts (`sigil-receipt-v2`), so a signature
//! made for one kind can never verify as the other. The signed bytes are the
//! domain label, a newline, and the RFC 8785 (JCS) encoding of the body. A
//! representation-admission receipt is linked by digest, never reused as a
//! session outcome.
//!
//! Verification is offline: the verifier takes a separately provisioned
//! [`TrustSnapshot`] and never trusts a key carried by the receipt.

mod jcs;
mod receipt;
mod sign;
mod trust;
mod validate;
mod verify;

pub use jcs::{CanonicalError, canonicalize};
pub use receipt::{
    ArtifactRole, AttemptOutcome, DIGEST_ALGORITHM, EvidenceBasis, ParentKind, ParentRef,
    SESSION_RECEIPT_VERSION, SESSION_SIGNING_DOMAIN, SessionReceiptBody, SignedSessionReceipt,
    TerminalStatus,
};
pub use sign::{issue_session_receipt, signing_message};
pub use trust::{Freshness, RevocationStatus, TrustError, TrustSnapshot, TrustedKey};
pub use validate::{MAX_ID_LEN, MAX_IDENTITY_LEN, SessionReceiptError, validate_outcome};
pub use verify::{
    Disposition, ExpectedBinding, Rejection, VerificationReport, trust_disposition,
    verify_session_receipt,
};
