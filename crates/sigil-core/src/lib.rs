#![forbid(unsafe_code)]

pub mod attestation;
pub mod delegation;
pub mod emit;
pub mod engine;
pub mod error;
pub mod evidence;
mod framework_map;
pub mod intake;
pub mod lfdd;
pub mod merge;
pub mod parallel;
pub mod perplexity;
pub mod policy;
pub mod receipt;
pub mod retrieval;
pub mod scan;
pub mod signing;
pub mod sink;
mod sink_async;
mod sink_chain;
pub mod taint;
pub mod terminal;
pub use sigil_tokenizer as tokenizer_ffi;
pub mod types;
pub mod vocab;

pub use attestation::{DsseEnvelope, attest_receipt, attest_representation, verify_attestation};
pub use delegation::{
    AgentEnvelope, AuthorityCeiling, Capability, CapabilityLease, DelegationError,
    DelegationRequest, RevocationRegistry, RootLeaseParams, canonical_digest_for_payload,
    create_root_lease, delegate, is_attenuated, payload_matches_receipt, validate_chain,
    validate_chain_with_keys, validate_envelope, validate_envelope_in_chain, validate_lease,
};
pub use engine::Sigil;
pub use error::{Result, SigilError};
pub use parallel::TokenizerActor;
pub use policy::Policy;
pub use receipt::{ConsumedParity, ConsumedView, Delivery, RECEIPT_VERSION, ReceiptVerifyError};
#[cfg(feature = "aws-lc-p384")]
pub use signing::{
    AwsLcP384Signer, verify_receipt_signature_aws_lc,
    verify_receipt_signature_aws_lc_returning_key_id,
};
pub use signing::{
    DEFAULT_AUTHENTICATED_PBKDF2_ITERATIONS, EcdsaP384Signer, MIN_AUTHENTICATED_PBKDF2_ITERATIONS,
    ML_DSA_65_ALGORITHM, ML_DSA_87_ALGORITHM, MlDsa65Signer, MlDsa87Signer, ReceiptSignature,
    ReceiptSigner, SignatureVerifyError, verifying_key_algorithm_inline,
};
pub use sink::{
    AsyncEvidenceConfig, AsyncEvidenceSink, AsyncEvidenceStats, ChainVerificationSummary,
    ChainedEvidenceRecord, ChainedEvidenceSink, DEFAULT_EVIDENCE_MAX_BATCH_SIZE,
    DEFAULT_EVIDENCE_QUEUE_CAPACITY, EvidenceBackpressure, EvidenceSink, JsonlEvidenceSink,
    MAX_EVIDENCE_MAX_BATCH_SIZE, MAX_EVIDENCE_QUEUE_CAPACITY, verify_evidence_chain,
};
pub use types::{
    BoundaryContext, ByteRange, ByteSegment, DlpAction, DlpFinding, DlpKind, EntropyProfile,
    EvidenceBundle, EvidenceFormat, FlagReason, Grapheme, InputAssessment, Provenance,
    RepresentationReceipt, ScanFinding, Severity, SigilOutput, TaintedGrapheme, TextSegment,
    TokenAnnotation, TrustLevel, Verdict,
};
pub use vocab::{SpecialTokenMode, Vocab};
