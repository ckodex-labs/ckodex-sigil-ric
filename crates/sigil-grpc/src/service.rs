//! tonic service: decode, call `sigil-session`, encode.

use crate::convert::{expected_from_request, outcome_from_request, response_from_report};
use crate::proto::session_evidence_service_server::SessionEvidenceService;
use crate::proto::{
    IssueSessionReceiptRequest, IssueSessionReceiptResponse, VerifySessionReceiptRequest,
    VerifySessionReceiptResponse,
};
use sigil_core::signing::ReceiptSigner;
use sigil_session::{
    SessionReceiptError, SignedSessionReceipt, TrustSnapshot, issue_session_receipt,
    verify_session_receipt,
};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tonic::{Request, Response, Status};

/// Seconds since the Unix epoch, as a function so tests can fix time.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

/// The session evidence endpoint: one signer, one provisioned trust snapshot.
#[derive(Clone)]
pub struct SessionEvidence {
    signer: Arc<dyn ReceiptSigner>,
    trust: Arc<TrustSnapshot>,
    clock: Clock,
}

impl SessionEvidence {
    /// Build the endpoint with the system clock.
    #[must_use]
    pub fn new(signer: Arc<dyn ReceiptSigner>, trust: Arc<TrustSnapshot>) -> Self {
        let clock: Clock = Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs())
        });
        Self {
            signer,
            trust,
            clock,
        }
    }

    /// Replace the clock (tests and historical evaluation).
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }
}

fn status_for(error: &SessionReceiptError) -> Status {
    match error {
        SessionReceiptError::UnsupportedEvidenceBasis(_) => {
            Status::failed_precondition(error.to_string())
        }
        SessionReceiptError::InvalidField { .. }
        | SessionReceiptError::MissingEvidenceBasis
        | SessionReceiptError::Lineage(_) => Status::invalid_argument(error.to_string()),
        SessionReceiptError::Canonical(_) | SessionReceiptError::Encoding => {
            Status::internal("receipt encoding failed")
        }
    }
}

#[tonic::async_trait]
impl SessionEvidenceService for SessionEvidence {
    async fn issue_session_receipt(
        &self,
        request: Request<IssueSessionReceiptRequest>,
    ) -> Result<Response<IssueSessionReceiptResponse>, Status> {
        let request = request.into_inner();
        let outcome =
            outcome_from_request(&request).map_err(|e| Status::invalid_argument(e.to_string()))?;
        let receipt = issue_session_receipt(
            outcome,
            &request.artifact,
            (self.clock)(),
            self.signer.as_ref(),
        )
        .map_err(|e| status_for(&e))?;
        Ok(Response::new(IssueSessionReceiptResponse {
            receipt_digest: receipt.digest().map_err(|e| status_for(&e))?,
            receipt_json: receipt.to_json().map_err(|e| status_for(&e))?,
            artifact_digest: receipt.body.artifact_digest,
        }))
    }

    async fn verify_session_receipt(
        &self,
        request: Request<VerifySessionReceiptRequest>,
    ) -> Result<Response<VerifySessionReceiptResponse>, Status> {
        let request = request.into_inner();
        let receipt = SignedSessionReceipt::from_json(&request.receipt_json)
            .map_err(|_| Status::invalid_argument("receipt_json is not a session receipt"))?;
        let report = verify_session_receipt(
            &receipt,
            &request.artifact,
            &expected_from_request(&request),
            &self.trust,
            (self.clock)(),
        );
        Ok(Response::new(response_from_report(&report)))
    }
}
