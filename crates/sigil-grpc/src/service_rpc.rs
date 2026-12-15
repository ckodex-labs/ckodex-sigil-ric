//! `SessionEvidenceService` RPC handlers and offloaded CPU signing/verification.

use crate::authz::{RpcOperation, peer_identity_from_request};
use crate::convert::{expected_from_request, outcome_from_request, response_from_report};
use crate::idempotency::{
    IdempotencyKey, authz_error_kind, check_caller_identity, compute_request_digest, lookup_locked,
    status_for, store_locked,
};
use crate::proto::session_evidence_service_server::SessionEvidenceService;
use crate::proto::{
    IssueSessionReceiptRequest, IssueSessionReceiptResponse, VerifySessionReceiptRequest,
    VerifySessionReceiptResponse,
};
use crate::service::{RpcFailure, SessionEvidence, elapsed_us};
use crate::telemetry::{RpcErrorMetrics, status_code_name};
use sigil_session::{
    AttemptOutcome, ExpectedBinding, SignedSessionReceipt, TrustSnapshot, VerificationReport,
    issue_session_receipt, validate_outcome, verify_session_receipt,
};
use std::sync::Arc;
use std::time::Instant;
use tonic::{Request, Response, Status};

#[tonic::async_trait]
impl SessionEvidenceService for SessionEvidence {
    async fn issue_session_receipt(
        &self,
        request: Request<IssueSessionReceiptRequest>,
    ) -> Result<Response<IssueSessionReceiptResponse>, Status> {
        let started = Instant::now();
        match self.issue_inner(request).await {
            Ok((response, hit)) => {
                self.telemetry.record_issue_ok(
                    self.now_unix(),
                    elapsed_us(started),
                    &self.signer.key_id(),
                    hit,
                    self.mtls_enabled(),
                );
                Ok(Response::new(response))
            }
            Err(err) => Err(self.record_failure("issue_session_receipt", true, started, err)),
        }
    }

    async fn verify_session_receipt(
        &self,
        request: Request<VerifySessionReceiptRequest>,
    ) -> Result<Response<VerifySessionReceiptResponse>, Status> {
        let started = Instant::now();
        match self.verify_inner(request).await {
            Ok((response, report, trust)) => {
                self.telemetry.record_verify_report(
                    self.now_unix(),
                    elapsed_us(started),
                    &report,
                    &trust,
                    self.mtls_enabled(),
                );
                Ok(Response::new(response))
            }
            Err(err) => Err(self.record_failure("verify_session_receipt", false, started, err)),
        }
    }
}

impl SessionEvidence {
    fn record_failure(
        &self,
        rpc: &'static str,
        is_issue: bool,
        started: Instant,
        err: RpcFailure,
    ) -> Status {
        self.telemetry.record_rpc_error(&RpcErrorMetrics {
            ts_unix: self.now_unix(),
            rpc,
            is_issue,
            latency_us: elapsed_us(started),
            status_code: status_code_name(err.2.code()),
            error_kind: err.0,
            authz_denied: err.1,
            mtls_enabled: self.mtls_enabled(),
        });
        err.2
    }

    async fn issue_inner(
        &self,
        request: Request<IssueSessionReceiptRequest>,
    ) -> Result<(IssueSessionReceiptResponse, bool), RpcFailure> {
        let peer = self.authorize_peer(
            peer_identity_from_request(&request),
            RpcOperation::Issue,
            None,
        )?;
        let req = request.into_inner();
        let outcome = outcome_from_request(&req).map_err(|e| {
            RpcFailure::err("invalid_mapping", Status::invalid_argument(e.to_string()))
        })?;
        let caller = if let Some(id) = peer.as_ref() {
            self.authorize_peer(
                Ok(Some(id.clone())),
                RpcOperation::Issue,
                Some(&outcome.tenant_id),
            )?;
            Some(id.caller_identity())
        } else {
            check_caller_identity(req.caller_identity.as_deref()).map_err(RpcFailure::from_pair)?;
            req.caller_identity
        };
        validate_outcome(&outcome)
            .map_err(|e| RpcFailure::err("validation_failed", status_for(&e)))?;
        self.ensure_healthy()?;
        let key: IdempotencyKey = (
            outcome.tenant_id.clone(),
            outcome.session_id.clone(),
            outcome.turn_id.clone(),
            outcome.attempt_id.clone(),
        );
        let digest = compute_request_digest(&outcome, &req.artifact, caller.as_deref())
            .map_err(|s| RpcFailure::err("internal", s))?;
        if let Some(cached) =
            lookup_locked(&self.idempotency, &key, &digest).map_err(RpcFailure::from_pair)?
        {
            return Ok((cached, true));
        }
        let response = self.sign_offloaded(outcome, req.artifact, caller).await?;
        let final_response = store_locked(&self.idempotency, key, digest, response)
            .map_err(RpcFailure::from_pair)?;
        Ok((final_response, false))
    }

    fn ensure_healthy(&self) -> Result<(), RpcFailure> {
        if self.is_healthy_at(self.now_unix()) {
            Ok(())
        } else {
            Err(RpcFailure::err(
                "signer_unhealthy",
                Status::failed_precondition(
                    "signing key is not active or trust snapshot is not current",
                ),
            ))
        }
    }

    async fn verify_inner(
        &self,
        request: Request<VerifySessionReceiptRequest>,
    ) -> Result<
        (
            VerifySessionReceiptResponse,
            VerificationReport,
            Arc<TrustSnapshot>,
        ),
        RpcFailure,
    > {
        let expected_tenant = request.get_ref().expected_tenant_id.as_deref();
        let peer = self.authorize_peer(
            peer_identity_from_request(&request),
            RpcOperation::Verify,
            expected_tenant,
        )?;
        let req = request.into_inner();
        let receipt = SignedSessionReceipt::from_json(&req.receipt_json).map_err(|_| {
            RpcFailure::err(
                "invalid_receipt_json",
                Status::invalid_argument("receipt_json is not a session receipt"),
            )
        })?;
        if let (Some(policy), Some(id)) = (&self.authz, peer.as_ref()) {
            policy
                .authorize(
                    id,
                    RpcOperation::Verify,
                    Some(&receipt.body.attempt.tenant_id),
                )
                .map_err(|e| RpcFailure::authz(authz_error_kind(&e), e.to_string()))?;
        }
        let expected = expected_from_request(&req);
        let trust = self.trust_snapshot();
        let report = self
            .verify_offloaded(receipt, req.artifact, expected, Arc::clone(&trust))
            .await?;
        Ok((response_from_report(&report), report, trust))
    }

    async fn acquire_cpu_permit(&self) -> Result<tokio::sync::OwnedSemaphorePermit, RpcFailure> {
        Arc::clone(&self.cpu_permits)
            .acquire_owned()
            .await
            .map_err(|_| RpcFailure::err("pool_closed", Status::unavailable("worker pool closed")))
    }

    async fn verify_offloaded(
        &self,
        receipt: SignedSessionReceipt,
        artifact: Vec<u8>,
        expected: ExpectedBinding,
        trust: Arc<TrustSnapshot>,
    ) -> Result<VerificationReport, RpcFailure> {
        let permit = self.acquire_cpu_permit().await?;
        let now = (self.clock)();
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_session_receipt(&receipt, &artifact, &expected, &trust, now)
        })
        .await
        .map_err(|_| RpcFailure::err("task_failed", Status::internal("verification task failed")))
    }

    async fn sign_offloaded(
        &self,
        outcome: AttemptOutcome,
        artifact: Vec<u8>,
        caller_identity: Option<String>,
    ) -> Result<IssueSessionReceiptResponse, RpcFailure> {
        let permit = self.acquire_cpu_permit().await?;
        let (signer, spki_key_id, issued_at) = (
            Arc::clone(&self.signer),
            self.spki_key_id.clone(),
            (self.clock)(),
        );
        let res = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let receipt = issue_session_receipt(
                outcome,
                &artifact,
                issued_at,
                signer.as_ref(),
                &spki_key_id,
                caller_identity,
            )
            .map_err(|e| status_for(&e))?;
            Ok(IssueSessionReceiptResponse {
                receipt_digest: receipt.digest().map_err(|e| status_for(&e))?,
                receipt_json: receipt.to_json().map_err(|e| status_for(&e))?,
                artifact_digest: receipt.body.artifact_digest,
            })
        })
        .await
        .map_err(|_| RpcFailure::err("task_failed", Status::internal("signing task failed")))?;
        res.map_err(|s| RpcFailure::err("signing_failed", s))
    }
}
