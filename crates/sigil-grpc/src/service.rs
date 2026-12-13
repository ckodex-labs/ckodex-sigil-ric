//! tonic service: decode, offload CPU-bound signing/verification, cache
//! idempotent attempt receipts, record allowlisted telemetry, and encode responses.

use crate::authz::{
    AuthzError, PeerAuthzPolicy, PeerIdentity, RpcOperation, peer_identity_from_request,
};
use crate::convert::{expected_from_request, outcome_from_request, response_from_report};
use crate::idempotency::{
    IdempotencyCache, IdempotencyKey, authz_error_kind, check_caller_identity,
    compute_request_digest, lookup_locked, status_for, store_locked, trust_error_kind,
};
use crate::proto::session_evidence_service_server::SessionEvidenceService;
use crate::proto::{
    IssueSessionReceiptRequest, IssueSessionReceiptResponse, VerifySessionReceiptRequest,
    VerifySessionReceiptResponse,
};
use crate::telemetry::{MetricsSnapshot, RpcErrorMetrics, TelemetryRecorder, status_code_name};
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner};
use sigil_session::{
    AttemptOutcome, ExpectedBinding, Freshness, HighWaterMarkStore, KeyValidity, RevocationStatus,
    SignedSessionReceipt, SignedTrustSnapshot, TrustError, TrustRootPolicy, TrustSnapshot,
    VerificationReport, issue_session_receipt, spki_key_id_for_signer, validate_outcome,
    verify_session_receipt,
};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Semaphore, watch};
use tonic::{Request, Response, Status};

/// Default bounded capacity for the in-memory idempotency cache.
pub const DEFAULT_IDEMPOTENCY_CAPACITY: usize = 4096;

/// Seconds since the Unix epoch, as a function so tests can fix time.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

struct RpcFailure(&'static str, bool, Status);

impl RpcFailure {
    fn authz(kind: &'static str, msg: impl Into<String>) -> Self {
        Self(kind, true, Status::permission_denied(msg.into()))
    }
    fn err(kind: &'static str, status: Status) -> Self {
        Self(kind, false, status)
    }
    fn from_pair((kind, status): (&'static str, Status)) -> Self {
        Self(kind, false, status)
    }
}

/// The session evidence endpoint: one signer, a hot-reloadable trust
/// snapshot, optional mTLS peer authorization policy, bounded CPU worker
/// permits, bounded attempt idempotency state, and allowlisted telemetry.
#[derive(Clone)]
pub struct SessionEvidence {
    signer: Arc<dyn ReceiptSigner>,
    spki_key_id: String,
    trust: Arc<RwLock<Arc<TrustSnapshot>>>,
    reload_tx: watch::Sender<u64>,
    authz: Option<Arc<PeerAuthzPolicy>>,
    clock: Clock,
    cpu_permits: Arc<Semaphore>,
    idempotency: Arc<Mutex<IdempotencyCache>>,
    telemetry: Arc<TelemetryRecorder>,
}

impl SessionEvidence {
    /// Build the endpoint with the system clock, core-sized CPU semaphore,
    /// bounded idempotency cache, and disabled telemetry.
    #[must_use]
    pub fn new(
        signer: Arc<dyn ReceiptSigner>,
        spki_key_id: String,
        trust: Arc<TrustSnapshot>,
    ) -> Self {
        let clock: Clock = Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |d| d.as_secs())
        });
        let permits = std::thread::available_parallelism().map_or(4, NonZeroUsize::get);
        let (reload_tx, _) = watch::channel(0);
        Self {
            signer,
            spki_key_id,
            trust: Arc::new(RwLock::new(trust)),
            reload_tx,
            authz: None,
            clock,
            cpu_permits: Arc::new(Semaphore::new(permits)),
            idempotency: Arc::new(Mutex::new(IdempotencyCache::new(
                DEFAULT_IDEMPOTENCY_CAPACITY,
            ))),
            telemetry: Arc::new(TelemetryRecorder::disabled()),
        }
    }

    /// Build from an [`EcdsaP384Signer`], deriving its `spki_key_id` automatically.
    ///
    /// # Errors
    /// Returns [`TrustError`] if SPKI derivation fails.
    pub fn from_p384(
        signer: Arc<EcdsaP384Signer>,
        trust: Arc<TrustSnapshot>,
    ) -> Result<Self, TrustError> {
        let spki_key_id = spki_key_id_for_signer(&signer)?;
        Ok(Self::new(signer, spki_key_id, trust))
    }

    /// Replace the clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }
    /// Override idempotency cache capacity.
    #[must_use]
    pub fn with_idempotency_capacity(mut self, capacity: usize) -> Self {
        self.idempotency = Arc::new(Mutex::new(IdempotencyCache::new(capacity)));
        self
    }
    /// Override CPU semaphore permits.
    #[must_use]
    pub fn with_cpu_permits(mut self, permits: usize) -> Self {
        self.cpu_permits = Arc::new(Semaphore::new(permits.max(1)));
        self
    }
    /// Attach mTLS peer authorization policy.
    #[must_use]
    pub fn with_authz_policy(mut self, policy: PeerAuthzPolicy) -> Self {
        self.authz = Some(Arc::new(policy));
        self
    }
    /// Attach allowlisted telemetry recorder.
    #[must_use]
    pub fn with_telemetry(mut self, telemetry: Arc<TelemetryRecorder>) -> Self {
        self.telemetry = telemetry;
        self
    }
    /// Active telemetry recorder.
    #[must_use]
    pub fn telemetry(&self) -> &Arc<TelemetryRecorder> {
        &self.telemetry
    }
    /// Snapshot metrics if enabled.
    #[must_use]
    pub fn metrics_snapshot(&self) -> Option<MetricsSnapshot> {
        self.telemetry.metrics_snapshot()
    }
    /// Render Prometheus text if enabled.
    #[must_use]
    pub fn render_prometheus(&self) -> Option<String> {
        self.telemetry.render_prometheus()
    }
    /// Whether mTLS peer authorization is active.
    #[must_use]
    pub fn mtls_enabled(&self) -> bool {
        self.authz.is_some()
    }
    /// Snapshot currently active for verification and health evaluation.
    #[must_use]
    pub fn trust_snapshot(&self) -> Arc<TrustSnapshot> {
        self.trust
            .read()
            .map_or_else(|p| Arc::clone(&p.into_inner()), |g| Arc::clone(&g))
    }

    pub(crate) fn subscribe_trust_reload(&self) -> watch::Receiver<u64> {
        self.reload_tx.subscribe()
    }

    /// Hot-reload a signed [`TrustSnapshot`] atomically after verifying k-of-n
    /// DSSE signatures, expiry, and `hwm` monotonicity.
    ///
    /// # Errors
    /// Returns [`TrustError`] if verification fails, expired, or rolled back.
    pub fn reload_trust_snapshot(
        &self,
        signed: &SignedTrustSnapshot,
        root_policy: &TrustRootPolicy,
        hwm: &mut dyn HighWaterMarkStore,
        now_unix: u64,
    ) -> Result<u64, TrustError> {
        let started = Instant::now();
        let res = (|| {
            let candidate = signed.verify(root_policy)?;
            if candidate.freshness(now_unix) == Freshness::Expired {
                return Err(TrustError::SnapshotExpired {
                    snapshot_id: candidate.snapshot_id,
                    expires_unix: candidate.expires_unix,
                    now_unix,
                });
            }
            hwm.check_and_advance(candidate.version)?;
            let version = candidate.version;
            let mut guard = self
                .trust
                .write()
                .map_err(|_| TrustError::Encoding("trust snapshot lock poisoned".into()))?;
            *guard = Arc::new(candidate);
            drop(guard);
            self.reload_tx
                .send_modify(|seq| *seq = seq.saturating_add(1));
            Ok(version)
        })();
        self.telemetry.record_trust_reload(
            now_unix,
            elapsed_us(started),
            &self.signer.key_id(),
            res.as_ref().copied().map_err(trust_error_kind),
        );
        res
    }

    /// Current Unix seconds from the configured clock.
    #[must_use]
    pub fn now_unix(&self) -> u64 {
        (self.clock)()
    }

    /// True only when the trust snapshot is current and the active signing key
    /// is present, `Good`, and within its validity window at `now_unix`.
    #[must_use]
    pub fn is_healthy_at(&self, now_unix: u64) -> bool {
        let trust = self.trust_snapshot();
        trust.freshness(now_unix) == Freshness::Current
            && trust.key(&self.signer.key_id()).is_some_and(|key| {
                key.revocation == RevocationStatus::Good
                    && key.validity_at(now_unix) == KeyValidity::Valid
            })
    }

    /// Earliest future Unix timestamp at which trust health transitions to
    /// unhealthy, or `None` if already unhealthy.
    #[must_use]
    pub fn next_unhealthy_unix(&self) -> Option<u64> {
        let trust = self.trust_snapshot();
        let key = trust.key(&self.signer.key_id())?;
        let stale_at = trust
            .issued_at_unix
            .saturating_add(trust.max_age_secs)
            .saturating_add(1);
        let mut earliest = stale_at.min(trust.expires_unix.saturating_add(1));
        if let Some(until) = key.valid_until_unix {
            earliest = earliest.min(until.saturating_add(1));
        }
        Some(earliest)
    }
}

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

    fn authorize_peer(
        &self,
        peer_result: Result<Option<PeerIdentity>, AuthzError>,
        op: RpcOperation,
        tenant_id: Option<&str>,
    ) -> Result<Option<PeerIdentity>, RpcFailure> {
        let peer =
            peer_result.map_err(|e| RpcFailure::authz(authz_error_kind(&e), e.to_string()))?;
        match (&self.authz, &peer) {
            (Some(policy), Some(id)) => policy
                .authorize(id, op, tenant_id)
                .map_err(|e| RpcFailure::authz(authz_error_kind(&e), e.to_string()))
                .map(|_| ())?,
            (Some(_), None) => {
                return Err(RpcFailure::authz(
                    "missing_client_cert",
                    "client certificate required for mTLS authorization",
                ));
            }
            (None, Some(_)) => {
                return Err(RpcFailure::authz(
                    "mtls_not_configured",
                    "peer authorization policy is not configured for mTLS",
                ));
            }
            (None, None) => {}
        }
        Ok(peer)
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

fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}
