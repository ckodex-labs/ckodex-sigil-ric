//! tonic service: decode, offload CPU-bound signing/verification, cache
//! idempotent attempt receipts, and encode responses.

use crate::convert::{expected_from_request, outcome_from_request, response_from_report};
use crate::proto::session_evidence_service_server::SessionEvidenceService;
use crate::proto::{
    IssueSessionReceiptRequest, IssueSessionReceiptResponse, VerifySessionReceiptRequest,
    VerifySessionReceiptResponse,
};
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner, sha384_hex};
use sigil_session::{
    AttemptOutcome, Freshness, KeyValidity, MAX_IDENTITY_LEN, RevocationStatus,
    SessionReceiptError, SignedSessionReceipt, TrustError, TrustSnapshot, canonicalize,
    issue_session_receipt, spki_key_id_for_signer, validate_outcome, verify_session_receipt,
};
use std::collections::{HashMap, VecDeque};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tonic::{Request, Response, Status};

/// Default bounded capacity for the in-memory idempotency cache.
pub const DEFAULT_IDEMPOTENCY_CAPACITY: usize = 4096;

/// Seconds since the Unix epoch, as a function so tests can fix time.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

type IdempotencyKey = (String, String, String, String);

#[derive(Clone)]
struct CachedReceipt {
    request_digest: String,
    response: IssueSessionReceiptResponse,
}

struct IdempotencyCache {
    capacity: usize,
    order: VecDeque<IdempotencyKey>,
    entries: HashMap<IdempotencyKey, CachedReceipt>,
}

impl IdempotencyCache {
    fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity.min(256)),
            entries: HashMap::with_capacity(capacity.min(256)),
        }
    }

    fn lookup(
        &self,
        key: &IdempotencyKey,
        digest: &str,
    ) -> Result<Option<IssueSessionReceiptResponse>, Status> {
        let Some(entry) = self.entries.get(key) else {
            return Ok(None);
        };
        if entry.request_digest == digest {
            Ok(Some(entry.response.clone()))
        } else {
            Err(Status::already_exists("ATTEMPT_ALREADY_RECEIPTED"))
        }
    }

    fn insert_or_check(
        &mut self,
        key: IdempotencyKey,
        digest: String,
        response: IssueSessionReceiptResponse,
    ) -> Result<IssueSessionReceiptResponse, Status> {
        if let Some(existing) = self.entries.get(&key) {
            return if existing.request_digest == digest {
                Ok(existing.response.clone())
            } else {
                Err(Status::already_exists("ATTEMPT_ALREADY_RECEIPTED"))
            };
        }
        if self.capacity == 0 {
            return Ok(response);
        }
        while self.entries.len() >= self.capacity {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(key.clone());
        self.entries.insert(
            key,
            CachedReceipt {
                request_digest: digest,
                response: response.clone(),
            },
        );
        Ok(response)
    }
}

/// The session evidence endpoint: one signer, one provisioned trust snapshot,
/// bounded CPU worker permits, and bounded attempt idempotency state.
#[derive(Clone)]
pub struct SessionEvidence {
    signer: Arc<dyn ReceiptSigner>,
    spki_key_id: String,
    trust: Arc<TrustSnapshot>,
    clock: Clock,
    cpu_permits: Arc<Semaphore>,
    idempotency: Arc<Mutex<IdempotencyCache>>,
}

impl SessionEvidence {
    /// Build the endpoint with the system clock, core-sized CPU semaphore, and
    /// bounded idempotency cache.
    #[must_use]
    pub fn new(
        signer: Arc<dyn ReceiptSigner>,
        spki_key_id: String,
        trust: Arc<TrustSnapshot>,
    ) -> Self {
        let clock: Clock = Arc::new(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_or(0, |elapsed| elapsed.as_secs())
        });
        let permits = std::thread::available_parallelism().map_or(4, NonZeroUsize::get);
        Self {
            signer,
            spki_key_id,
            trust,
            clock,
            cpu_permits: Arc::new(Semaphore::new(permits)),
            idempotency: Arc::new(Mutex::new(IdempotencyCache::new(
                DEFAULT_IDEMPOTENCY_CAPACITY,
            ))),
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

    /// Replace the clock (tests and historical evaluation).
    #[must_use]
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// Override the idempotency cache capacity (useful for testing eviction).
    #[must_use]
    pub fn with_idempotency_capacity(mut self, capacity: usize) -> Self {
        self.idempotency = Arc::new(Mutex::new(IdempotencyCache::new(capacity)));
        self
    }

    /// Override the CPU offload semaphore permit count.
    #[must_use]
    pub fn with_cpu_permits(mut self, permits: usize) -> Self {
        self.cpu_permits = Arc::new(Semaphore::new(permits.max(1)));
        self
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
        if self.trust.freshness(now_unix) != Freshness::Current {
            return false;
        }
        let key_id = self.signer.key_id();
        self.trust.key(&key_id).is_some_and(|key| {
            key.revocation == RevocationStatus::Good
                && key.validity_at(now_unix) == KeyValidity::Valid
        })
    }

    /// Earliest future Unix timestamp at which trust health transitions to
    /// unhealthy, or `None` if already unhealthy.
    #[must_use]
    pub fn next_unhealthy_unix(&self) -> Option<u64> {
        let key_id = self.signer.key_id();
        let key = self.trust.key(&key_id)?;
        let stale_at = self
            .trust
            .issued_at_unix
            .saturating_add(self.trust.max_age_secs)
            .saturating_add(1);
        let expired_at = self.trust.expires_unix.saturating_add(1);
        let mut earliest = stale_at.min(expired_at);
        if let Some(until) = key.valid_until_unix {
            earliest = earliest.min(until.saturating_add(1));
        }
        Some(earliest)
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

fn check_caller_identity(caller: Option<&str>) -> Result<(), Status> {
    if let Some(value) = caller
        && (value.is_empty()
            || value.len() > MAX_IDENTITY_LEN
            || !value.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err(Status::invalid_argument(
            "caller_identity: printable ASCII without spaces (1..=256 bytes)",
        ));
    }
    Ok(())
}

fn compute_request_digest(
    outcome: &AttemptOutcome,
    artifact: &[u8],
    caller_identity: Option<&str>,
) -> Result<String, Status> {
    let payload = serde_json::json!({
        "outcome": outcome,
        "artifact_digest": sha384_hex(artifact),
        "caller_identity": caller_identity,
    });
    let canonical = canonicalize(&payload).map_err(|_| Status::internal("digest failed"))?;
    Ok(sha384_hex(&canonical))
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
        validate_outcome(&outcome).map_err(|e| status_for(&e))?;
        check_caller_identity(request.caller_identity.as_deref())?;
        let key: IdempotencyKey = (
            outcome.tenant_id.clone(),
            outcome.session_id.clone(),
            outcome.turn_id.clone(),
            outcome.attempt_id.clone(),
        );
        let digest = compute_request_digest(
            &outcome,
            &request.artifact,
            request.caller_identity.as_deref(),
        )?;
        if let Some(cached) = self.lookup_idempotent(&key, &digest)? {
            return Ok(Response::new(cached));
        }
        let response = self.sign_offloaded(outcome, request).await?;
        let final_response = self.store_idempotent(key, digest, response)?;
        Ok(Response::new(final_response))
    }

    async fn verify_session_receipt(
        &self,
        request: Request<VerifySessionReceiptRequest>,
    ) -> Result<Response<VerifySessionReceiptResponse>, Status> {
        let request = request.into_inner();
        let receipt = SignedSessionReceipt::from_json(&request.receipt_json)
            .map_err(|_| Status::invalid_argument("receipt_json is not a session receipt"))?;
        let expected = expected_from_request(&request);
        let permit = Arc::clone(&self.cpu_permits)
            .acquire_owned()
            .await
            .map_err(|_| Status::unavailable("verification worker pool closed"))?;
        let trust = Arc::clone(&self.trust);
        let now = (self.clock)();
        let report = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            verify_session_receipt(&receipt, &request.artifact, &expected, &trust, now)
        })
        .await
        .map_err(|_| Status::internal("verification task failed"))?;
        Ok(Response::new(response_from_report(&report)))
    }
}

impl SessionEvidence {
    fn lookup_idempotent(
        &self,
        key: &IdempotencyKey,
        digest: &str,
    ) -> Result<Option<IssueSessionReceiptResponse>, Status> {
        let guard = self
            .idempotency
            .lock()
            .map_err(|_| Status::internal("idempotency cache poisoned"))?;
        guard.lookup(key, digest)
    }

    fn store_idempotent(
        &self,
        key: IdempotencyKey,
        digest: String,
        response: IssueSessionReceiptResponse,
    ) -> Result<IssueSessionReceiptResponse, Status> {
        let mut guard = self
            .idempotency
            .lock()
            .map_err(|_| Status::internal("idempotency cache poisoned"))?;
        guard.insert_or_check(key, digest, response)
    }

    async fn sign_offloaded(
        &self,
        outcome: AttemptOutcome,
        request: IssueSessionReceiptRequest,
    ) -> Result<IssueSessionReceiptResponse, Status> {
        let permit = Arc::clone(&self.cpu_permits)
            .acquire_owned()
            .await
            .map_err(|_| Status::unavailable("signing worker pool closed"))?;
        let signer = Arc::clone(&self.signer);
        let spki_key_id = self.spki_key_id.clone();
        let issued_at = (self.clock)();
        let caller_identity = request.caller_identity;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let receipt = issue_session_receipt(
                outcome,
                &request.artifact,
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
        .map_err(|_| Status::internal("signing task failed"))?
    }
}
