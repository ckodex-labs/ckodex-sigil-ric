//! tonic service: state, builders, trust hot-reload, and health evaluation.
//!
//! The `SessionEvidenceService` RPC handlers live in [`crate::service_rpc`].

use crate::authz::{AuthzError, PeerAuthzPolicy, PeerIdentity, RpcOperation};
use crate::idempotency::{IdempotencyCache, authz_error_kind, trust_error_kind};
use crate::telemetry::{MetricsSnapshot, TelemetryRecorder};
use sigil_core::signing::{EcdsaP384Signer, ReceiptSigner};
use sigil_session::{
    Freshness, HighWaterMarkStore, KeyValidity, RevocationStatus, SignedTrustSnapshot, TrustError,
    TrustRootPolicy, TrustSnapshot, spki_key_id_for_signer,
};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{Semaphore, watch};
use tonic::Status;

/// Default bounded capacity for the in-memory idempotency cache.
pub const DEFAULT_IDEMPOTENCY_CAPACITY: usize = 4096;

/// Seconds since the Unix epoch, as a function so tests can fix time.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub(crate) struct RpcFailure(pub(crate) &'static str, pub(crate) bool, pub(crate) Status);

impl RpcFailure {
    pub(crate) fn authz(kind: &'static str, msg: impl Into<String>) -> Self {
        Self(kind, true, Status::permission_denied(msg.into()))
    }

    pub(crate) fn err(kind: &'static str, status: Status) -> Self {
        Self(kind, false, status)
    }

    pub(crate) fn from_pair((kind, status): (&'static str, Status)) -> Self {
        Self(kind, false, status)
    }
}

/// The session evidence endpoint: one signer, a hot-reloadable trust
/// snapshot, optional mTLS peer authorization policy, bounded CPU worker
/// permits, bounded attempt idempotency state, and allowlisted telemetry.
#[derive(Clone)]
pub struct SessionEvidence {
    pub(crate) signer: Arc<dyn ReceiptSigner>,
    pub(crate) spki_key_id: String,
    pub(crate) trust: Arc<RwLock<Arc<TrustSnapshot>>>,
    pub(crate) reload_tx: watch::Sender<u64>,
    pub(crate) authz: Option<Arc<PeerAuthzPolicy>>,
    pub(crate) clock: Clock,
    pub(crate) cpu_permits: Arc<Semaphore>,
    pub(crate) idempotency: Arc<Mutex<IdempotencyCache>>,
    pub(crate) telemetry: Arc<TelemetryRecorder>,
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
            let commitment = signed.commitment(root_policy, &candidate)?;
            hwm.check_and_advance_committed(&commitment)?;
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

    pub(crate) fn authorize_peer(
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
}

pub(crate) fn elapsed_us(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
}
