//! Bounded FIFO attempt-idempotency cache and request digesting.

use crate::authz::AuthzError;
use crate::proto::IssueSessionReceiptResponse;
use sigil_core::signing::sha384_hex;
use sigil_session::{
    AttemptOutcome, MAX_IDENTITY_LEN, SessionReceiptError, TrustError, canonicalize,
};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use tonic::Status;

pub(crate) type IdempotencyKey = (String, String, String, String);

#[derive(Clone)]
struct CachedReceipt {
    request_digest: String,
    response: IssueSessionReceiptResponse,
}

pub(crate) struct IdempotencyCache {
    capacity: usize,
    order: VecDeque<IdempotencyKey>,
    entries: HashMap<IdempotencyKey, CachedReceipt>,
}

impl IdempotencyCache {
    pub(crate) fn new(capacity: usize) -> Self {
        Self {
            capacity,
            order: VecDeque::with_capacity(capacity.min(256)),
            entries: HashMap::with_capacity(capacity.min(256)),
        }
    }

    pub(crate) fn lookup(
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

    pub(crate) fn insert_or_check(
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

pub(crate) fn lookup_locked(
    cache: &Mutex<IdempotencyCache>,
    key: &IdempotencyKey,
    digest: &str,
) -> Result<Option<IssueSessionReceiptResponse>, (&'static str, Status)> {
    let guard = cache
        .lock()
        .map_err(|_| ("internal", Status::internal("idempotency cache poisoned")))?;
    guard
        .lookup(key, digest)
        .map_err(|s| ("idempotency_conflict", s))
}

pub(crate) fn store_locked(
    cache: &Mutex<IdempotencyCache>,
    key: IdempotencyKey,
    digest: String,
    response: IssueSessionReceiptResponse,
) -> Result<IssueSessionReceiptResponse, (&'static str, Status)> {
    let mut guard = cache
        .lock()
        .map_err(|_| ("internal", Status::internal("idempotency cache poisoned")))?;
    guard
        .insert_or_check(key, digest, response)
        .map_err(|s| ("idempotency_conflict", s))
}

pub(crate) fn compute_request_digest(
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

pub(crate) fn check_caller_identity(caller: Option<&str>) -> Result<(), (&'static str, Status)> {
    if let Some(v) = caller
        && (v.is_empty() || v.len() > MAX_IDENTITY_LEN || !v.bytes().all(|b| b.is_ascii_graphic()))
    {
        return Err((
            "invalid_caller_identity",
            Status::invalid_argument(
                "caller_identity: printable ASCII without spaces (1..=256 bytes)",
            ),
        ));
    }
    Ok(())
}

pub(crate) fn status_for(e: &SessionReceiptError) -> Status {
    match e {
        SessionReceiptError::UnsupportedEvidenceBasis(_) => {
            Status::failed_precondition(e.to_string())
        }
        SessionReceiptError::InvalidField { .. }
        | SessionReceiptError::MissingEvidenceBasis
        | SessionReceiptError::Lineage(_) => Status::invalid_argument(e.to_string()),
        SessionReceiptError::Canonical(_) | SessionReceiptError::Encoding => {
            Status::internal("receipt encoding failed")
        }
    }
}

pub(crate) const fn authz_error_kind(err: &AuthzError) -> &'static str {
    match err {
        AuthzError::InvalidPolicy(_) => "invalid_policy",
        AuthzError::MissingClientCert => "missing_client_cert",
        AuthzError::InvalidClientCert(_) => "invalid_client_cert",
        AuthzError::UnauthorizedPeer => "unauthorized_peer",
        AuthzError::OperationDenied => "operation_denied",
        AuthzError::TenantDenied(_) => "tenant_denied",
    }
}

pub(crate) const fn trust_error_kind(err: &TrustError) -> &'static str {
    use TrustError as T;
    match err {
        T::Malformed(_) => "malformed",
        T::InvalidKey(_) => "invalid_key",
        T::KeyIdMismatch(_) => "key_id_mismatch",
        T::SpkiKeyIdMismatch(_) => "spki_key_id_mismatch",
        T::DuplicateKeyId(_) => "duplicate_key_id",
        T::InvalidKeyMetadata(_) => "invalid_key_metadata",
        T::InvalidPolicy(_) => "invalid_policy",
        T::InvalidPayloadType(_) => "invalid_payload_type",
        T::ThresholdNotMet { .. } => "threshold_not_met",
        T::RollbackDetected { .. } => "rollback_detected",
        T::HighWaterMarkIo(_) => "hwm_io",
        T::Encoding(_) => "encoding",
        T::SnapshotExpired { .. } => "snapshot_expired",
    }
}
