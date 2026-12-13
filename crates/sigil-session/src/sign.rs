//! Issuing session receipts with an existing [`ReceiptSigner`].

use crate::jcs;
use crate::receipt::{
    AttemptOutcome, DIGEST_ALGORITHM, SESSION_RECEIPT_VERSION, SESSION_SIGNING_DOMAIN,
    SessionReceiptBody, SignedSessionReceipt,
};
use crate::validate::{SessionReceiptError, validate_body};
use sigil_core::signing::{ReceiptSignature, ReceiptSigner, hex_digest, sha384_hex};

/// The exact bytes a session receipt signature covers: the signing domain, a
/// newline, then the JCS encoding of the body.
///
/// # Errors
/// Returns [`SessionReceiptError`] if the body cannot be canonically encoded.
pub fn signing_message(body: &SessionReceiptBody) -> Result<Vec<u8>, SessionReceiptError> {
    let value = serde_json::to_value(body).map_err(|_| SessionReceiptError::Encoding)?;
    let canonical = jcs::canonicalize(&value)?;
    let mut message = Vec::with_capacity(SESSION_SIGNING_DOMAIN.len() + 1 + canonical.len());
    message.extend_from_slice(SESSION_SIGNING_DOMAIN.as_bytes());
    message.push(b'\n');
    message.extend_from_slice(&canonical);
    Ok(message)
}

/// Digest `artifact`, build the v2 body (binding signature algorithm, key ids,
/// and optional caller identity), validate it, and sign it.
///
/// SIGIL digests the bytes itself, so a caller cannot bind a digest for bytes
/// it never handed over. The bytes are not retained.
///
/// # Errors
/// Returns [`SessionReceiptError`] when the outcome or key bindings break a
/// validation rule.
pub fn issue_session_receipt(
    outcome: AttemptOutcome,
    artifact: &[u8],
    issued_at_unix: u64,
    signer: &dyn ReceiptSigner,
    spki_key_id: &str,
    caller_identity: Option<String>,
) -> Result<SignedSessionReceipt, SessionReceiptError> {
    let algorithm = signer.algorithm();
    let key_id = signer.key_id();
    let body = SessionReceiptBody {
        receipt_version: SESSION_RECEIPT_VERSION,
        signing_domain: SESSION_SIGNING_DOMAIN.to_string(),
        digest_algorithm: DIGEST_ALGORITHM.to_string(),
        signature_algorithm: algorithm.clone(),
        key_id: key_id.clone(),
        spki_key_id: spki_key_id.to_string(),
        caller_identity,
        artifact_digest: sha384_hex(artifact),
        issued_at_unix,
        attempt: outcome,
    };
    validate_body(&body)?;
    let message = signing_message(&body)?;
    let signature = ReceiptSignature {
        algorithm,
        key_id,
        signature: hex_digest(&signer.sign(&message)),
    };
    Ok(SignedSessionReceipt { body, signature })
}

impl SignedSessionReceipt {
    /// SHA-384 hex over the signing message. Use it to link a child receipt
    /// to this one.
    ///
    /// # Errors
    /// Returns [`SessionReceiptError`] if the body cannot be encoded.
    pub fn digest(&self) -> Result<String, SessionReceiptError> {
        signing_message(&self.body).map(|message| sha384_hex(&message))
    }

    /// Parse a receipt from JSON, refusing unknown fields.
    ///
    /// # Errors
    /// Returns [`SessionReceiptError::Encoding`] for malformed JSON.
    pub fn from_json(bytes: &[u8]) -> Result<Self, SessionReceiptError> {
        serde_json::from_slice(bytes).map_err(|_| SessionReceiptError::Encoding)
    }

    /// Serialise as JSON.
    ///
    /// # Errors
    /// Returns [`SessionReceiptError::Encoding`] if serialisation fails.
    pub fn to_json(&self) -> Result<Vec<u8>, SessionReceiptError> {
        serde_json::to_vec(self).map_err(|_| SessionReceiptError::Encoding)
    }
}
