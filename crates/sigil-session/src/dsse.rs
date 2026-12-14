//! DSSE / in-toto Statement v1 projection and verification for v2 session receipts.
//!
//! Wraps a [`SessionReceiptBody`] inside an in-toto Statement v1 predicate
//! (`https://sigil.dev/session/receipt/v2`) with `session-artifact` bound by
//! its SHA-384 digest, signed over the DSSE Pre-Authentication Encoding (PAE).

use crate::jcs;
use crate::receipt::{SessionReceiptBody, SignedSessionReceipt};
use crate::sign::signing_message;
use crate::trust::{TrustSnapshot, TrustedKey, dsse_pae};
use crate::validate::{SessionReceiptError, validate_body};
use crate::verify::{
    ExpectedBinding, Rejection, VerificationReport, apply_trust_state, binding_mismatches,
    build_report_parts,
};
use base64ct::{Base64, Encoding as _};
use serde::{Deserialize, Serialize};
use sigil_core::attestation::{DsseEnvelope, DsseSignature, PAYLOAD_TYPE, STATEMENT_TYPE};
use sigil_core::signing::{
    ReceiptSignature, ReceiptSigner, hex_digest, sha384_hex,
    verify_receipt_signature_inline_returning_key_id,
};

/// in-toto Statement v1 predicateType for SIGIL v2 session receipts.
pub const SESSION_PREDICATE_TYPE_V2: &str = "https://sigil.dev/session/receipt/v2";

const SUBJECT_NAME: &str = "session-artifact";
const MAX_ENVELOPE_SIGNATURES: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InTotoDigest {
    sha384: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InTotoSubject {
    name: String,
    digest: InTotoDigest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InTotoSessionStatement {
    #[serde(rename = "_type")]
    statement_type: String,
    subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    predicate_type: String,
    predicate: SessionReceiptBody,
}

/// Project a validated v2 [`SignedSessionReceipt`] into an in-toto Statement v1
/// wrapped in a [`DsseEnvelope`], signed over the DSSE PAE by `signer`.
///
/// # Errors
/// Returns [`SessionReceiptError`] if the receipt body fails validation or
/// cannot be canonically encoded.
pub fn project_session_receipt_to_dsse(
    receipt: &SignedSessionReceipt,
    signer: &dyn ReceiptSigner,
) -> Result<DsseEnvelope, SessionReceiptError> {
    validate_body(&receipt.body)?;
    if signer.key_id() != receipt.body.key_id {
        return Err(SessionReceiptError::InvalidField {
            field: "key_id",
            reason: "signer key_id does not match receipt body",
        });
    }
    if signer.algorithm() != receipt.body.signature_algorithm {
        return Err(SessionReceiptError::InvalidField {
            field: "signature_algorithm",
            reason: "signer algorithm does not match receipt body",
        });
    }
    let statement = InTotoSessionStatement {
        statement_type: STATEMENT_TYPE.to_string(),
        subject: vec![InTotoSubject {
            name: SUBJECT_NAME.to_string(),
            digest: InTotoDigest {
                sha384: receipt.body.artifact_digest.clone(),
            },
        }],
        predicate_type: SESSION_PREDICATE_TYPE_V2.to_string(),
        predicate: receipt.body.clone(),
    };
    let value = serde_json::to_value(&statement).map_err(|_| SessionReceiptError::Encoding)?;
    let payload_bytes = jcs::canonicalize(&value)?;
    let pae = dsse_pae(PAYLOAD_TYPE, &payload_bytes);
    let sig_bytes = signer.sign(&pae);
    Ok(DsseEnvelope {
        payload_type: PAYLOAD_TYPE.to_string(),
        payload: Base64::encode_string(&payload_bytes),
        signatures: vec![DsseSignature {
            keyid: signer.key_id(),
            sig: Base64::encode_string(&sig_bytes),
        }],
    })
}

/// Append an additional DSSE signature to an existing session receipt envelope.
///
/// # Errors
/// Returns [`SessionReceiptError`] if the envelope `payloadType` or Base64
/// `payload` is invalid.
pub fn append_dsse_signature(
    envelope: &mut DsseEnvelope,
    signer: &dyn ReceiptSigner,
) -> Result<(), SessionReceiptError> {
    if envelope.payload_type != PAYLOAD_TYPE {
        return Err(SessionReceiptError::InvalidField {
            field: "payloadType",
            reason: "must be application/vnd.in-toto+json",
        });
    }
    let payload_bytes =
        Base64::decode_vec(&envelope.payload).map_err(|_| SessionReceiptError::Encoding)?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);
    let sig_bytes = signer.sign(&pae);
    envelope.signatures.push(DsseSignature {
        keyid: signer.key_id(),
        sig: Base64::encode_string(&sig_bytes),
    });
    Ok(())
}

/// Verify a DSSE-wrapped v2 session receipt against `artifact`, `expected`
/// bindings, and a separately provisioned `snapshot` at `now_unix`.
#[must_use]
pub fn verify_dsse_session_receipt(
    envelope: &DsseEnvelope,
    artifact: &[u8],
    expected: &ExpectedBinding,
    snapshot: &TrustSnapshot,
    now_unix: u64,
) -> VerificationReport {
    let freshness = snapshot.freshness(now_unix);
    let Ok((payload_bytes, statement)) = decode_statement(envelope) else {
        let mut reasons = vec![Rejection::InvalidBody(SessionReceiptError::Encoding)];
        apply_trust_state(&mut reasons, None, freshness, now_unix);
        let fallback_key_id = envelope
            .signatures
            .first()
            .map_or_else(String::new, |s| s.keyid.clone());
        return build_report_parts(
            None,
            fallback_key_id,
            String::new(),
            snapshot,
            false,
            false,
            Vec::new(),
            None,
            freshness,
            reasons,
        );
    };
    verify_decoded_statement(
        envelope,
        &payload_bytes,
        &statement,
        artifact,
        expected,
        snapshot,
        now_unix,
    )
}

fn decode_statement(
    envelope: &DsseEnvelope,
) -> Result<(Vec<u8>, InTotoSessionStatement), SessionReceiptError> {
    if envelope.payload_type != PAYLOAD_TYPE {
        return Err(SessionReceiptError::Encoding);
    }
    let payload_bytes =
        Base64::decode_vec(&envelope.payload).map_err(|_| SessionReceiptError::Encoding)?;
    let statement: InTotoSessionStatement =
        serde_json::from_slice(&payload_bytes).map_err(|_| SessionReceiptError::Encoding)?;
    Ok((payload_bytes, statement))
}

fn verify_decoded_statement(
    envelope: &DsseEnvelope,
    payload_bytes: &[u8],
    statement: &InTotoSessionStatement,
    artifact: &[u8],
    expected: &ExpectedBinding,
    snapshot: &TrustSnapshot,
    now_unix: u64,
) -> VerificationReport {
    let body = &statement.predicate;
    let mut reasons = Vec::new();
    check_statement_envelope(statement, &mut reasons);
    if let Err(error) = validate_body(body) {
        reasons.push(Rejection::InvalidBody(error));
    }
    let key = snapshot.key(&body.key_id);
    check_key_bindings(&mut reasons, body, key);
    let pae = dsse_pae(&envelope.payload_type, payload_bytes);
    let signature_valid = verify_matching_dsse_sig(envelope, body, key, &pae, &mut reasons);
    let artifact_matches = sha384_hex(artifact) == body.artifact_digest;
    if !artifact_matches {
        reasons.push(Rejection::ArtifactMismatch);
    }
    let binding_mismatches = binding_mismatches(&body.attempt, expected);
    reasons.extend(
        binding_mismatches
            .iter()
            .map(|f| Rejection::BindingMismatch(f)),
    );
    let freshness = snapshot.freshness(now_unix);
    apply_trust_state(&mut reasons, key, freshness, now_unix);
    let receipt_digest = signing_message(body).ok().map(|msg| sha384_hex(&msg));
    build_report_parts(
        receipt_digest,
        body.key_id.clone(),
        body.spki_key_id.clone(),
        snapshot,
        signature_valid,
        artifact_matches,
        binding_mismatches,
        key.map(|k| k.revocation),
        freshness,
        reasons,
    )
}

fn check_statement_envelope(statement: &InTotoSessionStatement, reasons: &mut Vec<Rejection>) {
    if statement.statement_type != STATEMENT_TYPE {
        reasons.push(Rejection::InvalidBody(SessionReceiptError::InvalidField {
            field: "_type",
            reason: "must be https://in-toto.io/Statement/v1",
        }));
    }
    if statement.predicate_type != SESSION_PREDICATE_TYPE_V2 {
        reasons.push(Rejection::InvalidBody(SessionReceiptError::InvalidField {
            field: "predicateType",
            reason: "must be https://sigil.dev/session/receipt/v2",
        }));
    }
    let subject_ok = statement.subject.len() == 1
        && statement.subject[0].name == SUBJECT_NAME
        && statement.subject[0].digest.sha384 == statement.predicate.artifact_digest;
    if !subject_ok {
        reasons.push(Rejection::InvalidBody(SessionReceiptError::InvalidField {
            field: "subject",
            reason: "must contain single session-artifact sha384 matching predicate",
        }));
    }
}

fn check_key_bindings(
    reasons: &mut Vec<Rejection>,
    body: &SessionReceiptBody,
    key: Option<&TrustedKey>,
) {
    if let Some(trusted) = key {
        if body.signature_algorithm != trusted.algorithm {
            reasons.push(Rejection::AlgorithmMismatch);
        }
        if body.spki_key_id != trusted.spki_key_id {
            reasons.push(Rejection::KeyIdMismatch);
        }
    }
}

fn verify_matching_dsse_sig(
    envelope: &DsseEnvelope,
    body: &SessionReceiptBody,
    key: Option<&TrustedKey>,
    pae: &[u8],
    reasons: &mut Vec<Rejection>,
) -> bool {
    let Some(trusted) = key else {
        reasons.push(Rejection::UnknownKey);
        return false;
    };
    if envelope.signatures.len() > MAX_ENVELOPE_SIGNATURES {
        reasons.push(Rejection::SignatureInvalid);
        return false;
    }
    let matching_sig = envelope.signatures.iter().find(|s| s.keyid == body.key_id);
    let Some(sig_entry) = matching_sig else {
        if envelope.signatures.is_empty() {
            reasons.push(Rejection::SignatureInvalid);
        } else {
            reasons.push(Rejection::KeyIdMismatch);
        }
        return false;
    };
    let Ok(sig_bytes) = Base64::decode_vec(&sig_entry.sig) else {
        reasons.push(Rejection::SignatureInvalid);
        return false;
    };
    let receipt_sig = ReceiptSignature {
        algorithm: body.signature_algorithm.clone(),
        key_id: trusted.key_id.clone(),
        signature: hex_digest(&sig_bytes),
    };
    if verify_receipt_signature_inline_returning_key_id(pae, &receipt_sig, &trusted.public_key)
        .is_ok_and(|id| id == trusted.key_id)
    {
        true
    } else {
        reasons.push(Rejection::SignatureInvalid);
        false
    }
}
