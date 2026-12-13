use crate::cli::helpers::{MAX_INPUT_BYTES, inline_key_path_hint, read_bounded_to_string};
use crate::cli::types::*;
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use sigil_core::EcdsaP384Signer;
use sigil_core::attestation::{DsseEnvelope, PAYLOAD_TYPE, verify_attestation};
use sigil_core::receipt::{ReceiptVerifyError, verify_receipt_returning_key_id};
use sigil_core::signing::{ReceiptSigner, SignatureVerifyError, verifying_key_id_inline};

/// Status of an individual verification check.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Fail,
    Skip,
}

/// Structured result of one verification check step.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationCheck {
    pub name: String,
    pub status: CheckStatus,
    pub detail: String,
}

/// Machine-readable reason code explaining a failed verification check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerificationReason {
    pub code: String,
    pub detail: String,
}

/// Outcome of `sigil-cli verify-receipt`. `valid` is true only when the
/// signature exists, the algorithm is the mandated ECDSA P-384, and the
/// signature verifies over the reconstructed receipt message.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReceiptVerificationOutcome {
    pub valid: bool,
    pub algorithm: Option<String>,
    pub key_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub checks: Vec<VerificationCheck>,
    pub reasons: Vec<VerificationReason>,
}

fn format_key_error(err_msg: String, hint: Option<String>) -> (Option<String>, Option<String>) {
    match hint {
        Some(h) => (Some(format!("{err_msg} (hint: {h})")), Some(h)),
        None => (Some(err_msg), None),
    }
}

pub(crate) fn push_check(
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
    name: &str,
    status: CheckStatus,
    detail: impl Into<String>,
    reason_code: Option<&str>,
) {
    let detail = detail.into();
    if status == CheckStatus::Fail
        && let Some(code) = reason_code
    {
        reasons.push(VerificationReason {
            code: code.to_string(),
            detail: detail.clone(),
        });
    }
    checks.push(VerificationCheck {
        name: name.to_string(),
        status,
        detail,
    });
}

fn receipt_crypto_failure(
    sig: &sigil_core::signing::ReceiptSignature,
    expected_key_id: Option<&str>,
    err: &ReceiptVerifyError,
) -> (&'static str, String) {
    match err {
        ReceiptVerifyError::UnsupportedVersion(_)
        | ReceiptVerifyError::UnsignedConsumedBlock
        | ReceiptVerifyError::InconsistentModelIdentity => {
            ("invalid_receipt_version", err.to_string())
        }
        ReceiptVerifyError::Signature(SignatureVerifyError::InvalidSignature) => {
            ("invalid_signature_encoding", err.to_string())
        }
        ReceiptVerifyError::Signature(SignatureVerifyError::Mismatch) => match expected_key_id {
            Some(kid) if sig.key_id != kid => (
                "key_id_mismatch",
                format!(
                    "receipt signature key_id `{}` does not match verification key `{kid}` and signature verification failed",
                    sig.key_id
                ),
            ),
            _ => ("signature_invalid", err.to_string()),
        },
        ReceiptVerifyError::Signature(SignatureVerifyError::UnsupportedAlgorithm(_)) => {
            ("unsupported_algorithm", err.to_string())
        }
        ReceiptVerifyError::Signature(SignatureVerifyError::InvalidKey) => {
            ("invalid_key", err.to_string())
        }
        ReceiptVerifyError::Unsigned => ("unsigned_receipt", err.to_string()),
    }
}

fn check_verification_key(
    key: &str,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) -> Option<String> {
    let parsed_kid = verifying_key_id_inline(key).ok();
    match parsed_kid.as_deref() {
        Some(kid) => push_check(
            checks,
            reasons,
            "verification_key",
            CheckStatus::Pass,
            format!("parsed ECDSA P-384 verification key (key_id {kid})"),
            None,
        ),
        None => push_check(
            checks,
            reasons,
            "verification_key",
            CheckStatus::Fail,
            "invalid verification key encoding (expected 194-hex SEC1 point or SPKI PEM)",
            Some("invalid_key"),
        ),
    }
    parsed_kid
}

fn evaluate_receipt_metadata(
    sig: &sigil_core::signing::ReceiptSignature,
    key: &str,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) -> (bool, Option<String>) {
    let alg_ok = sig.algorithm == "ecdsa-p384-sha384";
    if alg_ok {
        push_check(
            checks,
            reasons,
            "algorithm_supported",
            CheckStatus::Pass,
            "algorithm ecdsa-p384-sha384 is supported",
            None,
        );
    } else {
        push_check(
            checks,
            reasons,
            "algorithm_supported",
            CheckStatus::Fail,
            format!("unsupported signature algorithm: {}", sig.algorithm),
            Some("unsupported_algorithm"),
        );
    }
    (alg_ok, check_verification_key(key, checks, reasons))
}

fn push_unsigned_receipt_checks(
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) {
    push_check(
        checks,
        reasons,
        "signature_present",
        CheckStatus::Fail,
        "receipt is unsigned",
        Some("unsigned_receipt"),
    );
    for name in [
        "algorithm_supported",
        "verification_key",
        "cryptographic_signature",
    ] {
        push_check(
            checks,
            reasons,
            name,
            CheckStatus::Skip,
            "skipped: receipt is unsigned",
            None,
        );
    }
}

fn build_receipt_diagnostics(
    receipt: &sigil_core::RepresentationReceipt,
    key: &str,
    verify_res: &std::result::Result<String, ReceiptVerifyError>,
) -> (Vec<VerificationCheck>, Vec<VerificationReason>) {
    let (mut checks, mut reasons) = (Vec::new(), Vec::new());
    let Some(sig) = receipt.signature.as_ref() else {
        push_unsigned_receipt_checks(&mut checks, &mut reasons);
        return (checks, reasons);
    };
    push_check(
        &mut checks,
        &mut reasons,
        "signature_present",
        CheckStatus::Pass,
        "receipt carries a signature block",
        None,
    );
    let (alg_ok, parsed_kid) = evaluate_receipt_metadata(sig, key, &mut checks, &mut reasons);
    let (status, detail, code) = if !alg_ok || parsed_kid.is_none() {
        (
            CheckStatus::Skip,
            "skipped: prerequisite algorithm or verification key check failed".to_string(),
            None,
        )
    } else {
        match verify_res {
            Ok(kid) => (
                CheckStatus::Pass,
                format!("ECDSA P-384 signature verified (key_id {kid})"),
                None,
            ),
            Err(err) => {
                let (c, d) = receipt_crypto_failure(sig, parsed_kid.as_deref(), err);
                (CheckStatus::Fail, d, Some(c))
            }
        }
    };
    push_check(
        &mut checks,
        &mut reasons,
        "cryptographic_signature",
        status,
        detail,
        code,
    );
    (checks, reasons)
}

pub fn verify_receipt_command(
    command: &VerifyReceiptCommand,
) -> Result<ReceiptVerificationOutcome> {
    verify_receipt_command_with_limit(command, MAX_INPUT_BYTES)
}

pub fn verify_receipt_command_with_limit(
    command: &VerifyReceiptCommand,
    max_input_bytes: u64,
) -> Result<ReceiptVerificationOutcome> {
    let contents = read_bounded_to_string(&command.receipt, max_input_bytes, "receipt")?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)?;
    // Unwrap the CLI envelope (`{"result": …}`) if present, then accept
    // either a bare receipt object or a full SigilOutput (`receipt` field).
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let receipt_value = value.get("receipt").unwrap_or(&value);
    let receipt: sigil_core::RepresentationReceipt = serde_json::from_value(receipt_value.clone())?;

    let key = crate::cli::helpers::resolve_key_input(
        command.key.as_deref(),
        command.key_file.as_ref(),
        "verification key",
    )?
    .ok_or_else(|| anyhow!("either --key or --key-file is required"))?;

    // The message is chosen by receipt_version: v2 receipts keep verifying,
    // v4 receipts also bind their consumed block.
    let signature = receipt.signature.as_ref();
    let verify_res = verify_receipt_returning_key_id(&receipt, &key);
    let (checks, reasons) = build_receipt_diagnostics(&receipt, &key, &verify_res);
    match verify_res {
        Ok(verified_key_id) => Ok(ReceiptVerificationOutcome {
            valid: true,
            algorithm: signature.map(|s| s.algorithm.clone()),
            key_id: Some(verified_key_id),
            error: None,
            hint: None,
            checks,
            reasons,
        }),
        Err(err) => {
            let hint = inline_key_path_hint(command.key.as_deref(), "--key-file");
            let (error, hint) = format_key_error(err.to_string(), hint);
            Ok(ReceiptVerificationOutcome {
                valid: false,
                algorithm: signature.map(|s| s.algorithm.clone()),
                key_id: signature.map(|s| s.key_id.clone()),
                error,
                hint,
                checks,
                reasons,
            })
        }
    }
}

/// Outcome of `sigil-cli verify-attestation`.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AttestationVerificationOutcome {
    pub valid: bool,
    pub payload_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
    pub checks: Vec<VerificationCheck>,
    pub reasons: Vec<VerificationReason>,
}

fn resolve_receipt_key(command: &AttestCommand, signer: &EcdsaP384Signer) -> Result<String> {
    use crate::cli::helpers::{MAX_KEY_BYTES, read_bounded_to_string};
    if let Some(ref path) = command.receipt_key_file {
        return read_bounded_to_string(path, MAX_KEY_BYTES, "receipt verification key");
    }
    if let Some(ref rk) = command.receipt_key {
        return Ok(rk.clone());
    }
    Ok(signer.verification_key_hex())
}

fn verify_receipt_before_attest(
    command: &AttestCommand,
    receipt: &sigil_core::RepresentationReceipt,
    sig: &sigil_core::signing::ReceiptSignature,
    signer: &EcdsaP384Signer,
) -> Result<()> {
    use crate::cli::helpers::inline_key_path_hint;
    use sigil_core::receipt::verify_receipt_inline_returning_key_id;

    let receipt_key = resolve_receipt_key(command, signer)?;
    let expected_key_id =
        verify_receipt_inline_returning_key_id(receipt, &receipt_key).map_err(|e| {
            if let Some(hint) =
                inline_key_path_hint(command.receipt_key.as_deref(), "--receipt-key-file")
            {
                anyhow!("receipt failed signature verification before attest: {e} (hint: {hint})")
            } else if command.receipt_key.is_none()
                && command.receipt_key_file.is_none()
                && sig.key_id != signer.key_id()
            {
                anyhow!(
                    "receipt failed signature verification before attest: {e} (pass --receipt-key or --receipt-key-file if signed by a different key)"
                )
            } else {
                anyhow!("receipt failed signature verification before attest: {e}")
            }
        })?;
    if sig.key_id != expected_key_id {
        return Err(anyhow!(
            "receipt signature key_id ({}) does not match verified key ({expected_key_id})",
            sig.key_id
        ));
    }
    Ok(())
}

pub fn attest_command(command: &AttestCommand) -> Result<sigil_core::attestation::DsseEnvelope> {
    attest_command_with_passphrase(command, None)
}

pub fn attest_command_with_passphrase(
    command: &AttestCommand,
    passphrase_file: Option<&std::path::PathBuf>,
) -> Result<sigil_core::attestation::DsseEnvelope> {
    use crate::cli::helpers::load_p384_signer;
    use sigil_core::attestation::attest_representation;

    let signer = load_p384_signer(&command.signing_key, passphrase_file)?;
    let receipt = load_receipt(&command.receipt)?;
    let sig = receipt
        .signature
        .as_ref()
        .ok_or_else(|| anyhow!("receipt is unsigned — attest a signed receipt"))?;
    if sig.algorithm != "ecdsa-p384-sha384"
        || sig.key_id.is_empty()
        || sig.signature.len() != 192
        || !sig.signature.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(anyhow!(
            "receipt has malformed signature metadata — refusing to attest"
        ));
    }
    verify_receipt_before_attest(command, &receipt, sig, &signer)?;
    // A receipt with a consumed block is attested under the v4 predicate,
    // which carries the block; others keep the v2 predicate.
    attest_representation(&receipt, &signer).map_err(|e| anyhow!("{e}"))
}

fn base64_sextet(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn is_valid_standard_base64(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return true;
    }
    if !bytes.len().is_multiple_of(4) {
        return false;
    }
    let pad = bytes
        .iter()
        .rev()
        .take(2)
        .take_while(|&&c| c == b'=')
        .count();
    let data = &bytes[..bytes.len() - pad];
    if !data.iter().all(|&c| base64_sextet(c).is_some()) {
        return false;
    }
    match pad {
        1 => base64_sextet(data[data.len() - 1]).is_some_and(|v| v & 0x03 == 0),
        2 => base64_sextet(data[data.len() - 1]).is_some_and(|v| v & 0x0f == 0),
        _ => true,
    }
}

fn evaluate_attestation_prereqs(
    envelope: &DsseEnvelope,
    key: &str,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) -> bool {
    let pt_ok = envelope.payload_type == PAYLOAD_TYPE;
    let (pt_status, pt_detail, pt_code) = if pt_ok {
        (
            CheckStatus::Pass,
            format!("payloadType is {PAYLOAD_TYPE}"),
            None,
        )
    } else {
        (
            CheckStatus::Fail,
            format!(
                "unexpected payloadType `{}` (expected `{PAYLOAD_TYPE}`)",
                envelope.payload_type
            ),
            Some("unexpected_payload_type"),
        )
    };
    push_check(
        checks,
        reasons,
        "envelope_payload_type",
        pt_status,
        pt_detail,
        pt_code,
    );
    let sigs_ok = !envelope.signatures.is_empty();
    let (sig_status, sig_detail, sig_code) = if sigs_ok {
        (
            CheckStatus::Pass,
            format!("{} DSSE signature(s) present", envelope.signatures.len()),
            None,
        )
    } else {
        (
            CheckStatus::Fail,
            "DSSE envelope contains no signatures".to_string(),
            Some("missing_signature"),
        )
    };
    push_check(
        checks,
        reasons,
        "signatures_present",
        sig_status,
        sig_detail,
        sig_code,
    );
    let key_ok = check_verification_key(key, checks, reasons).is_some();
    pt_ok && sigs_ok && key_ok
}

fn dsse_signature_outcome(
    envelope: &DsseEnvelope,
    verify_res: &std::result::Result<(), SignatureVerifyError>,
) -> (CheckStatus, String, Option<&'static str>) {
    match verify_res {
        Ok(()) => (
            CheckStatus::Pass,
            "DSSE PAE signature verified under ecdsa-p384-sha384".to_string(),
            None,
        ),
        Err(SignatureVerifyError::UnsupportedAlgorithm(alg)) => (
            CheckStatus::Fail,
            format!("unsupported signature algorithm: {alg}"),
            Some("unsupported_algorithm"),
        ),
        Err(SignatureVerifyError::InvalidKey) => (
            CheckStatus::Fail,
            "invalid verification key encoding".to_string(),
            Some("invalid_key"),
        ),
        Err(SignatureVerifyError::Mismatch) => (
            CheckStatus::Fail,
            "DSSE PAE signature does not match verification key".to_string(),
            Some("signature_invalid"),
        ),
        Err(SignatureVerifyError::InvalidSignature)
            if !is_valid_standard_base64(&envelope.payload) =>
        {
            (
                CheckStatus::Fail,
                "DSSE payload is not valid standard base64".to_string(),
                Some("invalid_payload"),
            )
        }
        Err(SignatureVerifyError::InvalidSignature) => (
            CheckStatus::Fail,
            "DSSE signature is not a valid base64-encoded 96-byte P-384 signature".to_string(),
            Some("signature_invalid"),
        ),
    }
}

fn build_attestation_diagnostics(
    envelope: &DsseEnvelope,
    key: &str,
    verify_res: &std::result::Result<(), SignatureVerifyError>,
) -> (Vec<VerificationCheck>, Vec<VerificationReason>) {
    let (mut checks, mut reasons) = (Vec::new(), Vec::new());
    let (status, detail, code) =
        if evaluate_attestation_prereqs(envelope, key, &mut checks, &mut reasons) {
            dsse_signature_outcome(envelope, verify_res)
        } else {
            (
                CheckStatus::Skip,
                "skipped: prerequisite envelope or verification key check failed".to_string(),
                None,
            )
        };
    push_check(
        &mut checks,
        &mut reasons,
        "dsse_signature",
        status,
        detail,
        code,
    );
    (checks, reasons)
}

pub fn verify_attestation_command(
    command: &VerifyAttestationCommand,
) -> Result<AttestationVerificationOutcome> {
    verify_attestation_command_with_limit(command, MAX_INPUT_BYTES)
}

pub fn verify_attestation_command_with_limit(
    command: &VerifyAttestationCommand,
    max_input_bytes: u64,
) -> Result<AttestationVerificationOutcome> {
    let contents = read_bounded_to_string(&command.attestation, max_input_bytes, "attestation")?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)?;
    // Unwrap the CLI envelope (`{"result": …}`) if present.
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let envelope: DsseEnvelope = serde_json::from_value(value)?;
    let key = crate::cli::helpers::resolve_key_input(
        command.key.as_deref(),
        command.key_file.as_ref(),
        "verification key",
    )?
    .ok_or_else(|| anyhow!("either --key or --key-file is required"))?;
    let verify_res = verify_attestation(&envelope, &key);
    let (checks, reasons) = build_attestation_diagnostics(&envelope, &key, &verify_res);
    match verify_res {
        Ok(()) => Ok(AttestationVerificationOutcome {
            valid: true,
            payload_type: Some(envelope.payload_type),
            error: None,
            hint: None,
            checks,
            reasons,
        }),
        Err(err) => {
            let hint = inline_key_path_hint(command.key.as_deref(), "--key-file");
            let (error, hint) = format_key_error(err.to_string(), hint);
            Ok(AttestationVerificationOutcome {
                valid: false,
                payload_type: Some(envelope.payload_type),
                error,
                hint,
                checks,
                reasons,
            })
        }
    }
}

/// Load a receipt from a bare object, a SigilOutput, or the CLI envelope.
pub fn load_receipt(path: &std::path::Path) -> Result<sigil_core::RepresentationReceipt> {
    use crate::cli::helpers::{MAX_INPUT_BYTES, read_bounded_to_string};
    let contents = read_bounded_to_string(path, MAX_INPUT_BYTES, "receipt")?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)?;
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let receipt_value = value.get("receipt").unwrap_or(&value);
    Ok(serde_json::from_value(receipt_value.clone())?)
}
