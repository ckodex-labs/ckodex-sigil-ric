mod attest;
mod checks;

pub use attest::{
    attest_command, attest_command_with_passphrase, verify_attestation_command,
    verify_attestation_command_with_limit,
};
pub(crate) use checks::push_check;

use crate::cli::helpers::{
    MAX_INPUT_BYTES, inline_key_path_hint, read_bounded_to_string, resolve_key_input,
};
use crate::cli::types::*;
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use sigil_core::receipt::verify_receipt_returning_key_id;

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

pub(super) fn format_key_error(
    err_msg: String,
    hint: Option<String>,
) -> (Option<String>, Option<String>) {
    match hint {
        Some(h) => (Some(format!("{err_msg} (hint: {h})")), Some(h)),
        None => (Some(err_msg), None),
    }
}

pub(super) fn unwrap_cli_result(value: serde_json::Value) -> serde_json::Value {
    match value.get("result") {
        Some(result) => result.clone(),
        None => value,
    }
}

pub(super) fn resolve_verify_key(
    key: Option<&str>,
    key_file: Option<&std::path::PathBuf>,
) -> Result<String> {
    resolve_key_input(key, key_file, "verification key")?
        .ok_or_else(|| anyhow!("either --key or --key-file is required"))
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
    // Unwrap the CLI envelope (`{"result": …}`) if present, then accept
    // either a bare receipt object or a full SigilOutput (`receipt` field).
    let value = unwrap_cli_result(serde_json::from_str(&contents)?);
    let receipt_value = value.get("receipt").unwrap_or(&value);
    let receipt: sigil_core::RepresentationReceipt = serde_json::from_value(receipt_value.clone())?;
    let key = resolve_verify_key(command.key.as_deref(), command.key_file.as_ref())?;

    // The message is chosen by receipt_version: v2 receipts keep verifying,
    // v4 receipts also bind their consumed block.
    let signature = receipt.signature.as_ref();
    let verify_res = verify_receipt_returning_key_id(&receipt, &key);
    let (checks, reasons) = checks::build_receipt_diagnostics(&receipt, &key, &verify_res);
    let (valid, key_id, error, hint) = match verify_res {
        Ok(verified_key_id) => (true, Some(verified_key_id), None, None),
        Err(err) => {
            let hint = inline_key_path_hint(command.key.as_deref(), "--key-file");
            let (error, hint) = format_key_error(err.to_string(), hint);
            (false, signature.map(|s| s.key_id.clone()), error, hint)
        }
    };
    Ok(ReceiptVerificationOutcome {
        valid,
        algorithm: signature.map(|s| s.algorithm.clone()),
        key_id,
        error,
        hint,
        checks,
        reasons,
    })
}

/// Load a receipt from a bare object, a SigilOutput, or the CLI envelope.
pub fn load_receipt(path: &std::path::Path) -> Result<sigil_core::RepresentationReceipt> {
    let contents = read_bounded_to_string(path, MAX_INPUT_BYTES, "receipt")?;
    let value = unwrap_cli_result(serde_json::from_str(&contents)?);
    let receipt_value = value.get("receipt").unwrap_or(&value);
    Ok(serde_json::from_value(receipt_value.clone())?)
}
