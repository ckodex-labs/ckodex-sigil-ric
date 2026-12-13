use crate::cli::types::*;
use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use sigil_core::EcdsaP384Signer;
use sigil_core::signing::ReceiptSigner;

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
}

fn format_key_error(err_msg: String, hint: Option<String>) -> (Option<String>, Option<String>) {
    match hint {
        Some(h) => (Some(format!("{err_msg} (hint: {h})")), Some(h)),
        None => (Some(err_msg), None),
    }
}

pub fn verify_receipt_command(
    command: &VerifyReceiptCommand,
) -> Result<ReceiptVerificationOutcome> {
    use crate::cli::helpers::{MAX_INPUT_BYTES, inline_key_path_hint, read_bounded_to_string};
    use sigil_core::receipt::verify_receipt_returning_key_id;

    let contents = read_bounded_to_string(&command.receipt, MAX_INPUT_BYTES, "receipt")?;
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
    match verify_receipt_returning_key_id(&receipt, &key) {
        Ok(verified_key_id) => Ok(ReceiptVerificationOutcome {
            valid: true,
            algorithm: signature.map(|s| s.algorithm.clone()),
            key_id: Some(verified_key_id),
            error: None,
            hint: None,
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
    use crate::cli::helpers::{MAX_KEY_BYTES, read_bounded_to_string};
    use sigil_core::attestation::attest_representation;

    let pem = read_bounded_to_string(&command.signing_key, MAX_KEY_BYTES, "signing key")?;
    let signer = EcdsaP384Signer::from_pkcs8_pem(&pem).map_err(|_| {
        anyhow!(
            "invalid PKCS#8 PEM signing key in {}",
            command.signing_key.display()
        )
    })?;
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

pub fn verify_attestation_command(
    command: &VerifyAttestationCommand,
) -> Result<AttestationVerificationOutcome> {
    use crate::cli::helpers::{MAX_INPUT_BYTES, inline_key_path_hint, read_bounded_to_string};
    use sigil_core::attestation::{DsseEnvelope, verify_attestation};

    let contents = read_bounded_to_string(&command.attestation, MAX_INPUT_BYTES, "attestation")?;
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
    match verify_attestation(&envelope, &key) {
        Ok(()) => Ok(AttestationVerificationOutcome {
            valid: true,
            payload_type: Some(envelope.payload_type),
            error: None,
            hint: None,
        }),
        Err(err) => {
            let hint = inline_key_path_hint(command.key.as_deref(), "--key-file");
            let (error, hint) = format_key_error(err.to_string(), hint);
            Ok(AttestationVerificationOutcome {
                valid: false,
                payload_type: Some(envelope.payload_type),
                error,
                hint,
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
