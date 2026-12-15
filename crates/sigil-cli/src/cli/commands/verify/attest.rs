use super::checks::build_attestation_diagnostics;
use super::{AttestationVerificationOutcome, format_key_error, load_receipt, resolve_verify_key};
use crate::cli::helpers::{
    LoadedSigner, MAX_INPUT_BYTES, MAX_KEY_BYTES, inline_key_path_hint, load_receipt_signer,
    read_bounded_to_string,
};
use crate::cli::types::*;
use anyhow::{Result, anyhow};
use sigil_core::attestation::{DsseEnvelope, attest_representation, verify_attestation};
use sigil_core::receipt::verify_receipt_inline_returning_key_id;
use sigil_core::signing::{
    ML_DSA_65_ALGORITHM, ML_DSA_65_SIGNATURE_BYTES, ML_DSA_87_ALGORITHM, ML_DSA_87_SIGNATURE_BYTES,
    ReceiptSignature, ReceiptSigner,
};

fn resolve_receipt_key(command: &AttestCommand, signer: &LoadedSigner) -> Result<String> {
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
    sig: &ReceiptSignature,
    signer: &LoadedSigner,
) -> Result<()> {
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

pub fn attest_command(command: &AttestCommand) -> Result<DsseEnvelope> {
    attest_command_with_passphrase(command, None)
}

pub fn attest_command_with_passphrase(
    command: &AttestCommand,
    passphrase_file: Option<&std::path::PathBuf>,
) -> Result<DsseEnvelope> {
    let signer = load_receipt_signer(&command.signing_key, passphrase_file)?;
    let receipt = load_receipt(&command.receipt)?;
    let sig = receipt
        .signature
        .as_ref()
        .ok_or_else(|| anyhow!("receipt is unsigned — attest a signed receipt"))?;
    let expected_hex_len = match sig.algorithm.as_str() {
        "ecdsa-p384-sha384" => 192,
        ML_DSA_65_ALGORITHM => ML_DSA_65_SIGNATURE_BYTES * 2,
        ML_DSA_87_ALGORITHM => ML_DSA_87_SIGNATURE_BYTES * 2,
        _ => 0,
    };
    if expected_hex_len == 0
        || sig.key_id.is_empty()
        || sig.signature.len() != expected_hex_len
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

pub(super) fn is_valid_standard_base64(s: &str) -> bool {
    let sextet = |b: u8| match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    };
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
    if !data.iter().all(|&c| sextet(c).is_some()) {
        return false;
    }
    match pad {
        1 => sextet(data[data.len() - 1]).is_some_and(|v| v & 0x03 == 0),
        2 => sextet(data[data.len() - 1]).is_some_and(|v| v & 0x0f == 0),
        _ => true,
    }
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
    let value = super::unwrap_cli_result(serde_json::from_str(&contents)?);
    let envelope: DsseEnvelope = serde_json::from_value(value)?;
    let key = resolve_verify_key(command.key.as_deref(), command.key_file.as_ref())?;
    let verify_res = verify_attestation(&envelope, &key);
    let (checks, reasons) = build_attestation_diagnostics(&envelope, &key, &verify_res);
    let (valid, error, hint) = match verify_res {
        Ok(()) => (true, None, None),
        Err(err) => {
            let hint = inline_key_path_hint(command.key.as_deref(), "--key-file");
            let (error, hint) = format_key_error(err.to_string(), hint);
            (false, error, hint)
        }
    };
    Ok(AttestationVerificationOutcome {
        valid,
        payload_type: Some(envelope.payload_type),
        error,
        hint,
        checks,
        reasons,
    })
}
