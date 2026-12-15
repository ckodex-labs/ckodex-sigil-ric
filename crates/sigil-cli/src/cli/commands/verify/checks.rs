use super::{CheckStatus, VerificationCheck, VerificationReason};
use sigil_core::attestation::{DsseEnvelope, PAYLOAD_TYPE};
use sigil_core::receipt::ReceiptVerifyError;
use sigil_core::signing::{
    ReceiptSignature, SignatureVerifyError, verifying_key_algorithm_inline, verifying_key_id_inline,
};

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

fn push_bool_check(
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
    name: &str,
    ok: bool,
    ok_detail: impl Into<String>,
    fail_detail: impl Into<String>,
    fail_code: &str,
) -> bool {
    let (status, detail, code) = if ok {
        (CheckStatus::Pass, ok_detail.into(), None)
    } else {
        (CheckStatus::Fail, fail_detail.into(), Some(fail_code))
    };
    push_check(checks, reasons, name, status, detail, code);
    ok
}

fn receipt_crypto_failure(
    sig: &ReceiptSignature,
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
    let alg = verifying_key_algorithm_inline(key).unwrap_or("unknown");
    let ok_detail = parsed_kid
        .as_deref()
        .map(|kid| format!("parsed {alg} verification key (key_id {kid})"))
        .unwrap_or_default();
    push_bool_check(
        checks,
        reasons,
        "verification_key",
        parsed_kid.is_some(),
        ok_detail,
        "invalid verification key encoding (expected P-384, ML-DSA-65, or ML-DSA-87 key)",
        "invalid_key",
    );
    parsed_kid
}

fn evaluate_receipt_metadata(
    sig: &ReceiptSignature,
    key: &str,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) -> (bool, Option<String>) {
    let supported = matches!(
        sig.algorithm.as_str(),
        "ecdsa-p384-sha384" | "ml-dsa-65" | "ml-dsa-87"
    );
    let alg_ok = push_bool_check(
        checks,
        reasons,
        "algorithm_supported",
        supported,
        format!("algorithm {} is supported", sig.algorithm),
        format!("unsupported signature algorithm: {}", sig.algorithm),
        "unsupported_algorithm",
    );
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

pub(super) fn build_receipt_diagnostics(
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

fn evaluate_attestation_prereqs(
    envelope: &DsseEnvelope,
    key: &str,
    checks: &mut Vec<VerificationCheck>,
    reasons: &mut Vec<VerificationReason>,
) -> bool {
    let pt_ok = push_bool_check(
        checks,
        reasons,
        "envelope_payload_type",
        envelope.payload_type == PAYLOAD_TYPE,
        format!("payloadType is {PAYLOAD_TYPE}"),
        format!(
            "unexpected payloadType `{}` (expected `{PAYLOAD_TYPE}`)",
            envelope.payload_type
        ),
        "unexpected_payload_type",
    );
    let sigs_ok = push_bool_check(
        checks,
        reasons,
        "signatures_present",
        !envelope.signatures.is_empty(),
        format!("{} DSSE signature(s) present", envelope.signatures.len()),
        "DSSE envelope contains no signatures",
        "missing_signature",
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
            "DSSE PAE signature verified".to_string(),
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
            if !super::attest::is_valid_standard_base64(&envelope.payload) =>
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

pub(super) fn build_attestation_diagnostics(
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
