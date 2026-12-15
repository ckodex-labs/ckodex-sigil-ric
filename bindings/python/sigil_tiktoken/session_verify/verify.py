"""Non-short-circuiting §7 offline verification for direct, DSSE, and TrustSnapshots."""

from __future__ import annotations

from typing import Any, Mapping

from . import crypto as _c
from . import jcs as _j
from . import schema as _s


def _add_reason(reasons: list[str], code: str) -> None:
    if code not in reasons:
        reasons.append(code)


def _record_check(
    checks: list[_s.CheckResult],
    reasons: list[str],
    name: str,
    passed: bool,
    reason: str | None = None,
    detail: str | None = None,
) -> None:
    if not passed and reason is not None:
        _add_reason(reasons, reason)
    checks.append(_s.CheckResult(name=name, passed=passed, reason=None if passed else reason, detail=detail))


def _validate_verify_inputs(artifact_bytes: bytes | bytearray | memoryview, now_unix: int) -> None:
    _c._require_cryptography()
    if isinstance(now_unix, bool) or not isinstance(now_unix, int):
        raise TypeError("now_unix must be int")
    if not isinstance(artifact_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("artifact_bytes must be bytes-like")


def _direct_signing_message(body: Mapping[str, Any]) -> bytes:
    canonical = _j.canonicalize_json(body).encode("utf-8")
    return f"{_s.SESSION_SIGNING_DOMAIN}\n".encode("ascii") + canonical


def _evaluate_body_check(
    body: Mapping[str, Any],
    reasons: list[str],
    checks: list[_s.CheckResult],
    *,
    envelope_ok: bool = True,
    envelope_err: str | None = None,
) -> tuple[bytes | None, str | None]:
    body_ok, body_err = envelope_ok, envelope_err
    try:
        _s.validate_body(body)
    except ValueError as exc:
        body_ok = False
        body_err = body_err or str(exc)

    signing_msg: bytes | None = None
    receipt_digest: str | None = None
    try:
        signing_msg = _direct_signing_message(body)
        receipt_digest = _c.sha384_hex(signing_msg)
    except ValueError as exc:
        body_ok = False
        body_err = body_err or str(exc)

    _record_check(checks, reasons, "body_schema", body_ok, _s.REASON_INVALID_BODY, body_err)
    return signing_msg, receipt_digest


def _snapshot_freshness(snapshot: Mapping[str, Any], now_unix: int) -> str:
    if now_unix < 0:
        return _s.FRESHNESS_NOT_YET_VALID
    if now_unix > snapshot["expires_unix"]:
        return _s.FRESHNESS_EXPIRED
    if now_unix < snapshot["issued_at_unix"]:
        return _s.FRESHNESS_NOT_YET_VALID
    if now_unix - snapshot["issued_at_unix"] > snapshot["max_age_secs"]:
        return _s.FRESHNESS_STALE
    return _s.FRESHNESS_CURRENT


def _key_validity_at(key: Mapping[str, Any], now_unix: int) -> str:
    if now_unix < 0 or now_unix < key["valid_from_unix"]:
        return "not_yet_valid"
    valid_until = key.get("valid_until_unix")
    if valid_until is not None and now_unix > valid_until:
        return "expired"
    return "valid"


def _find_trusted_key(snapshot: Mapping[str, Any], key_id: str) -> dict[str, Any] | None:
    return next((key for key in snapshot["keys"] if key["key_id"] == key_id), None)


def _finalize_report(
    *,
    receipt_digest: str | None,
    body: Mapping[str, Any],
    artifact_bytes: bytes | bytearray | memoryview,
    expected_binding: Mapping[str, Any] | None,
    snapshot: Mapping[str, Any],
    trusted: Mapping[str, Any] | None,
    signature_valid: bool,
    now_unix: int,
    reasons: list[str],
    checks: list[_s.CheckResult],
) -> _s.VerificationReport:
    artifact_matches = _c.sha384_hex(artifact_bytes) == body["artifact_digest"]
    _record_check(checks, reasons, "artifact_digest", artifact_matches, _s.REASON_ARTIFACT_MISMATCH)

    expected = _s._parse_expected_binding(expected_binding)
    attempt = body["attempt"]
    binding_mismatches = [
        f
        for f in ("tenant_id", "session_id", "turn_id", "attempt_id")
        if expected[f] is not None and expected[f] != attempt[f]
    ]
    _record_check(
        checks, reasons, "expected_binding", not binding_mismatches,
        _s.REASON_BINDING_MISMATCH, ",".join(binding_mismatches) if binding_mismatches else None,
    )

    freshness = _snapshot_freshness(snapshot, now_unix)
    fresh_reason = (
        _s.REASON_TRUST_EXPIRED
        if freshness == _s.FRESHNESS_EXPIRED
        else (_s.REASON_TRUST_NOT_CURRENT if freshness in (_s.FRESHNESS_STALE, _s.FRESHNESS_NOT_YET_VALID) else None)
    )
    _record_check(checks, reasons, "snapshot_freshness", fresh_reason is None, fresh_reason, freshness)

    revocation: str | None = None
    if trusted is not None:
        revocation = trusted["revocation"]
        rev_reason = (
            None if revocation == _s.REVOCATION_GOOD
            else (_s.REASON_KEY_REVOKED if revocation == _s.REVOCATION_REVOKED else _s.REASON_TRUST_NOT_CURRENT)
        )
        _record_check(checks, reasons, "key_revocation", rev_reason is None, rev_reason, revocation)

        validity = _key_validity_at(trusted, now_unix)
        val_reason = (
            _s.REASON_KEY_NOT_YET_VALID if validity == "not_yet_valid"
            else (_s.REASON_KEY_EXPIRED if validity == "expired" else None)
        )
        _record_check(checks, reasons, "key_validity_window", val_reason is None, val_reason)

    return _s.VerificationReport(
        disposition=_s.DISPOSITION_ACCEPT if not reasons else _s.DISPOSITION_REJECT,
        freshness=freshness,
        reasons=reasons,
        checks=checks,
        receipt_digest=receipt_digest,
        key_id=body["key_id"],
        spki_key_id=body["spki_key_id"],
        trust_snapshot_id=snapshot["snapshot_id"],
        trust_snapshot_version=snapshot["version"],
        signature_valid=signature_valid,
        artifact_matches=artifact_matches,
        binding_mismatches=binding_mismatches,
        revocation=revocation,
    )


def verify_direct(
    receipt_json: bytes | bytearray | memoryview | str | Mapping[str, Any],
    artifact_bytes: bytes | bytearray | memoryview,
    expected_binding: Mapping[str, Any] | None,
    trust_snapshot: bytes | bytearray | memoryview | str | Mapping[str, Any],
    now_unix: int,
) -> _s.VerificationReport:
    """Verify a direct `SignedSessionReceipt` offline per §7 (non-short-circuiting)."""
    _validate_verify_inputs(artifact_bytes, now_unix)
    receipt = _s._parse_signed_session_receipt(
        _j._decode_strict_json_object(receipt_json, "SignedSessionReceipt")
    )
    snapshot = _s._parse_trust_snapshot(_j._decode_strict_json_object(trust_snapshot, "TrustSnapshot"))

    body, sig = receipt["body"], receipt["signature"]
    reasons: list[str] = []
    checks: list[_s.CheckResult] = []
    signing_msg, receipt_digest = _evaluate_body_check(body, reasons, checks)
    trusted = _find_trusted_key(snapshot, body["key_id"])

    alg_matches = body["signature_algorithm"] == sig["algorithm"] and (
        trusted is None or body["signature_algorithm"] == trusted["algorithm"]
    )
    _record_check(checks, reasons, "algorithm_binding", alg_matches, _s.REASON_ALGORITHM_MISMATCH)

    key_id_matches = body["key_id"] == sig["key_id"] and (
        trusted is None
        or (body["key_id"] == trusted["key_id"] and body["spki_key_id"] == trusted["spki_key_id"])
    )
    _record_check(checks, reasons, "key_id_binding", key_id_matches, _s.REASON_KEY_ID_MISMATCH)

    signature_valid = False
    if trusted is None:
        _record_check(checks, reasons, "signature", False, _s.REASON_UNKNOWN_KEY)
    else:
        sig_expected_len = _c._expected_sig_len(sig["algorithm"])
        if (
            signing_msg is not None
            and sig_expected_len is not None
            and sig["algorithm"] == trusted["algorithm"]
            and len(sig["signature"]) == sig_expected_len * 2
        ):
            try:
                sig_bytes = bytes.fromhex(sig["signature"])
            except ValueError:
                sig_bytes = b""
            signature_valid = _c._verify_trusted_sig(
                trusted["algorithm"], trusted["public_key"], trusted["key_id"], signing_msg, sig_bytes
            )
        _record_check(checks, reasons, "signature", signature_valid, _s.REASON_SIGNATURE_INVALID)

    return _finalize_report(
        receipt_digest=receipt_digest, body=body, artifact_bytes=artifact_bytes,
        expected_binding=expected_binding, snapshot=snapshot, trusted=trusted,
        signature_valid=signature_valid, now_unix=now_unix, reasons=reasons, checks=checks,
    )


def verify_dsse(
    envelope_json: bytes | bytearray | memoryview | str | Mapping[str, Any],
    artifact_bytes: bytes | bytearray | memoryview,
    expected_binding: Mapping[str, Any] | None,
    trust_snapshot: bytes | bytearray | memoryview | str | Mapping[str, Any],
    now_unix: int,
) -> _s.VerificationReport:
    """Verify a DSSE-wrapped in-toto Statement v1 session receipt offline per §7."""
    _validate_verify_inputs(artifact_bytes, now_unix)
    envelope = _s._parse_signature_envelope(
        _j._decode_strict_json_object(envelope_json, "DsseEnvelope"), "DsseEnvelope", "keyid"
    )
    if envelope["payloadType"] != _s.IN_TOTO_PAYLOAD_TYPE:
        raise ValueError(f"unexpected DSSE payloadType {envelope['payloadType']!r}")
    payload_bytes = _c._decode_base64_strict(envelope["payload"], "DsseEnvelope.payload")
    stmt = _s._parse_in_toto_statement(_j._decode_strict_json_object(payload_bytes, "InTotoSessionStatement"))
    snapshot = _s._parse_trust_snapshot(_j._decode_strict_json_object(trust_snapshot, "TrustSnapshot"))

    body = stmt["predicate"]
    reasons: list[str] = []
    checks: list[_s.CheckResult] = []
    env_ok = _s._statement_envelope_valid(stmt)
    _, receipt_digest = _evaluate_body_check(
        body, reasons, checks, envelope_ok=env_ok,
        envelope_err=None if env_ok else "invalid in-toto statement envelope or subject digest",
    )

    trusted = _find_trusted_key(snapshot, body["key_id"])
    alg_ok = trusted is None or body["signature_algorithm"] == trusted["algorithm"]
    spki_ok = trusted is None or body["spki_key_id"] == trusted["spki_key_id"]
    _record_check(checks, reasons, "algorithm_binding", alg_ok, _s.REASON_ALGORITHM_MISMATCH)

    sig_entry = next((e for e in envelope["signatures"] if e["keyid"] == body["key_id"]), None)
    key_id_ok = spki_ok and (trusted is None or sig_entry is not None or len(envelope["signatures"]) == 0)
    _record_check(checks, reasons, "key_id_binding", key_id_ok, _s.REASON_KEY_ID_MISMATCH)

    pae = _c.dsse_pae(envelope["payloadType"], payload_bytes)
    signature_valid = False
    if trusted is None:
        _record_check(checks, reasons, "signature", False, _s.REASON_UNKNOWN_KEY)
    elif len(envelope["signatures"]) > _s.MAX_ENVELOPE_SIGNATURES:
        _record_check(checks, reasons, "signature", False, _s.REASON_SIGNATURE_INVALID)
    elif sig_entry is None:
        sig_reason = _s.REASON_SIGNATURE_INVALID if not envelope["signatures"] else _s.REASON_KEY_ID_MISMATCH
        _record_check(checks, reasons, "signature", False, sig_reason)
    else:
        if (
            body["signature_algorithm"] in _s.SUPPORTED_SIGNATURE_ALGORITHMS
            and body["signature_algorithm"] == trusted["algorithm"]
        ):
            try:
                sig_bytes = _c._decode_base64_strict(sig_entry["sig"], "DsseSignature.sig")
            except ValueError:
                sig_bytes = b""
            signature_valid = _c._verify_trusted_sig(
                trusted["algorithm"], trusted["public_key"], trusted["key_id"], pae, sig_bytes
            )
        _record_check(checks, reasons, "signature", signature_valid, _s.REASON_SIGNATURE_INVALID)

    return _finalize_report(
        receipt_digest=receipt_digest, body=body, artifact_bytes=artifact_bytes,
        expected_binding=expected_binding, snapshot=snapshot, trusted=trusted,
        signature_valid=signature_valid, now_unix=now_unix, reasons=reasons, checks=checks,
    )


def _check_key_entry_identity(key: Mapping[str, Any], label: str, seen_ids: set[str]) -> _c.ParsedPublicKey:
    key_id = key["key_id"]
    if not key["algorithm"].strip():
        raise ValueError(f"{label} {key_id!r} has empty algorithm")
    parsed_key = _c.parse_public_key(key["public_key"])
    if parsed_key.key_id != key_id:
        raise ValueError(f"{label} {key_id!r} does not match derived key_id {parsed_key.key_id!r}")
    if key_id in seen_ids:
        raise ValueError(f"duplicate {label}_id {key_id!r}")
    seen_ids.add(key_id)
    return parsed_key


def _validate_trust_root_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    parsed = _s._parse_trust_root_policy(policy)
    threshold, root_keys = parsed["threshold"], parsed["root_keys"]
    if threshold < 1 or threshold > len(root_keys):
        raise ValueError(f"invalid trust root policy threshold {threshold} for {len(root_keys)} root keys")
    seen: set[str] = set()
    for rk in root_keys:
        _check_key_entry_identity(rk, "root key", seen)
    return parsed


def _validate_trust_snapshot_invariants(snapshot: Mapping[str, Any]) -> None:
    seen_ids: set[str] = set()
    seen_spki: set[str] = set()
    for key in snapshot["keys"]:
        valid_until = key.get("valid_until_unix")
        if valid_until is not None and valid_until < key["valid_from_unix"]:
            raise ValueError(f"trusted key {key['key_id']!r} has valid_until_unix < valid_from_unix")
        if key["revocation"] not in _s._REVOCATION_STATUSES:
            raise ValueError(f"trusted key {key['key_id']!r} has invalid revocation {key['revocation']!r}")
        parsed_key = _check_key_entry_identity(key, "trusted key", seen_ids)
        if parsed_key.spki_key_id != key["spki_key_id"]:
            raise ValueError(
                f"trusted key {key['key_id']!r} does not match derived spki_key_id {parsed_key.spki_key_id!r}"
            )
        if key["spki_key_id"] in seen_spki:
            raise ValueError(f"duplicate trusted spki_key_id {key['spki_key_id']!r}")
        seen_spki.add(key["spki_key_id"])


def verify_signed_trust_snapshot(
    envelope_json: bytes | bytearray | memoryview | str | Mapping[str, Any],
    trust_root_policy: Mapping[str, Any],
) -> dict[str, Any]:
    """Verify a k-of-n DSSE `SignedTrustSnapshot` against `trust_root_policy` per §6.1."""
    _c._require_cryptography()
    policy = _validate_trust_root_policy(_j._decode_strict_json_object(trust_root_policy, "TrustRootPolicy"))
    envelope = _s._parse_signature_envelope(
        _j._decode_strict_json_object(envelope_json, "SignedTrustSnapshot"), "SignedTrustSnapshot", "key_id"
    )
    if envelope["payloadType"] != _s.TRUST_SNAPSHOT_PAYLOAD_TYPE:
        raise ValueError(f"unexpected DSSE payloadType {envelope['payloadType']!r}")
    if len(envelope["signatures"]) > _s.MAX_ENVELOPE_SIGNATURES:
        raise ValueError(
            f"too many snapshot signatures: {len(envelope['signatures'])} > {_s.MAX_ENVELOPE_SIGNATURES}"
        )

    payload_bytes = _c._decode_base64_strict(envelope["payload"], "SignedTrustSnapshot.payload")
    pae = _c.dsse_pae(envelope["payloadType"], payload_bytes)
    root_by_id = {rk["key_id"]: rk for rk in policy["root_keys"]}
    verified_signers: set[str] = set()
    for entry in envelope["signatures"]:
        key_id = entry["key_id"]
        if key_id in verified_signers:
            continue
        root_key = root_by_id.get(key_id)
        if root_key is None or root_key["algorithm"] not in _s.SUPPORTED_SIGNATURE_ALGORITHMS:
            continue
        try:
            sig_bytes = _c._decode_base64_strict(entry["sig"], "SnapshotSignature.sig")
        except ValueError:
            continue
        if _c._verify_trusted_sig(root_key["algorithm"], root_key["public_key"], root_key["key_id"], pae, sig_bytes):
            verified_signers.add(key_id)

    if len(verified_signers) < policy["threshold"]:
        raise ValueError(
            f"snapshot signature threshold not met: required {policy['threshold']}, verified {len(verified_signers)}"
        )

    snapshot = _s._parse_trust_snapshot(_j._decode_strict_json_object(payload_bytes, "TrustSnapshot"))
    _validate_trust_snapshot_invariants(snapshot)
    return snapshot
