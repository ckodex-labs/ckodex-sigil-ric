"""Schema types, constants, structural parsers, and strict §4.1 validators."""

from __future__ import annotations

from dataclasses import dataclass, field
import re
from typing import Any, Mapping

from .jcs import MAX_SAFE_INTEGER, _validate_utf8_str

SESSION_RECEIPT_VERSION = 2
SESSION_SIGNING_DOMAIN = "sigil-session-receipt-v2"
DIGEST_ALGORITHM_SHA384 = "sha384"
ALGORITHM_ECDSA_P384_SHA384 = "ecdsa-p384-sha384"
ALGORITHM_ML_DSA_65 = "ml-dsa-65"
ALGORITHM_ML_DSA_87 = "ml-dsa-87"
SUPPORTED_SIGNATURE_ALGORITHMS = frozenset({
    ALGORITHM_ECDSA_P384_SHA384,
    ALGORITHM_ML_DSA_65,
    ALGORITHM_ML_DSA_87,
})
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SESSION_PREDICATE_TYPE_V2 = "https://sigil.dev/session/receipt/v2"
TRUST_SNAPSHOT_PAYLOAD_TYPE = "application/vnd.sigil.trust-snapshot+json"
SESSION_ARTIFACT_SUBJECT_NAME = "session-artifact"

MAX_ID_LEN = 128
MAX_IDENTITY_LEN = 256
MAX_EVIDENCE_CLAIMS = 32
MAX_ENVELOPE_SIGNATURES = 64
SHA384_HEX_LEN = 96
SHA256_HEX_LEN = 64

DISPOSITION_ACCEPT = "accept"
DISPOSITION_REJECT = "reject"
FRESHNESS_CURRENT = "current"
FRESHNESS_EXPIRED = "expired"
FRESHNESS_NOT_YET_VALID = "not_yet_valid"
FRESHNESS_STALE = "stale"
REVOCATION_GOOD = "good"
REVOCATION_REVOKED = "revoked"
REVOCATION_UNKNOWN = "unknown"

REASON_INVALID_BODY = "invalid_body"
REASON_ALGORITHM_MISMATCH = "algorithm_mismatch"
REASON_KEY_ID_MISMATCH = "key_id_mismatch"
REASON_UNKNOWN_KEY = "unknown_key"
REASON_SIGNATURE_INVALID = "signature_invalid"
REASON_ARTIFACT_MISMATCH = "artifact_mismatch"
REASON_BINDING_MISMATCH = "binding_mismatch"
REASON_TRUST_EXPIRED = "trust_expired"
REASON_TRUST_NOT_CURRENT = "trust_not_current"
REASON_KEY_REVOKED = "key_revoked"
REASON_KEY_NOT_YET_VALID = "key_not_yet_valid"
REASON_KEY_EXPIRED = "key_expired"

_TERMINAL_STATUSES = frozenset({"completed", "interrupted", "completion_unknown", "failed", "cancelled"})
_EVIDENCE_KINDS = frozenset({
    "provider_signature_verified", "gateway_observed", "local_runtime_attested", "watermark_signal_only",
})
_TRUST_TIERS = frozenset({"affirming", "warning", "contraindicated", "none"})
_REVOCATION_STATUSES = frozenset({REVOCATION_GOOD, REVOCATION_REVOKED, REVOCATION_UNKNOWN})

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_LOWER_HEX_96_RE = re.compile(r"^[0-9a-f]{96}$")


@dataclass(frozen=True)
class CheckResult:
    """Result of an individual non-short-circuiting §7 verification check."""

    name: str
    passed: bool
    reason: str | None = None
    detail: str | None = None


@dataclass(frozen=True)
class VerificationReport:
    """Non-short-circuiting verification outcome for a SIGIL v2 session receipt."""

    disposition: str
    freshness: str
    reasons: list[str]
    checks: list[CheckResult]
    receipt_digest: str | None = None
    key_id: str = ""
    spki_key_id: str = ""
    trust_snapshot_id: str = ""
    trust_snapshot_version: int = 0
    signature_valid: bool = False
    artifact_matches: bool = False
    binding_mismatches: list[str] = field(default_factory=list)
    revocation: str | None = None


def _check_fields(obj: Any, *, required: set[str], optional: set[str], context: str) -> dict[str, Any]:
    if not isinstance(obj, Mapping):
        raise ValueError(f"{context}: expected JSON object")
    keys = set(obj.keys())
    unknown = keys - (required | optional)
    if unknown:
        raise ValueError(f"{context}: unknown field(s): {', '.join(sorted(unknown))}")
    missing = required - keys
    if missing:
        raise ValueError(f"{context}: missing required field(s): {', '.join(sorted(missing))}")
    return dict(obj)


def _get_str(obj: Mapping[str, Any], key: str, context: str, *, required: bool) -> str | None:
    val = obj[key] if required else obj.get(key)
    if val is None and not required:
        return None
    if not isinstance(val, str):
        raise ValueError(f"{context}.{key}: expected string{'' if required else ' or null'}")
    return _validate_utf8_str(val, f"{context}.{key}")


def _get_uint(obj: Mapping[str, Any], key: str, context: str, *, required: bool) -> int | None:
    val = obj[key] if required else obj.get(key)
    if val is None and not required:
        return None
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > MAX_SAFE_INTEGER:
        raise ValueError(f"{context}.{key}: expected unsigned safe integer{'' if required else ' or null'}")
    return val


def _require_list(obj: Mapping[str, Any], key: str, context: str) -> list[Any]:
    val = obj[key]
    if not isinstance(val, list):
        raise ValueError(f"{context}.{key}: expected array")
    return val


def _parse_record(
    raw: Any,
    context: str,
    *,
    req_str: tuple[str, ...] = (),
    opt_str: tuple[str, ...] = (),
    req_uint: tuple[str, ...] = (),
    opt_uint: tuple[str, ...] = (),
    extra_req: set[str] | None = None,
    extra_opt: set[str] | None = None,
) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required=set(req_str) | set(req_uint) | (extra_req or set()),
        optional=set(opt_str) | set(opt_uint) | (extra_opt or set()),
        context=context,
    )
    out: dict[str, Any] = {k: _get_str(obj, k, context, required=True) for k in req_str}
    out.update({k: _get_str(obj, k, context, required=False) for k in opt_str})
    out.update({k: _get_uint(obj, k, context, required=True) for k in req_uint})
    out.update({k: _get_uint(obj, k, context, required=False) for k in opt_uint})
    out.update({k: obj[k] for k in (extra_req or ())})
    out.update({k: obj.get(k) for k in (extra_opt or ())})
    return out


def _parse_attempt_outcome(raw: Any, context: str) -> dict[str, Any]:
    out = _parse_record(
        raw, context,
        req_str=(
            "tenant_id", "session_id", "turn_id", "attempt_id", "artifact_role",
            "effective_input_digest", "model_id", "runtime_id", "terminal_status",
        ),
        opt_str=("representation_receipt_digest",),
        extra_req={"evidence_claims"},
        extra_opt={"parent"},
    )
    claims_raw = _require_list(out, "evidence_claims", context)
    parent = out["parent"]
    out["parent"] = None if parent is None else _parse_record(parent, f"{context}.parent", req_str=("kind", "digest"))
    out["evidence_claims"] = [
        _parse_record(c, f"{context}.evidence_claims[{i}]", req_str=("kind", "verifier_id", "tier"), opt_str=("result_digest",))
        for i, c in enumerate(claims_raw)
    ]
    return out


def _parse_session_receipt_body(raw: Any, context: str) -> dict[str, Any]:
    out = _parse_record(
        raw, context,
        req_str=("signing_domain", "digest_algorithm", "signature_algorithm", "key_id", "spki_key_id", "artifact_digest"),
        opt_str=("caller_identity",),
        req_uint=("receipt_version", "issued_at_unix"),
        extra_req={"attempt"},
    )
    out["attempt"] = _parse_attempt_outcome(out["attempt"], f"{context}.attempt")
    return out


def _parse_signed_session_receipt(raw: Any) -> dict[str, Any]:
    obj = _check_fields(raw, required={"body", "signature"}, optional=set(), context="SignedSessionReceipt")
    return {
        "body": _parse_session_receipt_body(obj["body"], "SignedSessionReceipt.body"),
        "signature": _parse_record(obj["signature"], "SignedSessionReceipt.signature", req_str=("algorithm", "key_id", "signature")),
    }


def _parse_signature_envelope(raw: Any, context: str, sig_key_field: str) -> dict[str, Any]:
    out = _parse_record(raw, context, req_str=("payloadType", "payload"), extra_req={"signatures"})
    sigs_raw = _require_list(out, "signatures", context)
    out["signatures"] = [
        _parse_record(item, f"{context}.signatures[{i}]", req_str=(sig_key_field, "sig"))
        for i, item in enumerate(sigs_raw)
    ]
    return out


def _parse_in_toto_statement(raw: Any) -> dict[str, Any]:
    out = _parse_record(
        raw, "InTotoSessionStatement", req_str=("_type", "predicateType"), extra_req={"subject", "predicate"}
    )
    subj_raw = _require_list(out, "subject", "InTotoSessionStatement")
    subjects: list[dict[str, Any]] = []
    for i, item in enumerate(subj_raw):
        ctx = f"InTotoSessionStatement.subject[{i}]"
        s_obj = _parse_record(item, ctx, req_str=("name",), extra_req={"digest"})
        s_obj["digest"] = _parse_record(s_obj["digest"], f"{ctx}.digest", req_str=("sha384",))
        subjects.append(s_obj)
    out["subject"] = subjects
    out["predicate"] = _parse_session_receipt_body(out["predicate"], "InTotoSessionStatement.predicate")
    return out


def _parse_trust_snapshot(raw: Any) -> dict[str, Any]:
    out = _parse_record(
        raw, "TrustSnapshot", req_str=("snapshot_id",),
        req_uint=("version", "issued_at_unix", "expires_unix", "max_age_secs"), extra_req={"keys"},
    )
    keys_raw = _require_list(out, "keys", "TrustSnapshot")
    out["keys"] = [
        _parse_record(
            k, f"TrustSnapshot.keys[{i}]",
            req_str=("key_id", "spki_key_id", "algorithm", "public_key", "revocation"),
            req_uint=("valid_from_unix",), opt_uint=("valid_until_unix", "revoked_at_unix"),
        )
        for i, k in enumerate(keys_raw)
    ]
    return out


def _parse_trust_root_policy(raw: Any) -> dict[str, Any]:
    obj = _check_fields(raw, required={"threshold", "root_keys"}, optional=set(), context="TrustRootPolicy")
    threshold = obj["threshold"]
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise ValueError("TrustRootPolicy.threshold: expected integer")
    roots_raw = _require_list(obj, "root_keys", "TrustRootPolicy")
    root_keys = [
        _parse_record(item, f"TrustRootPolicy.root_keys[{i}]", req_str=("key_id", "algorithm", "public_key"))
        for i, item in enumerate(roots_raw)
    ]
    return {"threshold": threshold, "root_keys": root_keys}


def _parse_expected_binding(raw: Mapping[str, Any] | None) -> dict[str, str | None]:
    if raw is None:
        return {"tenant_id": None, "session_id": None, "turn_id": None, "attempt_id": None}
    return _parse_record(raw, "ExpectedBinding", opt_str=("tenant_id", "session_id", "turn_id", "attempt_id"))


def _check_sha384_hex(field_name: str, value: str) -> None:
    if not isinstance(value, str) or not _LOWER_HEX_96_RE.fullmatch(value):
        raise ValueError(f"{field_name}: must be 96 lowercase hex characters")

def _check_identity(field_name: str, value: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{field_name}: expected string")
    raw = value.encode("utf-8")
    if len(raw) == 0 or len(raw) > MAX_IDENTITY_LEN:
        raise ValueError(f"{field_name}: length must be 1..=256 bytes")
    for b in raw:
        if b < 0x21 or b > 0x7E:
            raise ValueError(f"{field_name}: printable ASCII without spaces only")

def validate_outcome(outcome: Mapping[str, Any]) -> None:
    """Validate `AttemptOutcome` structural rules per §4.1."""
    parsed = _parse_attempt_outcome(outcome, "AttemptOutcome")
    for key in ("tenant_id", "session_id", "turn_id", "attempt_id"):
        if not isinstance(parsed[key], str) or not _ID_RE.fullmatch(parsed[key]):
            raise ValueError(f"{key}: must be 1..=128 chars in [A-Za-z0-9._:-]")
    _check_sha384_hex("effective_input_digest", parsed["effective_input_digest"])
    _check_identity("model_id", parsed["model_id"])
    _check_identity("runtime_id", parsed["runtime_id"])

    role = parsed["artifact_role"]
    if role not in ("original", "derivative"):
        raise ValueError(f"artifact_role: invalid role {role!r}")
    if parsed["terminal_status"] not in _TERMINAL_STATUSES:
        raise ValueError(f"terminal_status: invalid status {parsed['terminal_status']!r}")

    parent = parsed["parent"]
    if parent is not None:
        if parent["kind"] not in ("receipt", "artifact"):
            raise ValueError(f"parent.kind: invalid kind {parent['kind']!r}")
        _check_sha384_hex("parent.digest", parent["digest"])
    if parsed["representation_receipt_digest"] is not None:
        _check_sha384_hex("representation_receipt_digest", parsed["representation_receipt_digest"])

    if role == "derivative":
        if parent is None or parent["kind"] != "artifact":
            raise ValueError("lineage: derivative must have parent.kind == 'artifact'")
    elif parent is not None and parent["kind"] == "artifact":
        raise ValueError("lineage: original artifact cannot have parent.kind == 'artifact'")

    claims = parsed["evidence_claims"]
    if not claims:
        raise ValueError("evidence_claims: must be non-empty")
    if len(claims) > MAX_EVIDENCE_CLAIMS:
        raise ValueError("evidence_claims: at most 32 claims allowed")
    for claim in claims:
        if claim["kind"] not in _EVIDENCE_KINDS:
            raise ValueError(f"evidence_claims.kind: invalid kind {claim['kind']!r}")
        _check_identity("evidence_claims.verifier_id", claim["verifier_id"])
        if claim["result_digest"] is not None:
            _check_sha384_hex("evidence_claims.result_digest", claim["result_digest"])
        if claim["tier"] not in _TRUST_TIERS:
            raise ValueError(f"evidence_claims.tier: invalid tier {claim['tier']!r}")

def validate_body(body: Mapping[str, Any]) -> None:
    """Validate `SessionReceiptBody` structural rules per §4.1."""
    parsed = _parse_session_receipt_body(body, "SessionReceiptBody")
    if parsed["receipt_version"] != SESSION_RECEIPT_VERSION:
        raise ValueError(f"receipt_version: unsupported version {parsed['receipt_version']}")
    if parsed["signing_domain"] != SESSION_SIGNING_DOMAIN:
        raise ValueError(f"signing_domain: unexpected domain {parsed['signing_domain']!r}")
    if parsed["digest_algorithm"] != DIGEST_ALGORITHM_SHA384:
        raise ValueError(f"digest_algorithm: must be {DIGEST_ALGORITHM_SHA384!r}")
    _check_identity("signature_algorithm", parsed["signature_algorithm"])
    if not isinstance(parsed["key_id"], str) or not _ID_RE.fullmatch(parsed["key_id"]):
        raise ValueError("key_id: must be 1..=128 chars in [A-Za-z0-9._:-]")
    if not isinstance(parsed["spki_key_id"], str) or not _LOWER_HEX_64_RE.fullmatch(parsed["spki_key_id"]):
        raise ValueError("spki_key_id: must be 64 lowercase hex characters")
    if parsed["caller_identity"] is not None:
        _check_identity("caller_identity", parsed["caller_identity"])
    _check_sha384_hex("artifact_digest", parsed["artifact_digest"])
    validate_outcome(parsed["attempt"])


def _statement_envelope_valid(stmt: Mapping[str, Any]) -> bool:
    if stmt["_type"] != IN_TOTO_STATEMENT_TYPE or stmt["predicateType"] != SESSION_PREDICATE_TYPE_V2:
        return False
    subjects = stmt["subject"]
    if len(subjects) != 1:
        return False
    subj = subjects[0]
    return (
        subj["name"] == SESSION_ARTIFACT_SUBJECT_NAME
        and subj["digest"]["sha384"] == stmt["predicate"]["artifact_digest"]
    )
