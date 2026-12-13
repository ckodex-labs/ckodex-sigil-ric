"""Standalone offline verifier for SIGIL v2 Session Receipts, DSSE envelopes, and TrustSnapshots."""

from __future__ import annotations

import base64
import binascii
from dataclasses import dataclass, field
import hashlib
import json
import re
from typing import Any, Mapping

SESSION_RECEIPT_VERSION = 2
SESSION_SIGNING_DOMAIN = "sigil-session-receipt-v2"
DIGEST_ALGORITHM_SHA384 = "sha384"
ALGORITHM_ECDSA_P384_SHA384 = "ecdsa-p384-sha384"
IN_TOTO_PAYLOAD_TYPE = "application/vnd.in-toto+json"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
SESSION_PREDICATE_TYPE_V2 = "https://sigil.dev/session/receipt/v2"
TRUST_SNAPSHOT_PAYLOAD_TYPE = "application/vnd.sigil.trust-snapshot+json"
SESSION_ARTIFACT_SUBJECT_NAME = "session-artifact"

MAX_SAFE_INTEGER = (1 << 53) - 1
MAX_ID_LEN = 128
MAX_IDENTITY_LEN = 256
MAX_EVIDENCE_CLAIMS = 32
SHA384_HEX_LEN = 96
SHA256_HEX_LEN = 64
RAW_P384_SIGNATURE_LEN = 96
UNCOMPRESSED_P384_SEC1_LEN = 97
UNCOMPRESSED_P384_SEC1_HEX_LEN = UNCOMPRESSED_P384_SEC1_LEN * 2

P384_ORDER = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
)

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

_TERMINAL_STATUSES = frozenset(
    {"completed", "interrupted", "completion_unknown", "failed", "cancelled"}
)
_EVIDENCE_KINDS = frozenset(
    {
        "provider_signature_verified",
        "gateway_observed",
        "local_runtime_attested",
        "watermark_signal_only",
    }
)
_TRUST_TIERS = frozenset({"affirming", "warning", "contraindicated", "none"})
_REVOCATION_STATUSES = frozenset({REVOCATION_GOOD, REVOCATION_REVOKED, REVOCATION_UNKNOWN})

_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_LOWER_HEX_64_RE = re.compile(r"^[0-9a-f]{64}$")
_LOWER_HEX_96_RE = re.compile(r"^[0-9a-f]{96}$")
_SEC1_HEX_194_RE = re.compile(r"^[0-9a-fA-F]{194}$")

_JCS_SPECIAL_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


@dataclass(frozen=True)
class ParsedPublicKey:
    """Validated ECDSA P-384 public key and its deterministic SIGIL identifiers."""

    public_key: Any
    sec1: bytes
    spki_der: bytes
    key_id: str
    spki_key_id: str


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


def _require_cryptography() -> tuple[Any, Any, Any, Any, type[Exception]]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    except ImportError as exc:
        raise ImportError(
            "cryptography is required for SIGIL P-384 signature verification; "
            "install it with `pip install cryptography` (or `pip install sigil-tiktoken[verify]`)"
        ) from exc
    return ec, serialization, encode_dss_signature, hashes, InvalidSignature


def _reject_float(token: str) -> Any:
    raise ValueError(f"jcs: non-integer numbers are outside the canonical profile: {token!r}")


def _reject_constant(token: str) -> Any:
    raise ValueError(f"jcs: non-finite JSON constant {token!r} is outside the canonical profile")


def _parse_safe_int(token: str) -> int:
    value = int(token)
    if abs(value) > MAX_SAFE_INTEGER:
        raise ValueError(f"jcs: integer magnitude exceeds 2^53 - 1: {token}")
    return value


def _validate_utf8_str(value: str, context: str) -> str:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{context}: invalid UTF-8 string (lone surrogate)") from exc
    return value


def _format_jcs_string(value: str) -> str:
    _validate_utf8_str(value, "jcs")
    out = ['"']
    for ch in value:
        escaped = _JCS_SPECIAL_ESCAPES.get(ch)
        if escaped is not None:
            out.append(escaped)
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _utf16_sort_key(key: str) -> bytes:
    try:
        return key.encode("utf-16-be")
    except UnicodeEncodeError as exc:
        raise ValueError("jcs: invalid UTF-16 object key (lone surrogate)") from exc


def canonicalize_json(value: Any) -> str:
    """Serialize a Python JSON value using SIGIL's restricted RFC 8785 JCS profile."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError(f"jcs: integer magnitude exceeds 2^53 - 1: {value}")
        return str(value)
    if isinstance(value, float):
        raise ValueError(f"jcs: non-integer float {value!r} is outside the canonical profile")
    if isinstance(value, str):
        return _format_jcs_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_json(item) for item in value) + "]"
    if isinstance(value, Mapping):
        items: list[tuple[bytes, str, Any]] = []
        for k, v in value.items():
            if not isinstance(k, str):
                raise ValueError(f"jcs: object key must be str, got {type(k).__name__}")
            items.append((_utf16_sort_key(k), k, v))
        items.sort(key=lambda entry: entry[0])
        members = [
            f"{_format_jcs_string(k)}:{canonicalize_json(v)}" for _, k, v in items
        ]
        return "{" + ",".join(members) + "}"
    raise ValueError(f"jcs: unsupported JSON value type {type(value).__name__}")


def canonicalize_json_bytes(raw: bytes | bytearray | memoryview | str) -> bytes:
    """Parse raw JSON text/bytes under SIGIL's restricted JCS profile and emit canonical UTF-8."""
    if isinstance(raw, (bytes, bytearray, memoryview)):
        try:
            text = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("jcs: invalid UTF-8") from exc
    elif isinstance(raw, str):
        _validate_utf8_str(raw, "jcs")
        text = raw
    else:
        raise TypeError(f"jcs: expected bytes or str, got {type(raw).__name__}")

    parsed = json.loads(
        text,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
        parse_int=_parse_safe_int,
    )
    return canonicalize_json(parsed).encode("utf-8")


def sha384_hex(data: bytes | bytearray | memoryview) -> str:
    """Compute the lowercase hexadecimal SHA-384 digest of data."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"expected bytes-like object, got {type(data).__name__}")
    return hashlib.sha384(data).hexdigest()


def dsse_pae(payload_type: str, payload: bytes | bytearray | memoryview) -> bytes:
    """Compute the DSSE v1 Pre-Authentication Encoding (PAE) for payload_type and payload."""
    if not isinstance(payload_type, str):
        raise TypeError(f"payload_type must be str, got {type(payload_type).__name__}")
    if not isinstance(payload, (bytes, bytearray, memoryview)):
        raise TypeError(f"payload must be bytes-like, got {type(payload).__name__}")
    pt_bytes = payload_type.encode("utf-8")
    payload_bytes = bytes(payload)
    header = f"DSSEv1 {len(pt_bytes)} ".encode("ascii") + pt_bytes + f" {len(payload_bytes)} ".encode("ascii")
    return header + payload_bytes


def parse_public_key(public_key: str) -> ParsedPublicKey:
    """Parse a NIST P-384 public key from SPKI PEM or 194-hex uncompressed SEC1 point."""
    ec, serialization, _, _, _ = _require_cryptography()
    if not isinstance(public_key, str):
        raise TypeError(f"public_key must be str, got {type(public_key).__name__}")
    trimmed = public_key.strip()
    if not trimmed:
        raise ValueError("empty public key")

    if "-----BEGIN PUBLIC KEY-----" in trimmed:
        if (
            not trimmed.startswith("-----BEGIN PUBLIC KEY-----")
            or not trimmed.endswith("-----END PUBLIC KEY-----")
            or trimmed.count("-----BEGIN ") != 1
            or trimmed.count("-----END ") != 1
        ):
            raise ValueError("invalid SPKI PEM block")
        try:
            pub = serialization.load_pem_public_key(trimmed.encode("utf-8"))
        except Exception as exc:
            raise ValueError(f"parse SPKI public key: {exc}") from exc
        if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(
            pub.curve, ec.SECP384R1
        ):
            raise ValueError("public key is not ECDSA P-384")
        sec1 = pub.public_bytes(
            serialization.Encoding.X962,
            serialization.PublicFormat.UncompressedPoint,
        )
        if len(sec1) != UNCOMPRESSED_P384_SEC1_LEN or sec1[0] != 0x04:
            raise ValueError("unexpected SEC1 encoding length")
    else:
        if not _SEC1_HEX_194_RE.fullmatch(trimmed):
            raise ValueError("SEC1 public key hex must be 194 hex characters")
        raw = bytes.fromhex(trimmed)
        if len(raw) != UNCOMPRESSED_P384_SEC1_LEN or raw[0] != 0x04:
            raise ValueError("invalid uncompressed P-384 SEC1 point")
        try:
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), raw)
        except Exception as exc:
            raise ValueError(f"invalid P-384 curve point: {exc}") from exc
        sec1 = raw

    spki_der = pub.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    key_id = hashlib.sha256(sec1).digest()[:8].hex()
    spki_key_id = hashlib.sha256(spki_der).hexdigest()
    return ParsedPublicKey(
        public_key=pub,
        sec1=sec1,
        spki_der=spki_der,
        key_id=key_id,
        spki_key_id=spki_key_id,
    )


def derive_key_ids(public_key: str) -> tuple[str, str]:
    """Return `(key_id, spki_key_id)` derived deterministically from `public_key`."""
    parsed = parse_public_key(public_key)
    return parsed.key_id, parsed.spki_key_id


def verify_p384_signature(
    public_key: Any,
    message: bytes | bytearray | memoryview,
    raw_sig: bytes | bytearray | memoryview,
) -> bool:
    """Verify a raw 96-byte (r || s) ECDSA P-384 / SHA-384 signature over `message`."""
    ec, _, encode_dss_signature, hashes, InvalidSignature = _require_cryptography()
    pub = public_key.public_key if isinstance(public_key, ParsedPublicKey) else public_key
    if not isinstance(pub, ec.EllipticCurvePublicKey) or not isinstance(pub.curve, ec.SECP384R1):
        return False
    if not isinstance(raw_sig, (bytes, bytearray, memoryview)):
        return False
    sig_bytes = bytes(raw_sig)
    if len(sig_bytes) != RAW_P384_SIGNATURE_LEN:
        return False
    r = int.from_bytes(sig_bytes[:48], "big")
    s = int.from_bytes(sig_bytes[48:], "big")
    if not (1 <= r < P384_ORDER and 1 <= s < P384_ORDER):
        return False
    der_sig = encode_dss_signature(r, s)
    try:
        pub.verify(der_sig, bytes(message), ec.ECDSA(hashes.SHA384()))
    except InvalidSignature:
        return False
    return True


def _decode_strict_json_object(
    raw_or_mapping: bytes | bytearray | memoryview | str | Mapping[str, Any],
    context: str,
) -> dict[str, Any]:
    if isinstance(raw_or_mapping, Mapping):
        return dict(raw_or_mapping)
    if isinstance(raw_or_mapping, (bytes, bytearray, memoryview)):
        try:
            text = bytes(raw_or_mapping).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(f"{context}: invalid UTF-8 in JSON input") from exc
    elif isinstance(raw_or_mapping, str):
        _validate_utf8_str(raw_or_mapping, context)
        text = raw_or_mapping
    else:
        raise TypeError(f"{context}: expected JSON bytes/str or dict, got {type(raw_or_mapping).__name__}")

    parsed = json.loads(
        text,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
        parse_int=_parse_safe_int,
    )
    if not isinstance(parsed, dict):
        raise ValueError(f"{context}: expected JSON object")
    return parsed


def _check_fields(
    obj: Any,
    *,
    required: set[str],
    optional: set[str],
    context: str,
) -> dict[str, Any]:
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


def _require_str(obj: Mapping[str, Any], key: str, context: str) -> str:
    val = obj[key]
    if not isinstance(val, str):
        raise ValueError(f"{context}.{key}: expected string")
    return _validate_utf8_str(val, f"{context}.{key}")


def _optional_str(obj: Mapping[str, Any], key: str, context: str) -> str | None:
    val = obj.get(key)
    if val is None:
        return None
    if not isinstance(val, str):
        raise ValueError(f"{context}.{key}: expected string or null")
    return _validate_utf8_str(val, f"{context}.{key}")


def _require_uint(obj: Mapping[str, Any], key: str, context: str) -> int:
    val = obj[key]
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > MAX_SAFE_INTEGER:
        raise ValueError(f"{context}.{key}: expected unsigned safe integer")
    return val


def _optional_uint(obj: Mapping[str, Any], key: str, context: str) -> int | None:
    val = obj.get(key)
    if val is None:
        return None
    if isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > MAX_SAFE_INTEGER:
        raise ValueError(f"{context}.{key}: expected unsigned safe integer or null")
    return val


def _require_list(obj: Mapping[str, Any], key: str, context: str) -> list[Any]:
    val = obj[key]
    if not isinstance(val, list):
        raise ValueError(f"{context}.{key}: expected array")
    return val


def _parse_receipt_signature(raw: Any, context: str) -> dict[str, str]:
    obj = _check_fields(
        raw,
        required={"algorithm", "key_id", "signature"},
        optional=set(),
        context=context,
    )
    return {
        "algorithm": _require_str(obj, "algorithm", context),
        "key_id": _require_str(obj, "key_id", context),
        "signature": _require_str(obj, "signature", context),
    }


def _parse_parent_ref(raw: Any, context: str) -> dict[str, str] | None:
    if raw is None:
        return None
    obj = _check_fields(raw, required={"kind", "digest"}, optional=set(), context=context)
    return {
        "kind": _require_str(obj, "kind", context),
        "digest": _require_str(obj, "digest", context),
    }


def _parse_evidence_claim(raw: Any, context: str) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={"kind", "verifier_id", "tier"},
        optional={"result_digest"},
        context=context,
    )
    return {
        "kind": _require_str(obj, "kind", context),
        "verifier_id": _require_str(obj, "verifier_id", context),
        "result_digest": _optional_str(obj, "result_digest", context),
        "tier": _require_str(obj, "tier", context),
    }


def _parse_attempt_outcome(raw: Any, context: str) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={
            "tenant_id",
            "session_id",
            "turn_id",
            "attempt_id",
            "artifact_role",
            "effective_input_digest",
            "model_id",
            "runtime_id",
            "terminal_status",
            "evidence_claims",
        },
        optional={"parent", "representation_receipt_digest"},
        context=context,
    )
    claims_raw = _require_list(obj, "evidence_claims", context)
    return {
        "tenant_id": _require_str(obj, "tenant_id", context),
        "session_id": _require_str(obj, "session_id", context),
        "turn_id": _require_str(obj, "turn_id", context),
        "attempt_id": _require_str(obj, "attempt_id", context),
        "artifact_role": _require_str(obj, "artifact_role", context),
        "effective_input_digest": _require_str(obj, "effective_input_digest", context),
        "model_id": _require_str(obj, "model_id", context),
        "runtime_id": _require_str(obj, "runtime_id", context),
        "terminal_status": _require_str(obj, "terminal_status", context),
        "parent": _parse_parent_ref(obj.get("parent"), f"{context}.parent"),
        "representation_receipt_digest": _optional_str(
            obj, "representation_receipt_digest", context
        ),
        "evidence_claims": [
            _parse_evidence_claim(c, f"{context}.evidence_claims[{i}]")
            for i, c in enumerate(claims_raw)
        ],
    }


def _parse_session_receipt_body(raw: Any, context: str) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={
            "receipt_version",
            "signing_domain",
            "digest_algorithm",
            "signature_algorithm",
            "key_id",
            "spki_key_id",
            "artifact_digest",
            "issued_at_unix",
            "attempt",
        },
        optional={"caller_identity"},
        context=context,
    )
    return {
        "receipt_version": _require_uint(obj, "receipt_version", context),
        "signing_domain": _require_str(obj, "signing_domain", context),
        "digest_algorithm": _require_str(obj, "digest_algorithm", context),
        "signature_algorithm": _require_str(obj, "signature_algorithm", context),
        "key_id": _require_str(obj, "key_id", context),
        "spki_key_id": _require_str(obj, "spki_key_id", context),
        "caller_identity": _optional_str(obj, "caller_identity", context),
        "artifact_digest": _require_str(obj, "artifact_digest", context),
        "issued_at_unix": _require_uint(obj, "issued_at_unix", context),
        "attempt": _parse_attempt_outcome(obj["attempt"], f"{context}.attempt"),
    }


def _parse_signed_session_receipt(raw: Any) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={"body", "signature"},
        optional=set(),
        context="SignedSessionReceipt",
    )
    return {
        "body": _parse_session_receipt_body(obj["body"], "SignedSessionReceipt.body"),
        "signature": _parse_receipt_signature(obj["signature"], "SignedSessionReceipt.signature"),
    }


def _parse_dsse_envelope(raw: Any) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={"payloadType", "payload", "signatures"},
        optional=set(),
        context="DsseEnvelope",
    )
    sigs_raw = _require_list(obj, "signatures", "DsseEnvelope")
    sigs: list[dict[str, str]] = []
    for i, item in enumerate(sigs_raw):
        sig_obj = _check_fields(
            item,
            required={"keyid", "sig"},
            optional=set(),
            context=f"DsseEnvelope.signatures[{i}]",
        )
        sigs.append(
            {
                "keyid": _require_str(sig_obj, "keyid", f"DsseEnvelope.signatures[{i}]"),
                "sig": _require_str(sig_obj, "sig", f"DsseEnvelope.signatures[{i}]"),
            }
        )
    return {
        "payloadType": _require_str(obj, "payloadType", "DsseEnvelope"),
        "payload": _require_str(obj, "payload", "DsseEnvelope"),
        "signatures": sigs,
    }


def _parse_in_toto_statement(raw: Any) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={"_type", "subject", "predicateType", "predicate"},
        optional=set(),
        context="InTotoSessionStatement",
    )
    subj_raw = _require_list(obj, "subject", "InTotoSessionStatement")
    subjects: list[dict[str, Any]] = []
    for i, item in enumerate(subj_raw):
        ctx = f"InTotoSessionStatement.subject[{i}]"
        s_obj = _check_fields(item, required={"name", "digest"}, optional=set(), context=ctx)
        d_obj = _check_fields(
            s_obj["digest"],
            required={"sha384"},
            optional=set(),
            context=f"{ctx}.digest",
        )
        subjects.append(
            {
                "name": _require_str(s_obj, "name", ctx),
                "digest": {"sha384": _require_str(d_obj, "sha384", f"{ctx}.digest")},
            }
        )
    return {
        "_type": _require_str(obj, "_type", "InTotoSessionStatement"),
        "subject": subjects,
        "predicateType": _require_str(obj, "predicateType", "InTotoSessionStatement"),
        "predicate": _parse_session_receipt_body(
            obj["predicate"], "InTotoSessionStatement.predicate"
        ),
    }


def _parse_trusted_key(raw: Any, context: str) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={
            "key_id",
            "spki_key_id",
            "algorithm",
            "public_key",
            "revocation",
            "valid_from_unix",
        },
        optional={"valid_until_unix", "revoked_at_unix"},
        context=context,
    )
    return {
        "key_id": _require_str(obj, "key_id", context),
        "spki_key_id": _require_str(obj, "spki_key_id", context),
        "algorithm": _require_str(obj, "algorithm", context),
        "public_key": _require_str(obj, "public_key", context),
        "revocation": _require_str(obj, "revocation", context),
        "valid_from_unix": _require_uint(obj, "valid_from_unix", context),
        "valid_until_unix": _optional_uint(obj, "valid_until_unix", context),
        "revoked_at_unix": _optional_uint(obj, "revoked_at_unix", context),
    }


def _parse_trust_snapshot(raw: Any) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={
            "snapshot_id",
            "version",
            "issued_at_unix",
            "expires_unix",
            "max_age_secs",
            "keys",
        },
        optional=set(),
        context="TrustSnapshot",
    )
    keys_raw = _require_list(obj, "keys", "TrustSnapshot")
    return {
        "snapshot_id": _require_str(obj, "snapshot_id", "TrustSnapshot"),
        "version": _require_uint(obj, "version", "TrustSnapshot"),
        "issued_at_unix": _require_uint(obj, "issued_at_unix", "TrustSnapshot"),
        "expires_unix": _require_uint(obj, "expires_unix", "TrustSnapshot"),
        "max_age_secs": _require_uint(obj, "max_age_secs", "TrustSnapshot"),
        "keys": [_parse_trusted_key(k, f"TrustSnapshot.keys[{i}]") for i, k in enumerate(keys_raw)],
    }


def _parse_signed_trust_snapshot(raw: Any) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={"payloadType", "payload", "signatures"},
        optional=set(),
        context="SignedTrustSnapshot",
    )
    sigs_raw = _require_list(obj, "signatures", "SignedTrustSnapshot")
    sigs: list[dict[str, str]] = []
    for i, item in enumerate(sigs_raw):
        ctx = f"SignedTrustSnapshot.signatures[{i}]"
        sig_obj = _check_fields(item, required={"key_id", "sig"}, optional=set(), context=ctx)
        sigs.append(
            {
                "key_id": _require_str(sig_obj, "key_id", ctx),
                "sig": _require_str(sig_obj, "sig", ctx),
            }
        )
    return {
        "payloadType": _require_str(obj, "payloadType", "SignedTrustSnapshot"),
        "payload": _require_str(obj, "payload", "SignedTrustSnapshot"),
        "signatures": sigs,
    }


def _parse_trust_root_policy(raw: Any) -> dict[str, Any]:
    obj = _check_fields(
        raw,
        required={"threshold", "root_keys"},
        optional=set(),
        context="TrustRootPolicy",
    )
    threshold = obj["threshold"]
    if isinstance(threshold, bool) or not isinstance(threshold, int):
        raise ValueError("TrustRootPolicy.threshold: expected integer")
    roots_raw = _require_list(obj, "root_keys", "TrustRootPolicy")
    root_keys: list[dict[str, str]] = []
    for i, item in enumerate(roots_raw):
        ctx = f"TrustRootPolicy.root_keys[{i}]"
        rk_obj = _check_fields(
            item,
            required={"key_id", "algorithm", "public_key"},
            optional=set(),
            context=ctx,
        )
        root_keys.append(
            {
                "key_id": _require_str(rk_obj, "key_id", ctx),
                "algorithm": _require_str(rk_obj, "algorithm", ctx),
                "public_key": _require_str(rk_obj, "public_key", ctx),
            }
        )
    return {"threshold": threshold, "root_keys": root_keys}


def _parse_expected_binding(raw: Mapping[str, Any] | None) -> dict[str, str | None]:
    if raw is None:
        return {"tenant_id": None, "session_id": None, "turn_id": None, "attempt_id": None}
    obj = _check_fields(
        raw,
        required=set(),
        optional={"tenant_id", "session_id", "turn_id", "attempt_id"},
        context="ExpectedBinding",
    )
    return {
        "tenant_id": _optional_str(obj, "tenant_id", "ExpectedBinding"),
        "session_id": _optional_str(obj, "session_id", "ExpectedBinding"),
        "turn_id": _optional_str(obj, "turn_id", "ExpectedBinding"),
        "attempt_id": _optional_str(obj, "attempt_id", "ExpectedBinding"),
    }


def _check_id(field_name: str, value: str) -> None:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise ValueError(f"{field_name}: must be 1..=128 chars in [A-Za-z0-9._:-]")


def _check_identity(field_name: str, value: str) -> None:
    if not isinstance(value, str):
        raise ValueError(f"{field_name}: expected string")
    raw = value.encode("utf-8")
    if len(raw) == 0 or len(raw) > MAX_IDENTITY_LEN:
        raise ValueError(f"{field_name}: length must be 1..=256 bytes")
    for b in raw:
        if b < 0x21 or b > 0x7E:
            raise ValueError(f"{field_name}: printable ASCII without spaces only")


def _check_sha384_hex(field_name: str, value: str) -> None:
    if not isinstance(value, str) or not _LOWER_HEX_96_RE.fullmatch(value):
        raise ValueError(f"{field_name}: must be 96 lowercase hex characters")


def _check_sha256_hex(field_name: str, value: str) -> None:
    if not isinstance(value, str) or not _LOWER_HEX_64_RE.fullmatch(value):
        raise ValueError(f"{field_name}: must be 64 lowercase hex characters")


def validate_outcome(outcome: Mapping[str, Any]) -> None:
    """Validate `AttemptOutcome` structural rules per §4.1."""
    parsed = _parse_attempt_outcome(outcome, "AttemptOutcome")
    _check_id("tenant_id", parsed["tenant_id"])
    _check_id("session_id", parsed["session_id"])
    _check_id("turn_id", parsed["turn_id"])
    _check_id("attempt_id", parsed["attempt_id"])
    _check_sha384_hex("effective_input_digest", parsed["effective_input_digest"])
    _check_identity("model_id", parsed["model_id"])
    _check_identity("runtime_id", parsed["runtime_id"])

    role = parsed["artifact_role"]
    if role not in ("original", "derivative"):
        raise ValueError(f"artifact_role: invalid role {role!r}")

    status = parsed["terminal_status"]
    if status not in _TERMINAL_STATUSES:
        raise ValueError(f"terminal_status: invalid status {status!r}")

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
    _check_id("key_id", parsed["key_id"])
    _check_sha256_hex("spki_key_id", parsed["spki_key_id"])
    if parsed["caller_identity"] is not None:
        _check_identity("caller_identity", parsed["caller_identity"])
    _check_sha384_hex("artifact_digest", parsed["artifact_digest"])
    validate_outcome(parsed["attempt"])


def _direct_signing_message(body: Mapping[str, Any]) -> bytes:
    canonical = canonicalize_json(body).encode("utf-8")
    return f"{SESSION_SIGNING_DOMAIN}\n".encode("ascii") + canonical


def _statement_envelope_valid(stmt: Mapping[str, Any]) -> bool:
    if stmt["_type"] != IN_TOTO_STATEMENT_TYPE:
        return False
    if stmt["predicateType"] != SESSION_PREDICATE_TYPE_V2:
        return False
    subjects = stmt["subject"]
    if len(subjects) != 1:
        return False
    subj = subjects[0]
    return (
        subj["name"] == SESSION_ARTIFACT_SUBJECT_NAME
        and subj["digest"]["sha384"] == stmt["predicate"]["artifact_digest"]
    )


def _decode_base64_strict(encoded: str, context: str) -> bytes:
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError(f"{context}: invalid standard Base64") from exc


def _add_reason(reasons: list[str], code: str) -> None:
    if code not in reasons:
        reasons.append(code)


def _snapshot_freshness(snapshot: Mapping[str, Any], now_unix: int) -> str:
    if now_unix < 0:
        return FRESHNESS_NOT_YET_VALID
    if now_unix > snapshot["expires_unix"]:
        return FRESHNESS_EXPIRED
    if now_unix < snapshot["issued_at_unix"]:
        return FRESHNESS_NOT_YET_VALID
    if now_unix - snapshot["issued_at_unix"] > snapshot["max_age_secs"]:
        return FRESHNESS_STALE
    return FRESHNESS_CURRENT


def _key_validity_at(key: Mapping[str, Any], now_unix: int) -> str:
    if now_unix < 0 or now_unix < key["valid_from_unix"]:
        return "not_yet_valid"
    valid_until = key.get("valid_until_unix")
    if valid_until is not None and now_unix > valid_until:
        return "expired"
    return "valid"


def _find_trusted_key(snapshot: Mapping[str, Any], key_id: str) -> dict[str, Any] | None:
    for key in snapshot["keys"]:
        if key["key_id"] == key_id:
            return key
    return None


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
    checks: list[CheckResult],
) -> VerificationReport:
    artifact_matches = sha384_hex(artifact_bytes) == body["artifact_digest"]
    if not artifact_matches:
        _add_reason(reasons, REASON_ARTIFACT_MISMATCH)
        checks.append(
            CheckResult(name="artifact_digest", passed=False, reason=REASON_ARTIFACT_MISMATCH)
        )
    else:
        checks.append(CheckResult(name="artifact_digest", passed=True))

    expected = _parse_expected_binding(expected_binding)
    attempt = body["attempt"]
    binding_mismatches: list[str] = []
    for field_name in ("tenant_id", "session_id", "turn_id", "attempt_id"):
        exp_val = expected[field_name]
        if exp_val is not None and exp_val != attempt[field_name]:
            binding_mismatches.append(field_name)
    if binding_mismatches:
        _add_reason(reasons, REASON_BINDING_MISMATCH)
        checks.append(
            CheckResult(
                name="expected_binding",
                passed=False,
                reason=REASON_BINDING_MISMATCH,
                detail=",".join(binding_mismatches),
            )
        )
    else:
        checks.append(CheckResult(name="expected_binding", passed=True))

    freshness = _snapshot_freshness(snapshot, now_unix)
    if freshness == FRESHNESS_EXPIRED:
        _add_reason(reasons, REASON_TRUST_EXPIRED)
        checks.append(
            CheckResult(
                name="snapshot_freshness",
                passed=False,
                reason=REASON_TRUST_EXPIRED,
                detail=freshness,
            )
        )
    elif freshness in (FRESHNESS_STALE, FRESHNESS_NOT_YET_VALID):
        _add_reason(reasons, REASON_TRUST_NOT_CURRENT)
        checks.append(
            CheckResult(
                name="snapshot_freshness",
                passed=False,
                reason=REASON_TRUST_NOT_CURRENT,
                detail=freshness,
            )
        )
    else:
        checks.append(CheckResult(name="snapshot_freshness", passed=True, detail=freshness))

    revocation: str | None = None
    if trusted is not None:
        revocation = trusted["revocation"]
        if revocation == REVOCATION_GOOD:
            checks.append(CheckResult(name="key_revocation", passed=True, detail=revocation))
        elif revocation == REVOCATION_REVOKED:
            _add_reason(reasons, REASON_KEY_REVOKED)
            checks.append(
                CheckResult(
                    name="key_revocation",
                    passed=False,
                    reason=REASON_KEY_REVOKED,
                    detail=revocation,
                )
            )
        else:
            _add_reason(reasons, REASON_TRUST_NOT_CURRENT)
            checks.append(
                CheckResult(
                    name="key_revocation",
                    passed=False,
                    reason=REASON_TRUST_NOT_CURRENT,
                    detail=revocation,
                )
            )

        validity = _key_validity_at(trusted, now_unix)
        if validity == "not_yet_valid":
            _add_reason(reasons, REASON_KEY_NOT_YET_VALID)
            checks.append(
                CheckResult(name="key_validity_window", passed=False, reason=REASON_KEY_NOT_YET_VALID)
            )
        elif validity == "expired":
            _add_reason(reasons, REASON_KEY_EXPIRED)
            checks.append(
                CheckResult(name="key_validity_window", passed=False, reason=REASON_KEY_EXPIRED)
            )
        else:
            checks.append(CheckResult(name="key_validity_window", passed=True))

    disposition = DISPOSITION_ACCEPT if not reasons else DISPOSITION_REJECT
    return VerificationReport(
        disposition=disposition,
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
) -> VerificationReport:
    """Verify a direct `SignedSessionReceipt` offline per §7 (non-short-circuiting)."""
    _require_cryptography()
    if isinstance(now_unix, bool) or not isinstance(now_unix, int):
        raise TypeError("now_unix must be int")
    if not isinstance(artifact_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("artifact_bytes must be bytes-like")

    receipt_obj = _decode_strict_json_object(receipt_json, "SignedSessionReceipt")
    receipt = _parse_signed_session_receipt(receipt_obj)
    snapshot = _parse_trust_snapshot(_decode_strict_json_object(trust_snapshot, "TrustSnapshot"))

    body = receipt["body"]
    sig = receipt["signature"]
    reasons: list[str] = []
    checks: list[CheckResult] = []

    body_ok = True
    body_err: str | None = None
    try:
        validate_body(body)
    except ValueError as exc:
        body_ok = False
        body_err = str(exc)

    signing_msg: bytes | None = None
    receipt_digest: str | None = None
    try:
        signing_msg = _direct_signing_message(body)
        receipt_digest = sha384_hex(signing_msg)
    except ValueError as exc:
        body_ok = False
        body_err = body_err or str(exc)

    if not body_ok:
        _add_reason(reasons, REASON_INVALID_BODY)
        checks.append(
            CheckResult(
                name="body_schema",
                passed=False,
                reason=REASON_INVALID_BODY,
                detail=body_err,
            )
        )
    else:
        checks.append(CheckResult(name="body_schema", passed=True))

    trusted = _find_trusted_key(snapshot, body["key_id"])

    alg_matches = body["signature_algorithm"] == sig["algorithm"] and (
        trusted is None or body["signature_algorithm"] == trusted["algorithm"]
    )
    if not alg_matches:
        _add_reason(reasons, REASON_ALGORITHM_MISMATCH)
        checks.append(
            CheckResult(name="algorithm_binding", passed=False, reason=REASON_ALGORITHM_MISMATCH)
        )
    else:
        checks.append(CheckResult(name="algorithm_binding", passed=True))

    key_id_matches = body["key_id"] == sig["key_id"] and (
        trusted is None
        or (body["key_id"] == trusted["key_id"] and body["spki_key_id"] == trusted["spki_key_id"])
    )
    if not key_id_matches:
        _add_reason(reasons, REASON_KEY_ID_MISMATCH)
        checks.append(
            CheckResult(name="key_id_binding", passed=False, reason=REASON_KEY_ID_MISMATCH)
        )
    else:
        checks.append(CheckResult(name="key_id_binding", passed=True))

    signature_valid = False
    if trusted is None:
        _add_reason(reasons, REASON_UNKNOWN_KEY)
        checks.append(CheckResult(name="signature", passed=False, reason=REASON_UNKNOWN_KEY))
    else:
        if (
            signing_msg is not None
            and sig["algorithm"] == ALGORITHM_ECDSA_P384_SHA384
            and trusted["algorithm"] == ALGORITHM_ECDSA_P384_SHA384
        ):
            sig_hex = sig["signature"]
            if len(sig_hex) == RAW_P384_SIGNATURE_LEN * 2:
                try:
                    sig_bytes = bytes.fromhex(sig_hex)
                except ValueError:
                    sig_bytes = b""
                if len(sig_bytes) == RAW_P384_SIGNATURE_LEN:
                    try:
                        parsed_key = parse_public_key(trusted["public_key"])
                    except ValueError:
                        parsed_key = None
                    if parsed_key is not None and parsed_key.key_id == trusted["key_id"]:
                        signature_valid = verify_p384_signature(parsed_key, signing_msg, sig_bytes)
        if not signature_valid:
            _add_reason(reasons, REASON_SIGNATURE_INVALID)
            checks.append(
                CheckResult(name="signature", passed=False, reason=REASON_SIGNATURE_INVALID)
            )
        else:
            checks.append(CheckResult(name="signature", passed=True))

    return _finalize_report(
        receipt_digest=receipt_digest,
        body=body,
        artifact_bytes=artifact_bytes,
        expected_binding=expected_binding,
        snapshot=snapshot,
        trusted=trusted,
        signature_valid=signature_valid,
        now_unix=now_unix,
        reasons=reasons,
        checks=checks,
    )


def verify_dsse(
    envelope_json: bytes | bytearray | memoryview | str | Mapping[str, Any],
    artifact_bytes: bytes | bytearray | memoryview,
    expected_binding: Mapping[str, Any] | None,
    trust_snapshot: bytes | bytearray | memoryview | str | Mapping[str, Any],
    now_unix: int,
) -> VerificationReport:
    """Verify a DSSE-wrapped in-toto Statement v1 session receipt offline per §7."""
    _require_cryptography()
    if isinstance(now_unix, bool) or not isinstance(now_unix, int):
        raise TypeError("now_unix must be int")
    if not isinstance(artifact_bytes, (bytes, bytearray, memoryview)):
        raise TypeError("artifact_bytes must be bytes-like")

    envelope = _parse_dsse_envelope(_decode_strict_json_object(envelope_json, "DsseEnvelope"))
    if envelope["payloadType"] != IN_TOTO_PAYLOAD_TYPE:
        raise ValueError(f"unexpected DSSE payloadType {envelope['payloadType']!r}")
    payload_bytes = _decode_base64_strict(envelope["payload"], "DsseEnvelope.payload")
    stmt = _parse_in_toto_statement(
        _decode_strict_json_object(payload_bytes, "InTotoSessionStatement")
    )
    snapshot = _parse_trust_snapshot(_decode_strict_json_object(trust_snapshot, "TrustSnapshot"))

    body = stmt["predicate"]
    reasons: list[str] = []
    checks: list[CheckResult] = []

    body_ok = True
    body_err: str | None = None
    if not _statement_envelope_valid(stmt):
        body_ok = False
        body_err = "invalid in-toto statement envelope or subject digest"
    try:
        validate_body(body)
    except ValueError as exc:
        body_ok = False
        body_err = body_err or str(exc)

    receipt_digest: str | None = None
    try:
        signing_msg = _direct_signing_message(body)
        receipt_digest = sha384_hex(signing_msg)
    except ValueError as exc:
        body_ok = False
        body_err = body_err or str(exc)

    if not body_ok:
        _add_reason(reasons, REASON_INVALID_BODY)
        checks.append(
            CheckResult(
                name="body_schema",
                passed=False,
                reason=REASON_INVALID_BODY,
                detail=body_err,
            )
        )
    else:
        checks.append(CheckResult(name="body_schema", passed=True))

    trusted = _find_trusted_key(snapshot, body["key_id"])
    alg_ok = True
    spki_ok = True
    if trusted is not None:
        if body["signature_algorithm"] != trusted["algorithm"]:
            alg_ok = False
            _add_reason(reasons, REASON_ALGORITHM_MISMATCH)
        if body["spki_key_id"] != trusted["spki_key_id"]:
            spki_ok = False
            _add_reason(reasons, REASON_KEY_ID_MISMATCH)

    checks.append(
        CheckResult(
            name="algorithm_binding",
            passed=alg_ok,
            reason=None if alg_ok else REASON_ALGORITHM_MISMATCH,
        )
    )

    sig_entry = next(
        (entry for entry in envelope["signatures"] if entry["keyid"] == body["key_id"]),
        None,
    )
    key_id_ok = spki_ok and (trusted is None or sig_entry is not None or len(envelope["signatures"]) == 0)
    if not key_id_ok:
        _add_reason(reasons, REASON_KEY_ID_MISMATCH)
    checks.append(
        CheckResult(
            name="key_id_binding",
            passed=key_id_ok,
            reason=None if key_id_ok else REASON_KEY_ID_MISMATCH,
        )
    )

    pae = dsse_pae(envelope["payloadType"], payload_bytes)
    signature_valid = False
    if trusted is None:
        _add_reason(reasons, REASON_UNKNOWN_KEY)
        checks.append(CheckResult(name="signature", passed=False, reason=REASON_UNKNOWN_KEY))
    elif sig_entry is None:
        if len(envelope["signatures"]) == 0:
            _add_reason(reasons, REASON_SIGNATURE_INVALID)
            checks.append(
                CheckResult(name="signature", passed=False, reason=REASON_SIGNATURE_INVALID)
            )
        else:
            checks.append(
                CheckResult(name="signature", passed=False, reason=REASON_KEY_ID_MISMATCH)
            )
    else:
        if (
            body["signature_algorithm"] == ALGORITHM_ECDSA_P384_SHA384
            and trusted["algorithm"] == ALGORITHM_ECDSA_P384_SHA384
        ):
            try:
                sig_bytes = _decode_base64_strict(sig_entry["sig"], "DsseSignature.sig")
            except ValueError:
                sig_bytes = b""
            if len(sig_bytes) == RAW_P384_SIGNATURE_LEN:
                try:
                    parsed_key = parse_public_key(trusted["public_key"])
                except ValueError:
                    parsed_key = None
                if parsed_key is not None and parsed_key.key_id == trusted["key_id"]:
                    signature_valid = verify_p384_signature(parsed_key, pae, sig_bytes)
        if not signature_valid:
            _add_reason(reasons, REASON_SIGNATURE_INVALID)
            checks.append(
                CheckResult(name="signature", passed=False, reason=REASON_SIGNATURE_INVALID)
            )
        else:
            checks.append(CheckResult(name="signature", passed=True))

    return _finalize_report(
        receipt_digest=receipt_digest,
        body=body,
        artifact_bytes=artifact_bytes,
        expected_binding=expected_binding,
        snapshot=snapshot,
        trusted=trusted,
        signature_valid=signature_valid,
        now_unix=now_unix,
        reasons=reasons,
        checks=checks,
    )


def _validate_trust_root_policy(policy: Mapping[str, Any]) -> dict[str, Any]:
    parsed = _parse_trust_root_policy(policy)
    threshold = parsed["threshold"]
    root_keys = parsed["root_keys"]
    if threshold < 1 or threshold > len(root_keys):
        raise ValueError(
            f"invalid trust root policy threshold {threshold} for {len(root_keys)} root keys"
        )
    seen: set[str] = set()
    for rk in root_keys:
        if not rk["algorithm"].strip():
            raise ValueError(f"root key {rk['key_id']!r} has empty algorithm")
        parsed_key = parse_public_key(rk["public_key"])
        if parsed_key.key_id != rk["key_id"]:
            raise ValueError(
                f"root key {rk['key_id']!r} does not match derived key_id {parsed_key.key_id!r}"
            )
        if rk["key_id"] in seen:
            raise ValueError(f"duplicate root key_id {rk['key_id']!r}")
        seen.add(rk["key_id"])
    return parsed


def _validate_trust_snapshot_invariants(snapshot: Mapping[str, Any]) -> None:
    seen_ids: set[str] = set()
    seen_spki: set[str] = set()
    for key in snapshot["keys"]:
        if not key["algorithm"].strip():
            raise ValueError(f"trusted key {key['key_id']!r} has empty algorithm")
        valid_until = key.get("valid_until_unix")
        if valid_until is not None and valid_until < key["valid_from_unix"]:
            raise ValueError(
                f"trusted key {key['key_id']!r} has valid_until_unix < valid_from_unix"
            )
        if key["revocation"] not in _REVOCATION_STATUSES:
            raise ValueError(
                f"trusted key {key['key_id']!r} has invalid revocation {key['revocation']!r}"
            )
        parsed_key = parse_public_key(key["public_key"])
        if parsed_key.key_id != key["key_id"]:
            raise ValueError(
                f"trusted key {key['key_id']!r} does not match derived key_id {parsed_key.key_id!r}"
            )
        if parsed_key.spki_key_id != key["spki_key_id"]:
            raise ValueError(
                f"trusted key {key['key_id']!r} does not match derived spki_key_id {parsed_key.spki_key_id!r}"
            )
        if key["key_id"] in seen_ids:
            raise ValueError(f"duplicate trusted key_id {key['key_id']!r}")
        seen_ids.add(key["key_id"])
        if key["spki_key_id"] in seen_spki:
            raise ValueError(f"duplicate trusted spki_key_id {key['spki_key_id']!r}")
        seen_spki.add(key["spki_key_id"])


def verify_signed_trust_snapshot(
    envelope_json: bytes | bytearray | memoryview | str | Mapping[str, Any],
    trust_root_policy: Mapping[str, Any],
) -> dict[str, Any]:
    """Verify a k-of-n DSSE `SignedTrustSnapshot` against `trust_root_policy` per §6.1."""
    _require_cryptography()
    policy = _validate_trust_root_policy(
        _decode_strict_json_object(trust_root_policy, "TrustRootPolicy")
    )
    envelope = _parse_signed_trust_snapshot(
        _decode_strict_json_object(envelope_json, "SignedTrustSnapshot")
    )
    if envelope["payloadType"] != TRUST_SNAPSHOT_PAYLOAD_TYPE:
        raise ValueError(f"unexpected DSSE payloadType {envelope['payloadType']!r}")

    payload_bytes = _decode_base64_strict(envelope["payload"], "SignedTrustSnapshot.payload")
    pae = dsse_pae(envelope["payloadType"], payload_bytes)

    root_by_id = {rk["key_id"]: rk for rk in policy["root_keys"]}
    verified_signers: set[str] = set()
    for entry in envelope["signatures"]:
        key_id = entry["key_id"]
        if key_id in verified_signers:
            continue
        root_key = root_by_id.get(key_id)
        if root_key is None or root_key["algorithm"] != ALGORITHM_ECDSA_P384_SHA384:
            continue
        try:
            sig_bytes = _decode_base64_strict(entry["sig"], "SnapshotSignature.sig")
        except ValueError:
            continue
        if len(sig_bytes) != RAW_P384_SIGNATURE_LEN:
            continue
        try:
            parsed_key = parse_public_key(root_key["public_key"])
        except ValueError:
            continue
        if parsed_key.key_id != root_key["key_id"]:
            continue
        if verify_p384_signature(parsed_key, pae, sig_bytes):
            verified_signers.add(key_id)

    if len(verified_signers) < policy["threshold"]:
        raise ValueError(
            f"snapshot signature threshold not met: required {policy['threshold']}, "
            f"verified {len(verified_signers)}"
        )

    snapshot = _parse_trust_snapshot(
        _decode_strict_json_object(payload_bytes, "TrustSnapshot")
    )
    _validate_trust_snapshot_invariants(snapshot)
    return snapshot


__all__ = [
    "ALGORITHM_ECDSA_P384_SHA384",
    "CheckResult",
    "DIGEST_ALGORITHM_SHA384",
    "DISPOSITION_ACCEPT",
    "DISPOSITION_REJECT",
    "FRESHNESS_CURRENT",
    "FRESHNESS_EXPIRED",
    "FRESHNESS_NOT_YET_VALID",
    "FRESHNESS_STALE",
    "IN_TOTO_PAYLOAD_TYPE",
    "IN_TOTO_STATEMENT_TYPE",
    "MAX_SAFE_INTEGER",
    "P384_ORDER",
    "ParsedPublicKey",
    "REASON_ALGORITHM_MISMATCH",
    "REASON_ARTIFACT_MISMATCH",
    "REASON_BINDING_MISMATCH",
    "REASON_INVALID_BODY",
    "REASON_KEY_EXPIRED",
    "REASON_KEY_ID_MISMATCH",
    "REASON_KEY_NOT_YET_VALID",
    "REASON_KEY_REVOKED",
    "REASON_SIGNATURE_INVALID",
    "REASON_TRUST_EXPIRED",
    "REASON_TRUST_NOT_CURRENT",
    "REASON_UNKNOWN_KEY",
    "REVOCATION_GOOD",
    "REVOCATION_REVOKED",
    "REVOCATION_UNKNOWN",
    "SESSION_ARTIFACT_SUBJECT_NAME",
    "SESSION_PREDICATE_TYPE_V2",
    "SESSION_RECEIPT_VERSION",
    "SESSION_SIGNING_DOMAIN",
    "TRUST_SNAPSHOT_PAYLOAD_TYPE",
    "VerificationReport",
    "canonicalize_json",
    "canonicalize_json_bytes",
    "derive_key_ids",
    "dsse_pae",
    "parse_public_key",
    "sha384_hex",
    "validate_body",
    "validate_outcome",
    "verify_direct",
    "verify_dsse",
    "verify_p384_signature",
    "verify_signed_trust_snapshot",
]
