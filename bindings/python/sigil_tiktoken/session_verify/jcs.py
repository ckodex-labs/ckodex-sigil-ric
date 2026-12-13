"""Restricted RFC 8785 JCS canonicalization and strict JSON object decoding."""

from __future__ import annotations

import json
import re
from typing import Any, Mapping

MAX_SAFE_INTEGER = (1 << 53) - 1

_JCS_SPECIAL_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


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


def _parse_strict_json(
    raw: bytes | bytearray | memoryview | str,
    context: str,
    *,
    utf8_error: str,
) -> Any:
    if isinstance(raw, (bytes, bytearray, memoryview)):
        try:
            text = bytes(raw).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError(utf8_error) from exc
    elif isinstance(raw, str):
        _validate_utf8_str(raw, context)
        text = raw
    else:
        raise TypeError(f"{context}: expected bytes or str, got {type(raw).__name__}")
    return json.loads(
        text,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
        parse_int=_parse_safe_int,
    )


def canonicalize_json_bytes(raw: bytes | bytearray | memoryview | str) -> bytes:
    """Parse raw JSON text/bytes under SIGIL's restricted JCS profile and emit canonical UTF-8."""
    parsed = _parse_strict_json(raw, "jcs", utf8_error="jcs: invalid UTF-8")
    return canonicalize_json(parsed).encode("utf-8")


def _decode_strict_json_object(
    raw_or_mapping: bytes | bytearray | memoryview | str | Mapping[str, Any],
    context: str,
) -> dict[str, Any]:
    if isinstance(raw_or_mapping, Mapping):
        return dict(raw_or_mapping)
    if not isinstance(raw_or_mapping, (bytes, bytearray, memoryview, str)):
        raise TypeError(
            f"{context}: expected JSON bytes/str or dict, got {type(raw_or_mapping).__name__}"
        )
    parsed = _parse_strict_json(
        raw_or_mapping,
        context,
        utf8_error=f"{context}: invalid UTF-8 in JSON input",
    )
    if not isinstance(parsed, dict):
        raise ValueError(f"{context}: expected JSON object")
    return parsed
