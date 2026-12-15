"""Lazy cryptography loader, P-384 key parsing, SHA-384, and DSSE PAE primitives."""

from __future__ import annotations

import base64
import binascii
import ctypes
from dataclasses import dataclass
import hashlib
import re
from typing import Any

RAW_P384_SIGNATURE_LEN = 96
UNCOMPRESSED_P384_SEC1_LEN = 97
UNCOMPRESSED_P384_SEC1_HEX_LEN = UNCOMPRESSED_P384_SEC1_LEN * 2
ML_DSA_65_VERIFICATION_KEY_BYTES = 1952
ML_DSA_65_SIGNATURE_BYTES = 3309
ML_DSA_87_VERIFICATION_KEY_BYTES = 2592
ML_DSA_87_SIGNATURE_BYTES = 4627

_ML_DSA_65_SPKI_HEADER = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
_ML_DSA_87_SPKI_HEADER = bytes.fromhex("30820a32300b060960864801650304031303820a2100")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")

P384_ORDER = (
    0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFC7634D81F4372DDF581A0DB248B0A77AECEC196ACCC52973
)

_SEC1_HEX_194_RE = re.compile(r"^[0-9a-fA-F]{194}$")


@dataclass(frozen=True)
class ParsedPublicKey:
    """Validated ECDSA P-384 / ML-DSA public key and deterministic SIGIL identifiers."""

    public_key: Any
    sec1: bytes
    spki_der: bytes
    key_id: str
    spki_key_id: str
    algorithm: str = "ecdsa-p384-sha384"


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
    header = (
        f"DSSEv1 {len(pt_bytes)} ".encode("ascii")
        + pt_bytes
        + f" {len(payload_bytes)} ".encode("ascii")
    )
    return header + payload_bytes


def _decode_base64_strict(encoded: str, context: str) -> bytes:
    try:
        return base64.b64decode(encoded.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise ValueError(f"{context}: invalid standard Base64") from exc


def _parse_spki_pem_der(trimmed: str) -> bytes:
    if (
        not trimmed.startswith("-----BEGIN PUBLIC KEY-----")
        or not trimmed.endswith("-----END PUBLIC KEY-----")
        or trimmed.count("-----BEGIN ") != 1
        or trimmed.count("-----END ") != 1
    ):
        raise ValueError("invalid SPKI PEM block")
    inner = trimmed.removeprefix("-----BEGIN PUBLIC KEY-----").removesuffix("-----END PUBLIC KEY-----")
    b64 = "".join(inner.split())
    try:
        return base64.b64decode(b64.encode("ascii"), validate=True)
    except Exception as exc:
        raise ValueError(f"invalid SPKI PEM base64: {exc}") from exc


def _parse_ml_dsa_from_der_or_raw(trimmed: str) -> ParsedPublicKey | None:
    if "-----BEGIN PUBLIC KEY-----" in trimmed:
        der = _parse_spki_pem_der(trimmed)
        if der.startswith(_ML_DSA_65_SPKI_HEADER) and len(der) == len(_ML_DSA_65_SPKI_HEADER) + ML_DSA_65_VERIFICATION_KEY_BYTES:
            raw_vk = der[len(_ML_DSA_65_SPKI_HEADER):]
            return ParsedPublicKey(
                public_key=None, sec1=b"", spki_der=der,
                key_id=hashlib.sha384(raw_vk).digest()[:16].hex(),
                spki_key_id=hashlib.sha256(der).hexdigest(),
                algorithm="ml-dsa-65",
            )
        if der.startswith(_ML_DSA_87_SPKI_HEADER) and len(der) == len(_ML_DSA_87_SPKI_HEADER) + ML_DSA_87_VERIFICATION_KEY_BYTES:
            raw_vk = der[len(_ML_DSA_87_SPKI_HEADER):]
            return ParsedPublicKey(
                public_key=None, sec1=b"", spki_der=der,
                key_id=hashlib.sha384(raw_vk).digest()[:16].hex(),
                spki_key_id=hashlib.sha256(der).hexdigest(),
                algorithm="ml-dsa-87",
            )
        return None
    if not _HEX_RE.fullmatch(trimmed):
        return None
    if len(trimmed) == ML_DSA_65_VERIFICATION_KEY_BYTES * 2:
        raw_vk = bytes.fromhex(trimmed)
        der = _ML_DSA_65_SPKI_HEADER + raw_vk
        return ParsedPublicKey(
            public_key=None, sec1=b"", spki_der=der,
            key_id=hashlib.sha384(raw_vk).digest()[:16].hex(),
            spki_key_id=hashlib.sha256(der).hexdigest(),
            algorithm="ml-dsa-65",
        )
    if len(trimmed) == ML_DSA_87_VERIFICATION_KEY_BYTES * 2:
        raw_vk = bytes.fromhex(trimmed)
        der = _ML_DSA_87_SPKI_HEADER + raw_vk
        return ParsedPublicKey(
            public_key=None, sec1=b"", spki_der=der,
            key_id=hashlib.sha384(raw_vk).digest()[:16].hex(),
            spki_key_id=hashlib.sha256(der).hexdigest(),
            algorithm="ml-dsa-87",
        )
    return None


def parse_public_key(public_key: str) -> ParsedPublicKey:
    """Parse an ECDSA P-384, ML-DSA-65, or ML-DSA-87 public key from SPKI PEM or raw hex."""
    ec, serialization, _, _, _ = _require_cryptography()
    if not isinstance(public_key, str):
        raise TypeError(f"public_key must be str, got {type(public_key).__name__}")
    trimmed = public_key.strip()
    if not trimmed:
        raise ValueError("empty public key")

    ml_dsa = _parse_ml_dsa_from_der_or_raw(trimmed)
    if ml_dsa is not None:
        return ml_dsa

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
        algorithm="ecdsa-p384-sha384",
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


def _expected_sig_len(algorithm: str) -> int | None:
    if algorithm == "ecdsa-p384-sha384":
        return RAW_P384_SIGNATURE_LEN
    if algorithm == "ml-dsa-65":
        return ML_DSA_65_SIGNATURE_BYTES
    if algorithm == "ml-dsa-87":
        return ML_DSA_87_SIGNATURE_BYTES
    return None


def _load_ml_dsa_verify_fn() -> Any | None:
    try:
        from .. import _load_library
        lib = _load_library()
        fn = lib.sigil_verify_ml_dsa_spki
    except Exception:
        return None
    fn.argtypes = [
        ctypes.c_char_p, ctypes.c_size_t,
        ctypes.c_char_p, ctypes.c_size_t,
        ctypes.c_char_p, ctypes.c_size_t,
        ctypes.c_char_p, ctypes.c_size_t,
    ]
    fn.restype = ctypes.c_int
    return fn


def verify_ml_dsa_signature(
    algorithm: str,
    spki_der: bytes | bytearray | memoryview,
    message: bytes | bytearray | memoryview,
    raw_sig: bytes | bytearray | memoryview,
) -> bool:
    """Verify an ML-DSA-65 or ML-DSA-87 signature via native `libsigil` FFI (fail-closed if unavailable)."""
    expected_len = ML_DSA_65_SIGNATURE_BYTES if algorithm == "ml-dsa-65" else (
        ML_DSA_87_SIGNATURE_BYTES if algorithm == "ml-dsa-87" else None
    )
    if expected_len is None or len(raw_sig) != expected_len:
        return False
    fn = _load_ml_dsa_verify_fn()
    if fn is None:
        return False
    alg_b = algorithm.encode("ascii")
    spki_b = bytes(spki_der)
    msg_b = bytes(message)
    sig_b = bytes(raw_sig)
    res = fn(
        alg_b, len(alg_b),
        spki_b, len(spki_b),
        msg_b, len(msg_b),
        sig_b, len(sig_b),
    )
    return res == 0


def _verify_trusted_sig(
    algorithm: str,
    public_key_str: str,
    expected_key_id: str,
    message: bytes,
    sig_bytes: bytes,
) -> bool:
    """Parse a trusted key, check key_id and algorithm, and verify a signature."""
    expected_len = _expected_sig_len(algorithm)
    if expected_len is None or len(sig_bytes) != expected_len:
        return False
    try:
        parsed_key = parse_public_key(public_key_str)
    except ValueError:
        return False
    if parsed_key.key_id != expected_key_id or parsed_key.algorithm != algorithm:
        return False
    if algorithm == "ecdsa-p384-sha384":
        return verify_p384_signature(parsed_key, message, sig_bytes)
    return verify_ml_dsa_signature(algorithm, parsed_key.spki_der, message, sig_bytes)


def _verify_trusted_p384_sig(
    public_key_str: str,
    expected_key_id: str,
    message: bytes,
    sig_bytes: bytes,
) -> bool:
    return _verify_trusted_sig("ecdsa-p384-sha384", public_key_str, expected_key_id, message, sig_bytes)
