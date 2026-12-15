"""Pytest suite for sigil_tiktoken.session_verify."""

from __future__ import annotations

import base64
import builtins
import copy
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
import pytest

from sigil_tiktoken import session_verify as sv


REPO_ROOT = Path(__file__).resolve().parents[3]
VECTORS_PATH = REPO_ROOT / "tests" / "fixtures" / "session" / "v2_vectors.json"


def _load_fixture() -> dict:
    with VECTORS_PATH.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _sign_p384_raw(private_key: ec.EllipticCurvePrivateKey, message: bytes) -> bytes:
    der_sig = private_key.sign(message, ec.ECDSA(hashes.SHA384()))
    r, s = decode_dss_signature(der_sig)
    return r.to_bytes(48, "big") + s.to_bytes(48, "big")


def _pub_pem(private_key: ec.EllipticCurvePrivateKey) -> str:
    return (
        private_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode("ascii")
    )


def _trusted_key_entry(private_key: ec.EllipticCurvePrivateKey) -> dict:
    pem = _pub_pem(private_key)
    key_id, spki_key_id = sv.derive_key_ids(pem)
    return {
        "key_id": key_id,
        "spki_key_id": spki_key_id,
        "algorithm": sv.ALGORITHM_ECDSA_P384_SHA384,
        "public_key": pem,
        "revocation": "good",
        "valid_from_unix": 1699999900,
        "valid_until_unix": 1700010000,
        "revoked_at_unix": None,
    }


def test_golden_vectors_direct_and_dsse() -> None:
    fixture = _load_fixture()
    vectors = fixture["vectors"]
    assert [v["name"] for v in vectors] == [
        "accept",
        "tampered_artifact",
        "revoked_key",
        "stale_snapshot",
    ]

    for vec in vectors:
        artifact = vec["artifact_utf8"].encode("utf-8")
        receipt_bytes = json.dumps(vec["receipt"]).encode("utf-8")
        dsse_bytes = json.dumps(vec["dsse_envelope"]).encode("utf-8")

        direct_report = sv.verify_direct(
            receipt_bytes,
            artifact,
            vec["expected_binding"],
            vec["trust_snapshot"],
            vec["now_unix"],
        )
        assert direct_report.disposition == vec["expected_disposition"]
        assert sorted(direct_report.reasons) == sorted(vec["expected_reasons"])
        assert len(direct_report.reasons) == len(set(direct_report.reasons))
        assert direct_report.receipt_digest is not None
        assert len(direct_report.receipt_digest) == 96
        assert direct_report.checks

        dsse_report = sv.verify_dsse(
            dsse_bytes,
            artifact,
            vec["expected_binding"],
            vec["trust_snapshot"],
            vec["now_unix"],
        )
        assert dsse_report.disposition == vec["expected_disposition"]
        assert sorted(dsse_report.reasons) == sorted(vec["expected_reasons"])
        assert len(dsse_report.reasons) == len(set(dsse_report.reasons))
        assert dsse_report.receipt_digest == direct_report.receipt_digest
        assert dsse_report.checks


def test_jcs_utf16_ordering_and_escapes() -> None:
    # UTF-16 code unit ordering: U+1F600 (0xD83D 0xDE00) sorts before U+E000 (0xE000).
    raw = '{\"\uE000\":1,\"\U0001F600\":2,\"a\":3}'.encode("utf-8")
    assert sv.canonicalize_json_bytes(raw) == '{"a":3,"\U0001F600":2,"\uE000":1}'.encode("utf-8")
    assert sv.canonicalize_json({"\uE000": 1, "\U0001F600": 2, "a": 3}) == (
        '{"a":3,"\U0001F600":2,"\uE000":1}'
    )

    # <, >, &, / must NOT be escaped; control chars use RFC 8785 §3.2.2.2; 0x7F and UTF-8 stay raw.
    esc_input = '{"s":"<>&/\\"\\\\\\b\\f\\n\\r\\t\\u001f\\u007fé"}'
    expected_esc = '{"s":"<>&/\\"\\\\\\b\\f\\n\\r\\t\\u001f\x7fé"}'
    assert sv.canonicalize_json_bytes(esc_input) == expected_esc.encode("utf-8")


def test_jcs_number_and_bool_edge_cases() -> None:
    assert sv.canonicalize_json([True, False, None, 0, sv.MAX_SAFE_INTEGER, -sv.MAX_SAFE_INTEGER]) == (
        "[true,false,null,0,9007199254740991,-9007199254740991]"
    )
    assert sv.canonicalize_json_bytes(b"[9007199254740991,-9007199254740991,-0]") == (
        b"[9007199254740991,-9007199254740991,0]"
    )
    assert sv.canonicalize_json({"flag": True, "num": 1, "zero": False}) == (
        '{"flag":true,"num":1,"zero":false}'
    )

    for bad_raw in (
        b"1.5",
        b"1.0",
        b"1e2",
        b"NaN",
        b"Infinity",
        b"-Infinity",
        b"9007199254740992",
        b"-9007199254740992",
        b"{} {}",
        b'"\xff"',
    ):
        with pytest.raises(ValueError):
            sv.canonicalize_json_bytes(bad_raw)

    for bad_val in (1.5, 1.0, float("nan"), float("inf"), 2**53, -(2**53), "\ud800"):
        with pytest.raises(ValueError):
            sv.canonicalize_json(bad_val)


def test_crypto_key_parsing_and_signature_bounds() -> None:
    fixture = _load_fixture()
    tk = fixture["vectors"][0]["trust_snapshot"]["keys"][0]

    parsed_pem = sv.parse_public_key(tk["public_key"])
    assert parsed_pem.key_id == tk["key_id"]
    assert parsed_pem.spki_key_id == tk["spki_key_id"]

    sec1_hex = parsed_pem.sec1.hex()
    parsed_sec1 = sv.parse_public_key(sec1_hex)
    assert parsed_sec1.key_id == tk["key_id"]
    assert parsed_sec1.spki_key_id == tk["spki_key_id"]

    # Reject off-curve SEC1 point.
    bad_sec1 = bytearray(parsed_pem.sec1)
    bad_sec1[-1] ^= 0x01
    with pytest.raises(ValueError):
        sv.parse_public_key(bytes(bad_sec1).hex())

    # Reject invalid length / non-P-384 PEM.
    with pytest.raises(ValueError):
        sv.parse_public_key("00")

    p256_priv = ec.generate_private_key(ec.SECP256R1())
    with pytest.raises(ValueError):
        sv.parse_public_key(_pub_pem(p256_priv))

    # Signature length and range bounds (r=0, s=0, r=n, len=95).
    assert not sv.verify_p384_signature(parsed_pem, b"msg", b"\x00" * 95)
    assert not sv.verify_p384_signature(parsed_pem, b"msg", b"\x00" * 96)
    order_bytes = sv.P384_ORDER.to_bytes(48, "big")
    one_bytes = (1).to_bytes(48, "big")
    assert not sv.verify_p384_signature(parsed_pem, b"msg", order_bytes + one_bytes)
    assert not sv.verify_p384_signature(parsed_pem, b"msg", one_bytes + order_bytes)


def test_missing_cryptography_raises_clear_import_error(monkeypatch: pytest.MonkeyPatch) -> None:
    fixture = _load_fixture()
    vec = fixture["vectors"][0]

    real_import = builtins.__import__

    def _blocked_import(name, globals=None, locals=None, fromlist=(), level=0):
        if name == "cryptography" or name.startswith("cryptography."):
            raise ImportError("No module named 'cryptography'")
        return real_import(name, globals, locals, fromlist, level)

    monkeypatch.setattr(builtins, "__import__", _blocked_import)
    for mod_name in list(sys.modules):
        if mod_name == "cryptography" or mod_name.startswith("cryptography."):
            monkeypatch.delitem(sys.modules, mod_name, raising=False)

    # Non-crypto JCS and PAE continue to work without cryptography.
    assert sv.canonicalize_json({"b": 2, "a": 1}) == '{"a":1,"b":2}'
    assert sv.dsse_pae("text/plain", b"hi") == b"DSSEv1 10 text/plain 2 hi"

    with pytest.raises(ImportError, match="pip install cryptography"):
        sv.verify_direct(
            vec["receipt"],
            vec["artifact_utf8"].encode("utf-8"),
            vec["expected_binding"],
            vec["trust_snapshot"],
            vec["now_unix"],
        )


def test_domain_separation_and_unknown_field_rejection() -> None:
    fixture = _load_fixture()
    vec = fixture["vectors"][0]
    artifact = vec["artifact_utf8"].encode("utf-8")

    # Mutate signing_domain to representation receipt domain ("sigil-receipt-v2") and sign with valid key.
    priv = ec.generate_private_key(ec.SECP384R1())
    tk = _trusted_key_entry(priv)
    snap = copy.deepcopy(vec["trust_snapshot"])
    snap["keys"] = [tk]

    bad_receipt = copy.deepcopy(vec["receipt"])
    bad_receipt["body"]["key_id"] = tk["key_id"]
    bad_receipt["body"]["spki_key_id"] = tk["spki_key_id"]
    bad_receipt["body"]["signing_domain"] = "sigil-receipt-v2"
    bad_receipt["signature"]["key_id"] = tk["key_id"]
    wrong_msg = b"sigil-receipt-v2\n" + sv.canonicalize_json(bad_receipt["body"]).encode("utf-8")
    bad_receipt["signature"]["signature"] = _sign_p384_raw(priv, wrong_msg).hex()

    report = sv.verify_direct(bad_receipt, artifact, vec["expected_binding"], snap, vec["now_unix"])
    assert report.disposition == "reject"
    assert sv.REASON_INVALID_BODY in report.reasons
    assert sv.REASON_SIGNATURE_INVALID in report.reasons

    # Unknown-field rejection across containers.
    extra_direct = copy.deepcopy(vec["receipt"])
    extra_direct["extra"] = 1
    with pytest.raises(ValueError, match="unknown field"):
        sv.verify_direct(extra_direct, artifact, vec["expected_binding"], vec["trust_snapshot"], vec["now_unix"])

    extra_body = copy.deepcopy(vec["receipt"])
    extra_body["body"]["extra"] = 1
    with pytest.raises(ValueError, match="unknown field"):
        sv.verify_direct(extra_body, artifact, vec["expected_binding"], vec["trust_snapshot"], vec["now_unix"])

    extra_attempt = copy.deepcopy(vec["receipt"])
    extra_attempt["body"]["attempt"]["extra"] = 1
    with pytest.raises(ValueError, match="unknown field"):
        sv.verify_direct(extra_attempt, artifact, vec["expected_binding"], vec["trust_snapshot"], vec["now_unix"])

    extra_sig = copy.deepcopy(vec["receipt"])
    extra_sig["signature"]["extra"] = 1
    with pytest.raises(ValueError, match="unknown field"):
        sv.verify_direct(extra_sig, artifact, vec["expected_binding"], vec["trust_snapshot"], vec["now_unix"])

    extra_dsse = copy.deepcopy(vec["dsse_envelope"])
    extra_dsse["extra"] = 1
    with pytest.raises(ValueError, match="unknown field"):
        sv.verify_dsse(extra_dsse, artifact, vec["expected_binding"], vec["trust_snapshot"], vec["now_unix"])


def test_structural_validation_rules() -> None:
    fixture = _load_fixture()
    base_body = copy.deepcopy(fixture["vectors"][0]["receipt"]["body"])
    sv.validate_body(base_body)

    # bool is not accepted for numeric fields.
    bool_ver = copy.deepcopy(base_body)
    bool_ver["receipt_version"] = True
    with pytest.raises(ValueError):
        sv.validate_body(bool_ver)

    # derivative requires parent.kind == "artifact"; original forbids parent.kind == "artifact".
    deriv = copy.deepcopy(base_body)
    deriv["attempt"]["artifact_role"] = "derivative"
    with pytest.raises(ValueError):
        sv.validate_body(deriv)
    deriv["attempt"]["parent"] = {"kind": "receipt", "digest": base_body["artifact_digest"]}
    with pytest.raises(ValueError):
        sv.validate_body(deriv)
    deriv["attempt"]["parent"] = {"kind": "artifact", "digest": base_body["artifact_digest"]}
    sv.validate_body(deriv)

    orig = copy.deepcopy(base_body)
    orig["attempt"]["parent"] = {"kind": "artifact", "digest": base_body["artifact_digest"]}
    with pytest.raises(ValueError):
        sv.validate_body(orig)
    orig["attempt"]["parent"] = {"kind": "receipt", "digest": base_body["artifact_digest"]}
    sv.validate_body(orig)

    # evidence_claims bounds (0 and 33 fail, 32 passes).
    empty_claims = copy.deepcopy(base_body)
    empty_claims["attempt"]["evidence_claims"] = []
    with pytest.raises(ValueError):
        sv.validate_body(empty_claims)

    claims_32 = copy.deepcopy(base_body)
    claims_32["attempt"]["evidence_claims"] = [base_body["attempt"]["evidence_claims"][0]] * 32
    sv.validate_body(claims_32)

    claims_33 = copy.deepcopy(base_body)
    claims_33["attempt"]["evidence_claims"] = [base_body["attempt"]["evidence_claims"][0]] * 33
    with pytest.raises(ValueError):
        sv.validate_body(claims_33)


def test_signed_trust_snapshot_k_of_n() -> None:
    k1 = ec.generate_private_key(ec.SECP384R1())
    k2 = ec.generate_private_key(ec.SECP384R1())
    k3 = ec.generate_private_key(ec.SECP384R1())

    tk1 = _trusted_key_entry(k1)
    pem1, pem2, pem3 = _pub_pem(k1), _pub_pem(k2), _pub_pem(k3)
    id1, _ = sv.derive_key_ids(pem1)
    id2, _ = sv.derive_key_ids(pem2)
    id3, _ = sv.derive_key_ids(pem3)

    policy = {
        "threshold": 2,
        "root_keys": [
            {"key_id": id1, "algorithm": sv.ALGORITHM_ECDSA_P384_SHA384, "public_key": pem1},
            {"key_id": id2, "algorithm": sv.ALGORITHM_ECDSA_P384_SHA384, "public_key": pem2},
            {"key_id": id3, "algorithm": sv.ALGORITHM_ECDSA_P384_SHA384, "public_key": pem3},
        ],
    }

    snapshot = {
        "snapshot_id": "snap-kofn-1",
        "version": 42,
        "issued_at_unix": 1700000000,
        "expires_unix": 1700010000,
        "max_age_secs": 3600,
        "keys": [tk1],
    }
    payload_bytes = sv.canonicalize_json(snapshot).encode("utf-8")
    payload_b64 = base64.b64encode(payload_bytes).decode("ascii")
    pae = sv.dsse_pae(sv.TRUST_SNAPSHOT_PAYLOAD_TYPE, payload_bytes)

    sig1 = base64.b64encode(_sign_p384_raw(k1, pae)).decode("ascii")
    sig3 = base64.b64encode(_sign_p384_raw(k3, pae)).decode("ascii")

    # 2-of-3 passes.
    env_2_of_3 = {
        "payloadType": sv.TRUST_SNAPSHOT_PAYLOAD_TYPE,
        "payload": payload_b64,
        "signatures": [
            {"key_id": id1, "sig": sig1},
            {"key_id": id3, "sig": sig3},
        ],
    }
    verified = sv.verify_signed_trust_snapshot(json.dumps(env_2_of_3), policy)
    assert verified["version"] == 42
    assert verified["snapshot_id"] == "snap-kofn-1"

    # Duplicate signature from 1 key MUST NOT satisfy 2-of-3.
    env_dup = {
        "payloadType": sv.TRUST_SNAPSHOT_PAYLOAD_TYPE,
        "payload": payload_b64,
        "signatures": [
            {"key_id": id1, "sig": sig1},
            {"key_id": id1, "sig": sig1},
        ],
    }
    with pytest.raises(ValueError, match="threshold not met"):
        sv.verify_signed_trust_snapshot(env_dup, policy)

    # 1 signature fails threshold 2.
    env_1 = {
        "payloadType": sv.TRUST_SNAPSHOT_PAYLOAD_TYPE,
        "payload": payload_b64,
        "signatures": [{"key_id": id1, "sig": sig1}],
    }
    with pytest.raises(ValueError, match="threshold not met"):
        sv.verify_signed_trust_snapshot(env_1, policy)


def test_key_validity_window_boundaries_and_non_short_circuiting() -> None:
    fixture = _load_fixture()
    vec = fixture["vectors"][0]
    artifact = vec["artifact_utf8"].encode("utf-8")

    # Key valid_from=1699999900, valid_until=1700010000; snapshot issued=1700000000, max_age=3600, expires=1700010000
    cases = [
        (1699999999, None, "not_yet_valid", "reject", [sv.REASON_TRUST_NOT_CURRENT]),
        (
            1699999899,
            None,
            "not_yet_valid",
            "reject",
            [sv.REASON_TRUST_NOT_CURRENT, sv.REASON_KEY_NOT_YET_VALID],
        ),
        (1700003600, None, "current", "accept", []),
        (
            1700010001,
            None,
            "expired",
            "reject",
            [sv.REASON_TRUST_EXPIRED, sv.REASON_KEY_EXPIRED],
        ),
        (1700000401, 1700000400, "current", "reject", [sv.REASON_KEY_EXPIRED]),
    ]
    for now_unix, override_until, want_freshness, want_disp, want_reasons in cases:
        snap = copy.deepcopy(vec["trust_snapshot"])
        if override_until is not None:
            snap["keys"][0]["valid_until_unix"] = override_until
        report = sv.verify_direct(
            vec["receipt"],
            artifact,
            vec["expected_binding"],
            snap,
            now_unix,
        )
        assert report.freshness == want_freshness
        assert report.disposition == want_disp
        assert sorted(report.reasons) == sorted(want_reasons)

    # Non-short-circuiting: wrong artifact + wrong binding + revoked key + stale snapshot.
    snap = copy.deepcopy(vec["trust_snapshot"])
    snap["keys"][0]["revocation"] = "revoked"
    report = sv.verify_dsse(
        vec["dsse_envelope"],
        b"wrong artifact",
        {"tenant_id": "wrong-tenant", "turn_id": "wrong-turn"},
        snap,
        1700003601,
    )
    assert report.disposition == "reject"
    assert report.binding_mismatches == ["tenant_id", "turn_id"]
    assert sorted(report.reasons) == sorted(
        [
            sv.REASON_ARTIFACT_MISMATCH,
            sv.REASON_BINDING_MISMATCH,
            sv.REASON_TRUST_NOT_CURRENT,
            sv.REASON_KEY_REVOKED,
        ]
    )


def test_package_exports_and_submodules() -> None:
    from sigil_tiktoken.session_verify import (
        CheckResult,
        ParsedPublicKey,
        VerificationReport,
        canonicalize_json,
        canonicalize_json_bytes,
        derive_key_ids,
        dsse_pae,
        parse_public_key,
        sha384_hex,
        validate_body,
        validate_outcome,
        verify_direct,
        verify_dsse,
        verify_p384_signature,
        verify_signed_trust_snapshot,
    )

    assert verify_direct is sv.verify_direct
    assert verify_dsse is sv.verify_dsse
    assert verify_signed_trust_snapshot is sv.verify_signed_trust_snapshot
    assert canonicalize_json is sv.canonicalize_json
    assert canonicalize_json_bytes is sv.canonicalize_json_bytes
    assert VerificationReport is sv.VerificationReport
    assert CheckResult is sv.CheckResult
    assert ParsedPublicKey is sv.ParsedPublicKey
    assert derive_key_ids is sv.derive_key_ids
    assert dsse_pae is sv.dsse_pae
    assert parse_public_key is sv.parse_public_key
    assert sha384_hex is sv.sha384_hex
    assert validate_body is sv.validate_body
    assert validate_outcome is sv.validate_outcome
    assert verify_p384_signature is sv.verify_p384_signature

    for symbol in sv.__all__:
        assert hasattr(sv, symbol), f"missing export {symbol}"


def test_session_verify_cli_module(tmp_path: Path) -> None:
    fixture = _load_fixture()
    accept_vec = fixture["vectors"][0]
    tampered_vec = fixture["vectors"][1]

    rcpt = tmp_path / "receipt.json"
    dsse = tmp_path / "receipt.dsse.json"
    art = tmp_path / "artifact.txt"
    snap = tmp_path / "snapshot.json"
    rcpt.write_text(json.dumps(accept_vec["receipt"]), encoding="utf-8")
    dsse.write_text(json.dumps(accept_vec["dsse_envelope"]), encoding="utf-8")
    art.write_bytes(accept_vec["artifact_utf8"].encode("utf-8"))
    snap.write_text(json.dumps(accept_vec["trust_snapshot"]), encoding="utf-8")

    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1])
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    base_cmd = [
        sys.executable,
        "-m",
        "sigil_tiktoken.session_verify",
        "verify-receipt",
        "--artifact",
        str(art),
        "--trust-snapshot",
        str(snap),
        "--now-unix",
        str(accept_vec["now_unix"]),
    ]
    for extra in ([], ["--dsse"]):
        rcpt_arg = dsse if extra else rcpt
        res = subprocess.run([*base_cmd, "--receipt", str(rcpt_arg), *extra], env=env, capture_output=True, text=True)
        assert res.returncode == 0, res.stderr
        assert json.loads(res.stdout)["disposition"] == "accept"

    bad_art = tmp_path / "bad.txt"
    bad_art.write_bytes(tampered_vec["artifact_utf8"].encode("utf-8"))
    bad = subprocess.run(
        [*base_cmd[:4], "--receipt", str(rcpt), "--artifact", str(bad_art), "--trust-snapshot", str(snap), "--now-unix", str(accept_vec["now_unix"])],
        env=env,
        capture_output=True,
        text=True,
    )
    assert bad.returncode == 1
    assert json.loads(bad.stdout)["reasons"] == ["artifact_mismatch"]


def test_expiry_precedence_and_signature_flood_rejection() -> None:
    fixture = _load_fixture()
    vec = fixture["vectors"][0]
    artifact = vec["artifact_utf8"].encode("utf-8")

    # expires_unix < now_unix < issued_at_unix -> expired must dominate issued_at_unix.
    skewed_snap = copy.deepcopy(vec["trust_snapshot"])
    skewed_snap["issued_at_unix"] = vec["now_unix"] + 100
    skewed_snap["expires_unix"] = vec["now_unix"] - 10
    report = sv.verify_direct(
        vec["receipt"],
        artifact,
        vec["expected_binding"],
        skewed_snap,
        vec["now_unix"],
    )
    assert report.freshness == "expired"
    assert sv.REASON_TRUST_EXPIRED in report.reasons

    flood_dsse = copy.deepcopy(vec["dsse_envelope"])
    flood_dsse["signatures"] = [flood_dsse["signatures"][0]] * 65
    flood_report = sv.verify_dsse(
        flood_dsse,
        artifact,
        vec["expected_binding"],
        vec["trust_snapshot"],
        vec["now_unix"],
    )
    assert not flood_report.signature_valid
    assert sv.REASON_SIGNATURE_INVALID in flood_report.reasons

    k1 = ec.generate_private_key(ec.SECP384R1())
    pem1 = _pub_pem(k1)
    id1, _ = sv.derive_key_ids(pem1)
    policy = {
        "threshold": 1,
        "root_keys": [
            {"key_id": id1, "algorithm": sv.ALGORITHM_ECDSA_P384_SHA384, "public_key": pem1}
        ],
    }
    snap_bytes = sv.canonicalize_json(vec["trust_snapshot"]).encode("utf-8")
    pae = sv.dsse_pae(sv.TRUST_SNAPSHOT_PAYLOAD_TYPE, snap_bytes)
    sig_b64 = base64.b64encode(_sign_p384_raw(k1, pae)).decode("ascii")
    flood_snap = {
        "payloadType": sv.TRUST_SNAPSHOT_PAYLOAD_TYPE,
        "payload": base64.b64encode(snap_bytes).decode("ascii"),
        "signatures": [{"key_id": id1, "sig": sig_b64}] * 65,
    }
    with pytest.raises(ValueError, match="too many snapshot signatures"):
        sv.verify_signed_trust_snapshot(flood_snap, policy)


def test_ml_dsa_65_and_87_vectors_direct_dsse_and_snapshot() -> None:
    pqc_path = REPO_ROOT / "tests" / "fixtures" / "session" / "v2_pqc_vectors.json"
    vectors = json.loads(pqc_path.read_text(encoding="utf-8"))["vectors"]
    assert [v["algorithm"] for v in vectors] == [sv.ALGORITHM_ML_DSA_65, sv.ALGORITHM_ML_DSA_87]

    for vec in vectors:
        artifact = vec["artifact_utf8"].encode("utf-8")
        snap = sv.verify_signed_trust_snapshot(vec["signed_trust_snapshot"], vec["trust_root_policy"])
        assert snap["snapshot_id"] == vec["trust_snapshot"]["snapshot_id"]

        direct_rep = sv.verify_direct(vec["receipt"], artifact, vec["expected_binding"], snap, vec["now_unix"])
        assert direct_rep.disposition == sv.DISPOSITION_ACCEPT, direct_rep.reasons
        assert direct_rep.signature_valid is True

        dsse_rep = sv.verify_dsse(vec["dsse_envelope"], artifact, vec["expected_binding"], snap, vec["now_unix"])
        assert dsse_rep.disposition == sv.DISPOSITION_ACCEPT, dsse_rep.reasons
        assert dsse_rep.signature_valid is True

        # Tampered direct signature fails closed.
        bad_rcpt = copy.deepcopy(vec["receipt"])
        sig_hex = bad_rcpt["signature"]["signature"]
        bad_rcpt["signature"]["signature"] = ("ff" if sig_hex[:2] != "ff" else "00") + sig_hex[2:]
        bad_rep = sv.verify_direct(bad_rcpt, artifact, vec["expected_binding"], snap, vec["now_unix"])
        assert bad_rep.disposition == sv.DISPOSITION_REJECT
        assert bad_rep.signature_valid is False
        assert sv.REASON_SIGNATURE_INVALID in bad_rep.reasons


def test_ml_dsa_fails_closed_without_libsigil(monkeypatch: pytest.MonkeyPatch) -> None:
    pqc_path = REPO_ROOT / "tests" / "fixtures" / "session" / "v2_pqc_vectors.json"
    vec = json.loads(pqc_path.read_text(encoding="utf-8"))["vectors"][0]
    from sigil_tiktoken.session_verify import crypto as sv_crypto

    monkeypatch.setattr(sv_crypto, "_load_ml_dsa_verify_fn", lambda: None)
    rep = sv.verify_direct(
        vec["receipt"],
        vec["artifact_utf8"].encode("utf-8"),
        vec["expected_binding"],
        vec["trust_snapshot"],
        vec["now_unix"],
    )
    assert rep.disposition == sv.DISPOSITION_REJECT
    assert rep.signature_valid is False
    assert sv.REASON_SIGNATURE_INVALID in rep.reasons



