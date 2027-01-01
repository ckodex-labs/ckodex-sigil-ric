#!/usr/bin/env python3
"""Live 3-language interoperability harness for SIGIL v2 session evidence.

Exercises Rust (`sigil-cli`), Go (`sigil-verify-session`), and Python
(`python3 -m sigil_tiktoken.session_verify`) end to end against:
  1. Encrypted P-384 root & signer key generation + k-of-n DSSE SignedTrustSnapshot
     creation (`trust init`, `trust add-key`, `trust sign`, `trust revoke`) +
     `sigil-cli doctor` check, verified identically by Rust, Go, and Python.
  2. Golden v2 session receipt verification (accept, tampered_artifact, revoked_key)
     across Rust (direct), Go (direct + DSSE), and Python (direct + DSSE), asserting
     identical dispositions and reason codes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


ROOT = Path(__file__).resolve().parents[1]


def _run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    allowed_codes: tuple[int, ...] = (0,),
) -> subprocess.CompletedProcess[str]:
    merged_env = os.environ.copy()
    merged_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env:
        merged_env.update(env)
    proc = subprocess.run(
        cmd,
        cwd=str(cwd or ROOT),
        env=merged_env,
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in allowed_codes:
        raise RuntimeError(
            f"command failed (exit={proc.returncode}, expected {allowed_codes}): "
            f"{' '.join(cmd)}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}"
        )
    return proc


def _resolve_sigil_cli(explicit: str | None) -> Path:
    if explicit:
        path = Path(explicit).resolve()
        if not path.is_file():
            raise RuntimeError(f"--sigil-cli not found: {path}")
        return path
    candidates: list[Path] = []
    if env_dir := os.environ.get("CARGO_TARGET_DIR"):
        base = Path(env_dir)
        candidates.extend([base / "release" / "sigil-cli", base / "debug" / "sigil-cli"])
    candidates.extend([ROOT / "target" / "release" / "sigil-cli", ROOT / "target" / "debug" / "sigil-cli"])
    for cand in candidates:
        if cand.is_file():
            return cand
    _run(["cargo", "build", "-p", "sigil-cli", "--offline"])
    for cand in candidates:
        if cand.is_file():
            return cand
    raise RuntimeError("unable to locate or build sigil-cli binary")


def _sigil_json(proc: subprocess.CompletedProcess[str]) -> dict:
    data = json.loads(proc.stdout)
    return data["result"] if isinstance(data, dict) and "result" in data else data


def _spki_pem_key_id(pem_text: str) -> str:
    """Derive SIGIL 16-hex key_id from a P-384 SPKI PEM."""
    py_bindings = str(ROOT / "bindings" / "python")
    if py_bindings not in sys.path:
        sys.path.insert(0, py_bindings)
    from sigil_tiktoken.session_verify import parse_public_key

    return parse_public_key(pem_text).key_id


def _verify_trust_lifecycle(sigil_cli: Path, go_cli: Path, work: Path) -> None:
    pass_file = work / "passphrase.txt"
    pass_file.write_text("sigil-wave7-interop-passphrase\n", encoding="utf-8")

    keys: dict[str, tuple[Path, Path]] = {}
    for role in ("root1", "root2", "signer"):
        priv = work / f"{role}.priv.pem"
        pub = work / f"{role}.pub.pem"
        _run(
            [
                str(sigil_cli),
                "--format",
                "json",
                "keygen",
                "--out-private",
                str(priv),
                "--out-public",
                str(pub),
                "--encrypt-passphrase-file",
                str(pass_file),
            ]
        )
        keys[role] = (priv, pub)

    root_policy = {
        "threshold": 2,
        "root_keys": [
            {
                "key_id": _spki_pem_key_id(keys[role][1].read_text(encoding="utf-8")),
                "algorithm": "ecdsa-p384-sha384",
                "public_key": keys[role][1].read_text(encoding="utf-8"),
            }
            for role in ("root1", "root2")
        ],
    }
    policy_path = work / "trust_root.json"
    policy_path.write_text(json.dumps(root_policy, indent=2), encoding="utf-8")

    now_unix = int(time.time())
    unsigned_snap = work / "snapshot.unsigned.json"
    signed_snap_v1 = work / "snapshot.v1.signed.json"
    hwm_file = work / "hwm.json"

    _run(
        [
            str(sigil_cli),
            "--format",
            "json",
            "trust",
            "init",
            "--id",
            "interop-snap",
            "--version",
            "1",
            "--issued-at",
            str(now_unix),
            "--max-age",
            "3600",
            "--out",
            str(unsigned_snap),
        ]
    )
    add_res = _sigil_json(
        _run(
            [
                str(sigil_cli),
                "--format",
                "json",
                "trust",
                "add-key",
                "--snapshot",
                str(unsigned_snap),
                "--key-file",
                str(keys["signer"][1]),
            ]
        )
    )
    signer_key_id = add_res["key_id"]
    assert signer_key_id

    _run(
        [
            str(sigil_cli),
            "--format",
            "json",
            "--signing-key-passphrase-file",
            str(pass_file),
            "trust",
            "sign",
            "--snapshot",
            str(unsigned_snap),
            "--signing-key",
            str(keys["root1"][0]),
            "--signing-key",
            str(keys["root2"][0]),
            "--out",
            str(signed_snap_v1),
        ]
    )

    py_env = {"PYTHONPATH": str(ROOT / "bindings" / "python")}
    rust_v1 = _sigil_json(
        _run(
            [
                str(sigil_cli),
                "--format",
                "json",
                "trust",
                "verify",
                "--file",
                str(signed_snap_v1),
                "--trust-root",
                str(policy_path),
                "--hwm-file",
                str(hwm_file),
                "--now-unix",
                str(now_unix),
            ]
        )
    )
    go_v1 = json.loads(
        _run([str(go_cli), "verify-snapshot", "--file", str(signed_snap_v1), "--trust-root", str(policy_path)]).stdout
    )
    py_v1 = json.loads(
        _run(
            [
                sys.executable,
                "-m",
                "sigil_tiktoken.session_verify",
                "verify-snapshot",
                "--file",
                str(signed_snap_v1),
                "--trust-root",
                str(policy_path),
            ],
            env=py_env,
        ).stdout
    )
    for lang, out in (("rust", rust_v1), ("go", go_v1), ("python", py_v1)):
        assert out["valid"] is True, f"{lang} v1 trust verify failed: {out}"
        assert out["snapshot_id"] == "interop-snap" and out["version"] == 1
    assert go_v1["keys"][0]["key_id"] == signer_key_id
    assert py_v1["keys"][0]["key_id"] == signer_key_id

    doc_out = _sigil_json(
        _run(
            [
                str(sigil_cli),
                "--format",
                "json",
                "doctor",
                "--trust-snapshot",
                str(signed_snap_v1),
                "--trust-root",
                str(policy_path),
                "--now-unix",
                str(now_unix),
            ]
        )
    )
    assert doc_out["healthy"] is True, f"sigil-cli doctor unhealthy: {doc_out}"

    _run(
        [
            str(sigil_cli),
            "--format",
            "json",
            "trust",
            "revoke",
            "--snapshot",
            str(unsigned_snap),
            "--key-id",
            signer_key_id,
            "--revoked-at",
            str(now_unix + 1),
        ]
    )
    signed_snap_v2 = work / "snapshot.v2.signed.json"
    _run(
        [
            str(sigil_cli),
            "--format",
            "json",
            "--signing-key-passphrase-file",
            str(pass_file),
            "trust",
            "sign",
            "--snapshot",
            str(unsigned_snap),
            "--signing-key",
            str(keys["root1"][0]),
            "--signing-key",
            str(keys["root2"][0]),
            "--out",
            str(signed_snap_v2),
        ]
    )
    go_v2 = json.loads(
        _run([str(go_cli), "verify-snapshot", "--file", str(signed_snap_v2), "--trust-root", str(policy_path)]).stdout
    )
    py_v2 = json.loads(
        _run(
            [
                sys.executable,
                "-m",
                "sigil_tiktoken.session_verify",
                "verify-snapshot",
                "--file",
                str(signed_snap_v2),
                "--trust-root",
                str(policy_path),
            ],
            env=py_env,
        ).stdout
    )
    assert go_v2["version"] == 2 and go_v2["keys"][0]["revocation"] == "revoked"
    assert py_v2["version"] == 2 and py_v2["keys"][0]["revocation"] == "revoked"


def _verify_golden_vectors(sigil_cli: Path, go_cli: Path, work: Path) -> None:
    fixtures = json.loads((ROOT / "tests" / "fixtures" / "session" / "v2_vectors.json").read_text(encoding="utf-8"))
    by_name = {v["name"]: v for v in fixtures["vectors"]}
    py_env = {"PYTHONPATH": str(ROOT / "bindings" / "python")}

    for name in ("accept", "tampered_artifact", "revoked_key"):
        vec = by_name[name]
        vdir = work / f"vec_{name}"
        vdir.mkdir()
        rcpt_path = vdir / "receipt.json"
        dsse_path = vdir / "receipt.dsse.json"
        art_path = vdir / "artifact.txt"
        snap_path = vdir / "snapshot.json"
        rcpt_path.write_text(json.dumps(vec["receipt"]), encoding="utf-8")
        dsse_path.write_text(json.dumps(vec["dsse_envelope"]), encoding="utf-8")
        art_path.write_bytes(vec["artifact_utf8"].encode("utf-8"))
        snap_path.write_text(json.dumps(vec["trust_snapshot"]), encoding="utf-8")

        binding = vec["expected_binding"]
        binding_flags = [
            "--tenant",
            binding["tenant_id"],
            "--session",
            binding["session_id"],
            "--turn",
            binding["turn_id"],
            "--attempt",
            binding["attempt_id"],
            "--now-unix",
            str(vec["now_unix"]),
        ]
        expected_disp = vec["expected_disposition"]
        expected_code = 0 if expected_disp == "accept" else 1

        for dsse in (False, True):
            in_path = dsse_path if dsse else rcpt_path
            extra = ["--dsse"] if dsse else []
            rust_out = _sigil_json(
                _run(
                    [
                        str(sigil_cli),
                        "--format",
                        "json",
                        "verify-session-receipt",
                        "--receipt",
                        str(in_path),
                        "--artifact",
                        str(art_path),
                        "--trust-snapshot",
                        str(snap_path),
                        *extra,
                        *binding_flags,
                    ],
                    allowed_codes=(expected_code,),
                )
            )
            rust_reasons = [r["code"] for r in rust_out["reasons"]]
            assert rust_out["disposition"] == expected_disp, f"rust dsse={dsse} {name}: {rust_out}"
            assert rust_reasons == vec["expected_reasons"], f"rust dsse={dsse} {name}: {rust_reasons}"
            go_out = json.loads(
                _run(
                    [
                        str(go_cli),
                        "verify-receipt",
                        "--receipt",
                        str(in_path),
                        "--artifact",
                        str(art_path),
                        "--trust-snapshot",
                        str(snap_path),
                        *extra,
                        *binding_flags,
                    ],
                    allowed_codes=(expected_code,),
                ).stdout
            )
            py_out = json.loads(
                _run(
                    [
                        sys.executable,
                        "-m",
                        "sigil_tiktoken.session_verify",
                        "verify-receipt",
                        "--receipt",
                        str(in_path),
                        "--artifact",
                        str(art_path),
                        "--trust-snapshot",
                        str(snap_path),
                        *extra,
                        *binding_flags,
                    ],
                    env=py_env,
                    allowed_codes=(expected_code,),
                ).stdout
            )
            for lang, rep in (("go", go_out), ("python", py_out)):
                assert rep["disposition"] == expected_disp, f"{lang} dsse={dsse} {name}: {rep}"
                assert (rep["reasons"] or []) == vec["expected_reasons"], (
                    f"{lang} dsse={dsse} {name} reasons mismatch: {rep['reasons']} vs {vec['expected_reasons']}"
                )


def _resolve_libsigil() -> Path:
    if env_lib := os.environ.get("SIGIL_TIKTOKEN_LIB"):
        path = Path(env_lib).resolve()
        if path.is_file():
            return path
    names = ("libsigil.dylib", "libsigil.so")
    roots = [ROOT / "target" / "release", ROOT / "target" / "debug"]
    if env_dir := os.environ.get("CARGO_TARGET_DIR"):
        base = Path(env_dir)
        roots = [base / "release", base / "debug", *roots]
    for root in roots:
        for name in names:
            cand = root / name
            if cand.is_file():
                return cand
    _run(["cargo", "build", "-p", "sigil-ffi", "--release", "--offline"])
    _run(["bash", "scripts/build_ffi_shared.sh"])
    for root in roots:
        for name in names:
            cand = root / name
            if cand.is_file():
                return cand
    raise RuntimeError("unable to locate or build libsigil shared library")


def _verify_pqc_vectors(sigil_cli: Path, go_cli: Path, libsigil: Path, work: Path) -> None:
    fixtures = json.loads((ROOT / "tests" / "fixtures" / "session" / "v2_pqc_vectors.json").read_text(encoding="utf-8"))
    py_env = {"PYTHONPATH": str(ROOT / "bindings" / "python"), "SIGIL_TIKTOKEN_LIB": str(libsigil)}

    for vec in fixtures["vectors"]:
        alg = vec["algorithm"]
        vdir = work / f"pqc_{alg}"
        vdir.mkdir()
        rcpt_path = vdir / "receipt.json"
        dsse_path = vdir / "receipt.dsse.json"
        art_path = vdir / "artifact.txt"
        snap_path = vdir / "snapshot.json"
        signed_snap_path = vdir / "snapshot.signed.json"
        policy_path = vdir / "trust_root.json"
        hwm_path = vdir / "hwm.json"

        rcpt_path.write_text(json.dumps(vec["receipt"]), encoding="utf-8")
        dsse_path.write_text(json.dumps(vec["dsse_envelope"]), encoding="utf-8")
        art_path.write_bytes(vec["artifact_utf8"].encode("utf-8"))
        snap_path.write_text(json.dumps(vec["trust_snapshot"]), encoding="utf-8")
        signed_snap_path.write_text(json.dumps(vec["signed_trust_snapshot"]), encoding="utf-8")
        policy_path.write_text(json.dumps(vec["trust_root_policy"]), encoding="utf-8")

        rust_snap = _sigil_json(
            _run(
                [
                    str(sigil_cli),
                    "--format",
                    "json",
                    "trust",
                    "verify",
                    "--file",
                    str(signed_snap_path),
                    "--trust-root",
                    str(policy_path),
                    "--hwm-file",
                    str(hwm_path),
                    "--now-unix",
                    str(vec["now_unix"]),
                ]
            )
        )
        go_snap = json.loads(
            _run([str(go_cli), "verify-snapshot", "--file", str(signed_snap_path), "--trust-root", str(policy_path)]).stdout
        )
        py_snap = json.loads(
            _run(
                [
                    sys.executable,
                    "-m",
                    "sigil_tiktoken.session_verify",
                    "verify-snapshot",
                    "--file",
                    str(signed_snap_path),
                    "--trust-root",
                    str(policy_path),
                ],
                env=py_env,
            ).stdout
        )
        for lang, out in (("rust", rust_snap), ("go", go_snap), ("python", py_snap)):
            assert out["valid"] is True, f"{lang} {alg} trust snapshot verify failed: {out}"

        binding = vec["expected_binding"]
        binding_flags = [
            "--tenant",
            binding["tenant_id"],
            "--session",
            binding["session_id"],
            "--turn",
            binding["turn_id"],
            "--attempt",
            binding["attempt_id"],
            "--now-unix",
            str(vec["now_unix"]),
        ]

        for dsse in (False, True):
            in_path = dsse_path if dsse else rcpt_path
            extra = ["--dsse"] if dsse else []
            rust_out = _sigil_json(
                _run(
                    [
                        str(sigil_cli),
                        "--format",
                        "json",
                        "verify-session-receipt",
                        "--receipt",
                        str(in_path),
                        "--artifact",
                        str(art_path),
                        "--trust-snapshot",
                        str(snap_path),
                        *extra,
                        *binding_flags,
                    ]
                )
            )
            go_out = json.loads(
                _run(
                    [
                        str(go_cli),
                        "verify-receipt",
                        "--receipt",
                        str(in_path),
                        "--artifact",
                        str(art_path),
                        "--trust-snapshot",
                        str(snap_path),
                        *extra,
                        *binding_flags,
                    ]
                ).stdout
            )
            py_out = json.loads(
                _run(
                    [
                        sys.executable,
                        "-m",
                        "sigil_tiktoken.session_verify",
                        "verify-receipt",
                        "--receipt",
                        str(in_path),
                        "--artifact",
                        str(art_path),
                        "--trust-snapshot",
                        str(snap_path),
                        *extra,
                        *binding_flags,
                    ],
                    env=py_env,
                ).stdout
            )
            assert rust_out["disposition"] == "accept", f"rust {alg} dsse={dsse}: {rust_out}"
            assert go_out["disposition"] == "accept", f"go {alg} dsse={dsse}: {go_out}"
            assert py_out["disposition"] == "accept", f"python {alg} dsse={dsse}: {py_out}"

        # Tampered direct signature must fail closed identically across all 3 languages.
        bad_rcpt = json.loads(json.dumps(vec["receipt"]))
        sig_hex = bad_rcpt["signature"]["signature"]
        bad_rcpt["signature"]["signature"] = ("ff" if sig_hex[:2] != "ff" else "00") + sig_hex[2:]
        bad_path = vdir / "receipt.tampered.json"
        bad_path.write_text(json.dumps(bad_rcpt), encoding="utf-8")
        rust_bad = _sigil_json(
            _run(
                [
                    str(sigil_cli),
                    "--format",
                    "json",
                    "verify-session-receipt",
                    "--receipt",
                    str(bad_path),
                    "--artifact",
                    str(art_path),
                    "--trust-snapshot",
                    str(snap_path),
                    *binding_flags,
                ],
                allowed_codes=(1,),
            )
        )
        go_bad = json.loads(
            _run(
                [
                    str(go_cli),
                    "verify-receipt",
                    "--receipt",
                    str(bad_path),
                    "--artifact",
                    str(art_path),
                    "--trust-snapshot",
                    str(snap_path),
                    *binding_flags,
                ],
                allowed_codes=(1,),
            ).stdout
        )
        py_bad = json.loads(
            _run(
                [
                    sys.executable,
                    "-m",
                    "sigil_tiktoken.session_verify",
                    "verify-receipt",
                    "--receipt",
                    str(bad_path),
                    "--artifact",
                    str(art_path),
                    "--trust-snapshot",
                    str(snap_path),
                    *binding_flags,
                ],
                env=py_env,
                allowed_codes=(1,),
            ).stdout
        )
        rust_reasons = [r["code"] for r in rust_bad["reasons"]]
        assert rust_bad["disposition"] == "reject" and "signature_invalid" in rust_reasons, rust_bad
        assert go_bad["disposition"] == "reject" and "signature_invalid" in (go_bad["reasons"] or []), go_bad
        assert py_bad["disposition"] == "reject" and "signature_invalid" in (py_bad["reasons"] or []), py_bad


def main() -> int:
    parser = argparse.ArgumentParser(description="Live 3-language SIGIL session-evidence interop verifier")
    parser.add_argument("--sigil-cli", default=None, help="Path to sigil-cli binary")
    args = parser.parse_args()

    sigil_cli = _resolve_sigil_cli(args.sigil_cli)
    libsigil = _resolve_libsigil()
    with tempfile.TemporaryDirectory(prefix="sigil-interop-") as tmp:
        work = Path(tmp)
        go_cli = work / "sigil-verify-session"
        _run(["go", "build", "-o", str(go_cli), "./cmd/sigil-verify-session"], cwd=ROOT / "bindings" / "go")
        _verify_trust_lifecycle(sigil_cli, go_cli, work)
        _verify_golden_vectors(sigil_cli, go_cli, work)
        _verify_pqc_vectors(sigil_cli, go_cli, libsigil, work)

    digest = hashlib.sha256(
        (ROOT / "tests" / "fixtures" / "session" / "v2_vectors.json").read_bytes()
    ).hexdigest()[:12]
    pqc_digest = hashlib.sha256(
        (ROOT / "tests" / "fixtures" / "session" / "v2_pqc_vectors.json").read_bytes()
    ).hexdigest()[:12]
    print(
        "3-language live session interop passed "
        f"(Rust/Go/Python, trust v1->v2 revoke + P-384 {digest} + ML-DSA-65/87 {pqc_digest})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
