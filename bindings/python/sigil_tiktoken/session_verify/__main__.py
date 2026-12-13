"""CLI entrypoint for offline v2 session receipt and trust snapshot verification."""

from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys
import time
from typing import Any

from .schema import DISPOSITION_ACCEPT
from .verify import verify_direct, verify_dsse, verify_signed_trust_snapshot


def _emit_json(payload: Any) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _load_json(path: str, label: str) -> Any:
    try:
        return json.loads(Path(path).read_bytes().decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"failed to load {label} from {path}: {exc}") from exc


def _run_verify_snapshot(args: argparse.Namespace) -> int:
    try:
        snap_bytes = Path(args.file).read_bytes()
        policy = _load_json(args.trust_root, "trust root policy")
    except OSError as exc:
        print(f"error reading {args.file}: {exc}", file=sys.stderr)
        return 2
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    try:
        snapshot = verify_signed_trust_snapshot(snap_bytes, policy)
    except (TypeError, ValueError) as exc:
        _emit_json({"valid": False, "error": str(exc)})
        return 1
    _emit_json(
        {
            "valid": True,
            "snapshot_id": snapshot["snapshot_id"],
            "version": snapshot["version"],
            "keys": snapshot["keys"],
        }
    )
    return 0


def _run_verify_receipt(args: argparse.Namespace) -> int:
    try:
        receipt_bytes = Path(args.receipt).read_bytes()
        artifact_bytes = Path(args.artifact).read_bytes()
        snap_bytes = Path(args.trust_snapshot).read_bytes()
        if args.trust_root is not None:
            policy = _load_json(args.trust_root, "trust root policy")
            snapshot = verify_signed_trust_snapshot(snap_bytes, policy)
        else:
            snapshot = json.loads(snap_bytes.decode("utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        print(f"input error: {exc}", file=sys.stderr)
        return 2

    expected_binding = {
        "tenant_id": args.tenant,
        "session_id": args.session,
        "turn_id": args.turn,
        "attempt_id": args.attempt,
    }
    now_unix = int(time.time()) if args.now_unix is None else args.now_unix
    try:
        report = (
            verify_dsse(receipt_bytes, artifact_bytes, expected_binding, snapshot, now_unix)
            if args.dsse
            else verify_direct(receipt_bytes, artifact_bytes, expected_binding, snapshot, now_unix)
        )
    except (TypeError, ValueError) as exc:
        print(f"verification error: {exc}", file=sys.stderr)
        return 2

    _emit_json(asdict(report))
    return 0 if report.disposition == DISPOSITION_ACCEPT else 1


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python3 -m sigil_tiktoken.session_verify")
    sub = parser.add_subparsers(dest="command", required=True)

    snap = sub.add_parser("verify-snapshot", help="Verify a DSSE SignedTrustSnapshot")
    snap.add_argument("--file", required=True, help="SignedTrustSnapshot JSON path")
    snap.add_argument("--trust-root", required=True, help="TrustRootPolicy JSON path")

    rcpt = sub.add_parser("verify-receipt", help="Verify a direct or DSSE v2 session receipt")
    rcpt.add_argument("--receipt", required=True, help="Session receipt or DSSE JSON path")
    rcpt.add_argument("--artifact", required=True, help="Retained artifact bytes path")
    rcpt.add_argument("--trust-snapshot", required=True, help="TrustSnapshot or SignedTrustSnapshot path")
    rcpt.add_argument("--trust-root", default=None, help="Optional TrustRootPolicy JSON path")
    rcpt.add_argument("--dsse", action="store_true", help="Verify DSSE in-toto envelope")
    rcpt.add_argument("--tenant", default=None, help="Expected tenant_id")
    rcpt.add_argument("--session", default=None, help="Expected session_id")
    rcpt.add_argument("--turn", default=None, help="Expected turn_id")
    rcpt.add_argument("--attempt", default=None, help="Expected attempt_id")
    rcpt.add_argument("--now-unix", type=int, default=None, help="Evaluation timestamp override")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "verify-snapshot":
        return _run_verify_snapshot(args)
    if args.command == "verify-receipt":
        return _run_verify_receipt(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
