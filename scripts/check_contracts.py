#!/usr/bin/env python3
"""Validate that contract docs and the QA scorecard match the live workspace.

This check is intentionally conservative: it fails if the repo adds or removes
core contracts, layer names, or proof tests without updating the human-readable
boundary docs that describe them.
"""

from __future__ import annotations

from pathlib import Path
import re
import sys


ROOT = Path(__file__).resolve().parents[1]
CONTRACTS = ROOT / "docs" / "CONTRACTS.md"
SCORECARD = ROOT / "docs" / "QA-SCORECARD.md"


def read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except OSError as exc:
        raise SystemExit(f"failed to read {path}: {exc}") from exc


def require_all(text: str, needles: list[str], *, scope: str) -> None:
    missing = [needle for needle in needles if needle not in text]
    if missing:
        raise SystemExit(
            f"{scope} is missing required entries: {', '.join(missing)}"
        )


def collect_test_files() -> list[str]:
    files = []
    for path in sorted((ROOT / "crates").glob("*/tests/*.rs")):
        files.append(path.relative_to(ROOT).as_posix())
    return files


def module_tree_files(rel: str) -> list[Path]:
    """Resolve a contract pin to every file in its module tree.

    Rust modules refactor between `foo.rs` and `foo/{mod,...}.rs` shapes;
    a pin must survive that. Resolution:
      - `foo.rs`      -> `foo.rs` + `foo/**/*.rs`
      - `foo/mod.rs`  -> `foo/**/*.rs` (the whole module dir)
      - `src/lib.rs`  -> the crate's entire `src/**/*.rs`
      - missing `foo.rs` with a live `foo/` dir -> `foo/**/*.rs`
      - non-`.rs` pins -> the file itself
    """
    path = ROOT / rel
    if path.suffix != ".rs":
        return [path]

    files: list[Path] = []
    if path.is_file():
        files.append(path)
    tree_dir = path.parent if path.name in ("lib.rs", "main.rs", "mod.rs") else path.with_suffix("")
    if tree_dir.is_dir():
        files.extend(tree_dir.rglob("*.rs"))
    files = sorted(set(files))
    if not files:
        raise SystemExit(f"no source found for contract pin: {rel}")
    return files


def main() -> int:
    contracts = read(CONTRACTS)
    scorecard = read(SCORECARD)

    require_all(
        contracts,
        [
            "sigil-core",
            "sigil-tokenizer",
            "sigil-mcp",
            "sigil-probe",
            "sigil-multimodal",
            "sigil-s",
            "Bindings",
        ],
        scope="docs/CONTRACTS.md",
    )

    # Make sure the documented public contract surface still exists in code.
    source_checks = {
        "crates/sigil-tokenizer/src/lib.rs": [
            "ZigTokenizer",
            "ZigTokenizerError",
            "tokenizer_for_name",
        ],
        "crates/sigil-core/src/lib.rs": [
            "Policy",
            "SigilOutput",
            "InputAssessment",
            "Verdict",
            "EvidenceBundle",
            "TokenAnnotation",
            "TokenizerActor",
            "Vocab",
            "RepresentationReceipt",
            "ReceiptSignature",
            "ReceiptSigner",
            "EcdsaP384Signer",
            "DsseEnvelope",
            "EvidenceSink",
            "JsonlEvidenceSink",
            "CapabilityLease",
            "AgentEnvelope",
            "Capability",
            "AuthorityCeiling",
            "RootLeaseParams",
            "DelegationRequest",
            "RevocationRegistry",
        ],
        "crates/sigil-cli/src/cli/commands.rs": [
            "ReceiptVerificationOutcome",
            "KeygenOutcome",
            "AttestationVerificationOutcome",
        ],
        "crates/sigil-cli/src/cli/delegation.rs": [
            "LeaseVerificationOutcome",
            "EnvelopeVerificationOutcome",
        ],
        "crates/sigil-mcp/src/lib.rs": [
            "McpScanConfig",
            "ServerTrustProfile",
            "McpInspection",
            "McpEvidenceRecord",
            "EvidenceSink",
            "JsonlEvidenceSink",
        ],
        "crates/sigil-probe/src/lib.rs": [
            "ProbeConfig",
            "HealthReport",
            "HealthAction",
            "DriftAssessment",
        ],
        "crates/sigil-multimodal/src/types.rs": [
            "SubliminalAudio",
            "AudioSteganography",
            "MultimodalAssessment",
            "ModalityAssessment",
            "CrossModalAssessment",
            "FusionAssessment",
            "FusionRiskKind",
            "AuthorityCeiling",
        ],
        "crates/sigil-multimodal/src/perception.rs": [
            "PerceptionAdapter",
            "PerceptionReport",
            "ExtractedChannel",
        ],
        "crates/sigil-perception/src/lib.rs": [
            "ImageAdapter",
            "ExternalOcr",
            "PerceptionOutcome",
        ],
        "crates/sigil-perception/src/audio.rs": [
            "AudioAdapter",
            "ExternalTranscript",
            "AudioPerceptionOutcome",
        ],
        "crates/sigil-perception/src/spectral.rs": [
            "SpectralReport",
            "SpectralConfig",
            "analyze_spectrum",
            "downmix_to_mono",
            "downmix_to_mono_weighted",
            "downmix_to_mono_f32",
            "downmix_to_mono_weighted_f32",
            "normalization_factor",
            "pcm_to_f32",
            "artifact_digest",
        ],
        "crates/sigil-perception/src/video.rs": [
            "VideoAdapter",
            "VideoPerceptionOutcome",
        ],
        "crates/sigil-perception/src/document.rs": [
            "extract_pdf_text_via_lopdf",
            "extract_pdf_text_page_by_page",
            "extract_pdf_text_fallback",
            "DocumentAdapter",
            "DocumentPerceptionOutcome",
        ],
        "crates/sigil-sigstore/src/lib.rs": [
            "SigstoreKeylessSigner",
            "RekorEntry",
            "OidcSource",
            "SigstoreBundle",
            "build_bundle",
            "verify_bundle",
        ],
        "crates/sigil-sigstore/src/trust.rs": [
            "TrustRoot",
            "verify_bundle_with_trust",
            "fetch_trust_bundle",
            "InclusionProof",
        ],
        "crates/sigil-sigstore/src/trust/rekor.rs": [
            "verify_rekor_set",
            "verify_inclusion_proof",
            "verify_rekor_entry_binding",
        ],
        "crates/sigil-sigstore/src/tuf.rs": [
            "trust_root_from_embedded",
            "trust_root_from_embedded_staging",
        ],
        "crates/sigil-s/src/lib.rs": [
            "SentinelVerdict",
            "CompositeVerdict",
        ],
        "bindings/c/sigil_tiktoken.h": [
            "zig_tiktoken_open",
            "zig_tiktoken_encode",
            "zig_tiktoken_decode",
            "zig_tiktoken_special_token_id",
        ],
    }

    for rel, needles in source_checks.items():
        tree = "\n".join(read(path) for path in module_tree_files(rel))
        require_all(
            tree,
            needles,
            scope=f"{rel} (+ module tree)",
        )

    test_files = collect_test_files()
    for test_file in test_files:
        if test_file not in scorecard:
            raise SystemExit(
                f"docs/QA-SCORECARD.md is missing proof-test reference: {test_file}"
            )

    # Ensure the scorecard still describes the key boundary classes.
    require_all(
        scorecard,
        [
            "Contract boundary invariants",
            "Batch actor consistency and thread safety",
            "Throughput regression and batch consistency",
            "Zig tokenizer parity and ABI stability",
            "Python binding encode/decode parity",
            "Go binding encode/decode parity",
        ],
        scope="docs/QA-SCORECARD.md",
    )

    print("contract docs and QA scorecard are in sync")
    check_module_hygiene(ROOT / "crates")
    check_core_purity(ROOT / "crates" / "sigil-core" / "src")
    return 0


_FORBIDDEN_CORE_RE = re.compile(r"(std::(?:fs|process|net)|\bunsafe\b)")


def strip_non_test_rust(source: str) -> str:
    """Return non-test Rust code with comments and string literals blanked."""
    out: list[str] = []
    i, n = 0, len(source)
    block_comment = 0
    in_cfg_test = False
    pending_cfg_test = False
    test_depth = 0
    brace_depth = 0

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if block_comment:
            if ch == "/" and nxt == "*":
                block_comment += 1
                i += 2
            elif ch == "*" and nxt == "/":
                block_comment -= 1
                i += 2
            else:
                if ch == "\n":
                    out.append("\n")
                i += 1
            continue
        if ch == "/" and nxt == "/":
            end = source.find("\n", i)
            i = n if end == -1 else end
            continue
        if ch == "/" and nxt == "*":
            block_comment = 1
            i += 2
            continue
        if source.startswith(("'\"'", "'\\\"'"), i):
            i += 4 if source.startswith("'\\\"'", i) else 3
            continue
        raw_match = (
            re.match(r'(?:br|b?r)(#*)(")', source[i:])
            if (i == 0 or not (source[i - 1].isalnum() or source[i - 1] == "_"))
            else None
        )
        if raw_match:
            end_tok = '"' + raw_match.group(1)
            j = i + raw_match.end()
            end = source.find(end_tok, j)
            if end == -1:
                out.extend("\n" * source[i:].count("\n"))
                break
            out.append('""')
            out.extend("\n" * source[i : end + len(end_tok)].count("\n"))
            i = end + len(end_tok)
            continue
        if ch == '"':
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                elif source[i] == '"':
                    i += 1
                    break
                else:
                    if source[i] == "\n":
                        out.append("\n")
                    i += 1
            out.append('""')
            continue
        if source.startswith("#[cfg(test)]", i):
            pending_cfg_test = True
            i += len("#[cfg(test)]")
            continue
        if ch == "{":
            brace_depth += 1
            if pending_cfg_test:
                in_cfg_test = True
                test_depth = brace_depth
                pending_cfg_test = False
        elif ch == "}":
            if in_cfg_test and brace_depth == test_depth:
                in_cfg_test = False
            brace_depth = max(0, brace_depth - 1)
        elif ch == ";" and pending_cfg_test:
            pending_cfg_test = False
        if not in_cfg_test:
            out.append(ch)
        elif ch == "\n":
            out.append("\n")
        i += 1
    return "".join(out)


def check_module_hygiene(crates_dir: Path) -> None:
    """Enforce INV-M1 (zero mod.rs) and INV-M2 (<500 LOC per prod .rs file)."""
    mod_files = sorted(crates_dir.glob("*/src/**/mod.rs"))
    if mod_files:
        rels = [p.relative_to(ROOT).as_posix() for p in mod_files]
        raise SystemExit("INV-M1 failed (mod.rs forbidden): " + ", ".join(rels))
    oversized: list[str] = []
    for path in sorted(crates_dir.glob("*/src/**/*.rs")):
        name = path.name
        parts = path.parts
        if (
            name in ("tests.rs",)
            or name.endswith("_tests.rs")
            or name.startswith("tests_")
            or "tests" in parts
        ):
            continue
        lines = len(read(path).splitlines())
        if lines >= 500:
            rel = path.relative_to(ROOT).as_posix()
            oversized.append(f"{rel} ({lines} lines)")
    if oversized:
        raise SystemExit("INV-M2 failed (prod .rs >= 500 LOC): " + ", ".join(oversized))
    print("module hygiene gate passed (zero mod.rs, all prod .rs < 500 LOC)")


def check_core_purity(core_src: Path) -> None:
    """Enforce ADR-002: sigil-core non-test code has zero IO/net/process/unsafe."""
    lib_rs = read(core_src / "lib.rs")
    if "#![forbid(unsafe_code)]" not in lib_rs:
        raise SystemExit("crates/sigil-core/src/lib.rs must declare #![forbid(unsafe_code)]")
    violations: list[str] = []
    for path in sorted(core_src.rglob("*.rs")):
        if path.name == "tests.rs":
            continue
        cleaned = strip_non_test_rust(read(path))
        for lineno, line in enumerate(cleaned.splitlines(), 1):
            match = _FORBIDDEN_CORE_RE.search(line)
            if match:
                rel = path.relative_to(ROOT).as_posix() if path.is_relative_to(ROOT) else str(path)
                violations.append(f"{rel}:{lineno}: forbidden `{match.group(1)}` in sigil-core")
    if violations:
        raise SystemExit("sigil-core purity check failed:\n  " + "\n  ".join(violations))
    print("sigil-core purity gate passed (#![forbid(unsafe_code)], zero fs/process/net)")


if __name__ == "__main__":
    raise SystemExit(main())
