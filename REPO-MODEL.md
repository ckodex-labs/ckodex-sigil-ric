# REPO-MODEL — ckodex-safir-tokenizer

```text
repo:      ckodex-safir-tokenizer (SIGIL representation integrity engine v0.5.0)
branch:    develop
date:      2026-12-31
workspace: 14 Cargo crates + 5-package blood/ workspace + ci/ Dagger driver + fuzz/ + zig/ + C/Python/Go/WASM SDKs
```

## entry_points

| Entry | Path | Notes |
|---|---|---|
| `sigil-cli` binary | `crates/sigil-cli/src/main.rs` → `sigil_cli::run_exit_code()` | clap derive dispatch (`0` OK, `1` err/flag/invalid, `2` Deny, `64` usage) |
| `sigil-session-server` binary | `crates/sigil-grpc/src/main.rs` | gRPC `SessionEvidenceService` (`ListenPolicy`, mTLS authz, health, hot-reload) |
| `SigilSidecar` library facade | `crates/sigil-server/src/lib.rs` | In-process SDK facade with `SidecarConfig` builders |
| `libsigil` C ABI shared lib | `crates/sigil-ffi/src/lib.rs`, `bindings/c/sigil_tiktoken.h` | `zig_tiktoken_*` + `sigil_version()` (`scripts/build_ffi_shared.sh`) |
| `sigil.wasm` reactor | `zig/tiktoken/src/lib.zig`, `scripts/build_wasm.sh` | `wasm32-freestanding` (`zig_tiktoken_alloc` / `zig_tiktoken_free`) |
| Python SDK (`sigil-tiktoken`) | `bindings/python/sigil_tiktoken/__init__.py`, `session_verify/` | `ctypes` tokenizer + offline v2 session verifier + `sigil-verify-session` CLI |
| Go SDK (`bindings/go`) | `bindings/go/tiktoken/`, `sessionverify/`, `cmd/sigil-verify-session/` | `cgo` tokenizer + stdlib-only offline v2 session verifier & CLI |
| Zig tokenizer FFI | `zig/tiktoken/src/lib.zig` via `crates/sigil-tokenizer` (`links = "zig_tiktoken"`) | Native `smp_allocator`, WASM `page_allocator` |
| Blood (`0.0.27`) workspace | `blood/workspace.blood` (`tiktoken`, `multimodal`, `vt`, `vlm`, `token_trajectory`) | Pure `std`, zero `std.Unsafe`, `--rt-prefix` C ABI staticlibs, `.incbin` vocab assets (`blood/README.md`) |
| Contract & link checkers | `scripts/check_contracts.py`, `scripts/check_docs_links.py`, `scripts/verify_cross_lang_session.py` | Purity, doc-sync, relative links, 3-language live session interop |

## module_graph

Workspace `Cargo.toml` members = 14 crates, edition 2024, `rust-version = "1.88"`:

```text
zig/tiktoken (libzig_tiktoken.a via links="zig_tiktoken")  [or opt-in blood/tiktoken via --features blood-backend]
  └── sigil-tokenizer  (unsafe FFI wrapper, RwLock handle cache)
        └── sigil-ffi  (libsigil cdylib + sigil_version)
sigil-core             (pure kernel: #![forbid(unsafe_code)], zero fs/net/process; depends on sigil-tokenizer)
  ├── sigil-vt         (virtual terminal window scanner + ghostty conformance / opt-in blood-backend → blood/vt)
  ├── sigil-s          (sentinel companion verdict composition)
  ├── sigil-probe      (canary/fingerprint/drift health probes)
  ├── sigil-mcp        (tool-definition pinning, MAX_TOOL_ARG_DEPTH=64, response & call gate, IFC taint)
  ├── sigil-multimodal (cross-modal fusion, rayon parallel scan, authority ceiling; opt-in blood-backend → blood/multimodal)
  ├── sigil-perception (image/audio/video/document/code adapters, Qwen2-VL BPE/view; opt-in blood-backend → blood/vlm)
  ├── sigil-sigstore   (keyless Fulcio/Rekor + sovereign TLS 1.3/ML-KEM-1024 HTTP; P-256 verification disabled by default, opt-in `legacy-public-sigstore-p256` derogation only)
  ├── sigil-session    (v2 session receipts, restricted JCS, DSSE projection, k-of-n SignedTrustSnapshot, HWM)
  ├── sigil-grpc       (tonic/tower gRPC transport + sigil-session-server bin)
  ├── sigil-server     (SigilSidecar SDK facade → core, mcp, probe, multimodal, s, vt)
  └── sigil-cli        (operator CLI bin → core, mcp, probe, multimodal, s, perception, session, sigstore, vt)
```

Direction rule: no workspace crate depends on `sigil-cli`, `sigil-server`, or `sigil-grpc`.

## flows

- **F1 — Text admission (`sigil-core`):** `intake_text_segment` → provenance/taint → `process_graphemes` → `run_scan` (`detectors`, `dlp`, `override_grammar`, `terminal`, `perplexity`, `lfdd`) → `security_aware_merge` → `emit_output` / `decide_verdict` → `build_evidence` + optional `ReceiptSigner` (`p384` default or `aws-lc-p384`).
- **F2 — MCP governance (`sigil-mcp`):** `register_tool` (JCS pin) → `inspect_tool_call` (schema + depth `<= 64` + core scan + taint gate) → `inspect_response` (schema + truncate + core scan + monotonic `TaintLabel`).
- **F3 — Multimodal & perception (`sigil-perception` → `sigil-multimodal`):** pinned extractors + model-view preprocessor profiles emit `ExtractedChannel`s + `consumed` digests (zero `Verdict` in perception) → `MultimodalEngine::analyze` fuses modalities & clamps ceiling (`RIC-R-7`, `RIC-R-8`, `RIC-RET-1..3`).
- **F4 — Session evidence & trust (`sigil-session` / `sigil-grpc` / Go / Python):** `TrustSnapshot` signed k-of-n via DSSE (`SignedTrustSnapshot`) + `FileHighWaterMarkStore` → `SignedSessionReceipt` (`sigil-session-receipt-v2`) / in-toto DSSE envelope verified offline identically across Rust, Go, and Python.

## invariants

| ID | Claim | Check | Status |
|---|---|---|---|
| INV-M1 | zero `mod.rs` files in `crates/*/src` | `find crates/*/src -name 'mod.rs'` empty | verified |
| INV-M2 | every production `.rs` file < 500 LOC | `python3 scripts/check_contracts.py` (enforces `INV-M1` and `INV-M2`) | verified |
| INV-M3 | `sigil-core` pure kernel (`forbid(unsafe_code)`, zero `std::fs`/`process`/`net`) | `python3 scripts/check_contracts.py` | verified |
| INV-M4 | perception adapters emit no `Verdict` | `! rg 'Verdict::' crates/sigil-perception/src/` | verified |
| INV-M5 | functions `<= 50` lines workspace-wide | `cargo clippy --workspace --all-targets -- -D warnings` (`clippy::too_many_lines`) | verified |
| INV-M6 | contract docs, QA scorecard, & doc links in sync | `python3 scripts/check_contracts.py && python3 scripts/check_docs_links.py` | verified |
| INV-M7 | 3-language session verification parity | `python3 scripts/verify_cross_lang_session.py` | verified |
| INV-M8 | Blood workspace lint-clean + 5-suite `ckodex-blood-verify` SHA-384 replay (340 rows) | `cd blood && blood check . && blood lint . && blood test .` + `blood_conformance`/`blood_replay`/`blood_trajectory_replay` | verified |
| INV-M9 | TLA+ formal specs pass TLC + non-vacuity mutant fails `CriticalEnforcement` | `just formal` | verified |
