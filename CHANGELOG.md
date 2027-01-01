# Changelog

All notable changes to SIGIL. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/spec/v2.0.0.html); before 1.0, a minor
version may change behaviour. Each section names the RIC rule or mission item
it implements; `docs/RIC-SPEC.md` §10 has the specification's own changelog.

## [Unreleased]

## [0.5.0] - 2027-01-01

Waves 1–7 kernel purity, v2 session receipts and gRPC evidence service,
multi-language offline verifiers and CLI interop, post-quantum cryptography
(FIPS 204 `ML-DSA-87`/`ML-DSA-65`) and strict CNSA 2.0 sovereign TLS 1.3
hardening, opt-in 5-package Blood (`0.0.27`) workspace, TLA+/TLC formal
verification, MCP tool governance, fuzzing/hardening, and CLI/FFI polish.

### Added

- **Post-quantum cryptography & sovereign CNSA 2.0 hardening (`sigil-core`, `sigil-session`, `sigil-grpc`, `sigil-sigstore`, `sigil-ffi`, `sigil-cli`, Go/Python SDKs):**
  - FIPS 204 `ML-DSA-87` (sovereign CNSA 2.0) and `ML-DSA-65` (commercial PQC)
    receipt and trust-snapshot signing/verification across Rust, Go 1.27 stdlib
    `crypto/mldsa`, and Python `ctypes` (`libsigil` FFI), verified by
    3-language live interop (`tests/fixtures/session/v2_pqc_vectors.json`).
  - Strict CNSA 2.0 sovereign TLS 1.3 profile (`TLS13_AES_256_GCM_SHA384`,
    `MLKEM1024`/`SECP384R1MLKEM1024`, `ML-DSA-87`, RSA `>= 3072` leaf cert
    enforcement, zero 256-bit ECC / TLS 1.2) separated from commercial PQC
    (`commercial_pqc_crypto_provider`), `--sovereign` requiring `ml-dsa-87` +
    encrypted key + mTLS or Unix `SO_PEERCRED`, authenticated Encrypt-then-MAC
    (`SIGIL AUTHENTICATED PRIVATE KEY`) custody, and async telemetry/evidence
    sinks.
  - Sovereign outbound TLS 1.3 pinning in `sigil-sigstore` (`tls_backend_preconfigured`),
    disabling P-256 verification by default behind the opt-in
    `legacy-public-sigstore-p256` external-boundary derogation feature.
- **Opt-in Blood (`0.0.27`) workspace (`blood/`):**
  - 5-member pure-`std` hexagonal workspace (`tiktoken`, `multimodal`, `vt`,
    `vlm`, `token_trajectory`) with isolated `--rt-prefix` static/shared C ABI
    builds, `.incbin` vocabulary embedding, opt-in Cargo `blood-backend`
    features across 4 crates, and 340 SHA-384-pinned conformance replay rows
    (`ckodex-blood-verify` suites 21–25).
- **Formal verification & supply-chain hardening (`formal/`, `ci/`, `compliance/`):**
  - TLA+ / TLC model checking across `SigilPipeline`, `SigilMcpSafety`,
    `SigilValanceComp`, and `SigilSafety`, plus `MutantCriticalBypass`
    non-vacuity checking (`just formal` and GitHub Actions `formal` job).
  - Automated `INV-M1` (zero `mod.rs`) and `INV-M2` (`< 500` LOC production
    `.rs`) enforcement in `scripts/check_contracts.py`, zero rustdoc warnings
    (`just doc`), Go `1.27.5` CI toolchain, SHA-256-verified CI tool downloads,
    multi-arch OCI `@sha256:` container image pinning, and ML-DSA-87-signed
    CycloneDX 1.7 SBOM + 5 OSCAL 1.2.3 compliance artifacts (`compliance/`).

- **Session receipts v2 & offline verifiers (`sigil-session`, `bindings/go/sessionverify`, `bindings/python/sigil_tiktoken/session_verify/`):**
  - Signed v2 session receipts (`SignedSessionReceipt`, `SessionReceiptBody`,
    `AttemptOutcome`, `EvidenceClaim`, `EvidenceKind`, `TrustTier`) in domain
    `sigil-session-receipt-v2` using restricted RFC 8785 JCS canonicalization
    (UTF-16 key ordering, `|n| <= 2^53 - 1`), SHA-384 content digests,
    `key_id` + 64-hex `spki_key_id`, and `caller_identity`, rejecting
    unverified evidence claims (`provider_signature_verified`,
    `local_runtime_attested`, `watermark_signal_only`).
  - DSSE / in-toto Statement v1 projection (`project_session_receipt_to_dsse`,
    `verify_dsse_session_receipt`) and offline verification
    (`verify_session_receipt`, `VerificationReport`, `RejectionDetail`) against
    k-of-n DSSE `SignedTrustSnapshot` bundles (`TrustRootPolicy`,
    `TrustSnapshot`) with `HighWaterMarkStore` / `FileHighWaterMarkStore`
    rollback protection and snapshot/key validity windows
    ([`docs/SESSION-VERIFICATION-SPEC.md`](./docs/SESSION-VERIFICATION-SPEC.md)).
  - Standalone offline v2 verifiers in Go (`VerifyDirect`, `VerifyDSSE`,
    `VerifySignedTrustSnapshot`, `bindings/go/cmd/sigil-verify-session`, and
    stdlib `fuzz_test.go`) and Python (`verify_direct`, `verify_dsse`,
    `verify_signed_trust_snapshot`, `python3 -m sigil_tiktoken.session_verify`)
    verified against `tests/fixtures/session/v2_vectors.json` and
    `scripts/verify_cross_lang_session.py`.
  - Standalone `cargo-fuzz` harness (`fuzz/fuzz_targets/*.rs`: 6 targets)
    covering core scan, VT scanner, session JCS/verify, delegation JCS,
    image/audio, and PDF parsers, plus `scripts/check_docs_links.py` for
    Markdown relative-link verification.
- **gRPC session evidence service (`sigil-grpc`, `sigil-session-server`):**
  - `sigil.session.v1.SessionEvidenceService` (`IssueSessionReceipt`
    `IDEMPOTENT`, `VerifySessionReceipt` `NO_SIDE_EFFECTS`) with bounded
    `IdempotencyCache`, `spawn_blocking` semaphore offloading, `tonic-health`
    + graceful shutdown, `ListenPolicy` (`LoopbackPlaintext` / `MutualTls`
    with `PeerAuthzPolicy`), `SIGHUP`/periodic `reload_trust_snapshot`
    hot-reload ([`docs/KEY-ROTATION-RUNBOOK.md`](./docs/KEY-ROTATION-RUNBOOK.md)),
    and default-OFF field-allowlisted telemetry/Prometheus metrics
    (`TelemetryConfig`, `TelemetryRecorder`).
- **Opt-in `aws-lc-p384` backend & encrypted key custody (ADR-003 Option C):**
  - Retained pure-Rust RFC 6979 `p384` (`EcdsaP384Signer`) as the default
    backend and added opt-in `aws-lc-p384` (`AwsLcP384Signer`) across
    `sigil-core`, `sigil-session`, and `sigil-grpc` with interoperable wire
    formats ([`docs/ADR-003-p384-crypto-backend.md`](./docs/ADR-003-p384-crypto-backend.md)).
  - Added PBES2 AES-256-CBC/PBKDF2-SHA384 encrypted PKCS#8 PEM custody
    (`from_encrypted_pkcs8_pem` / `to_encrypted_pkcs8_pem`) and CLI
    `--encrypt-passphrase-file` / `--signing-key-passphrase-file` flags.
- **Delegation v2, MCP tool governance, sidecar, & detectors:**
  - `sigil-core`: v2 JCS canonical signing (`LEASE_SIGNING_DOMAIN_V2`,
    `ENVELOPE_SIGNING_DOMAIN_V2`), bounded `ReplayCache`, and
    `evaluate_rule_of_two` (`RuleOfTwoAssessment`, `RuleOfTwoLeg`); opt-in
    multiscale perplexity-anomaly detection (`SurprisalScorer`,
    `SelfSurprisalScorer`, `PerplexityReport`, `PerplexityPolicy`);
    Variation Selector `vs_shadow_findings` derived-view rescanning; and
    forged role-tag firewall coverage for ChatML, Llama 3, Gemma, and Mistral.
  - `sigil-mcp`: tool definition pinning (`ToolDefinition`, `ToolPinStore`,
    `ToolRegistrationOutcome`), pre-invocation argument inspection
    (`inspect_tool_call`, `McpToolCallInspection`, `MAX_TOOL_ARG_DEPTH = 64`
    fail-closed depth guard), and monotonic cross-tool IFC `TaintLabel`
    tracking.
  - `sigil-server`: `SigilSidecar` / `SidecarConfig` (`with_policy`, `with_vocab`,
    `with_mcp_config`, `with_receipt_signer`, `with_evidence_sink` builders)
    across `inspect_text`, `inspect_segments`, `register_mcp_tool`,
    `inspect_mcp_tool_call`, `inspect_mcp_response`, `mcp_taint_labels`, and
    `inspect_multimodal`.
  - `sigil-cli`: `trust`, `verify-session-receipt` (`--dsse` / `--explain`),
    `doctor`, and pre-invocation `mcp --tool-name` / `--tool-def` /
    `--call-args` / `--arguments` tool-call gating; `--explain` and additive
    `checks[]`/`reasons[]` diagnostics (`VerificationCheck`,
    `VerificationReason`, `CheckStatus`) across `verify-receipt`,
    `verify-attestation`, `lease-verify`, and `envelope-verify`.
  - Release packaging & WASM / FFI: bundled `sigil-session-server` alongside
    `sigil-cli` in Linux release archives (`ci/src/stages.rs`), `sigil.wasm`
    (`scripts/build_wasm.sh`, `wasm32-freestanding` reactor with
    `page_allocator` and safe `zig_tiktoken_alloc` / `zig_tiktoken_free`),
    `libsigil` (`sigil_version`), Python package metadata
    (`bindings/python/pyproject.toml` with top-level `session_verify` exports
    and `sigil-verify-session` entrypoint), and Go module packaging
    (`bindings/go/tiktoken`, `cmd/sigil-verify-session`).

### Changed & Fixed

- **Kernel purity & tokenizer boundary (ADR-002):** Extracted
  `sigil-tokenizer` (`ZigTokenizer`, `ZigTokenizerError`, `tokenizer_for_name`,
  `RwLock` handle cache, single `links = "zig_tiktoken"` static build) and
  enforced `#![forbid(unsafe_code)]` with zero `std::fs`/`std::process`/`std::net`
  in `sigil-core` non-test code (`scripts/check_contracts.py`); added
  parallel tokenizer actor (`sigil-core::parallel`) with deterministic
  lowest-index error folding and `zig/tiktoken` native `smp_allocator`.
- **Cryptographic dependency upgrade & derogation retirement (`deny.toml`, `Cargo.lock`):**
  - Upgraded to `p384 0.14.0` / `crypto-bigint 0.7.12`, retiring the
    `RUSTSEC-2026-0387` derogation (`[advisories].ignore = []` in `deny.toml`),
    and banned `p256` and `x-wing`.
- **Sigstore consolidation (`sigil-sigstore`):** Consolidated runtime ECDSA
  P-384 signing, PKCS#10 CSR signing, and SPKI/SEC1/prehash verification onto
  `aws-lc-rs`, added `parse_upstream_bundle` / `verify_upstream_bundle` interop,
  and gated legacy P-256 behind `--features legacy-public-sigstore-p256`.
- **DLP, multimodal, perception, & virtual terminal hardening:** Enforced
  ASCII word boundaries (`(?-u:\b)`) and decoded-span DLP rescanning in
  `sigil-core`; added coarse-grained parallel modality scanning (`rayon`) with
  deterministic folding in `sigil-multimodal`; added `MAX_PDF_NESTING_DEPTH = 64`
  pre-parse recursion guard (`check_pdf_nesting_bounds`) in
  `sigil-perception`; and added bounded virtual-window `repaint_overwrite` and
  `window_unmodeled`/`window_degraded` quarantine bounds in `sigil-vt` with
  `conformance` cross-checks against `libghostty-vt`.
- **CLI process contract & benchmarks:** Enforced exit codes (`0` OK, `1`
  runtime/I/O/Flag/invalid verification, `2` Deny via `--fail-on`, `64`
  `EX_USAGE`), piped `auto` JSON error envelope (`schema_version: 1`), global
  `--max-input-bytes` (`1..=64 MiB`) bounded reads, CWD-independent DLP pattern
  resolution, lazy per-command context resolution, and warm-up / `median_round_ns` /
  `p95_round_ns` / `throughput` (`>=1 MB`) benchmark reporting.

## [0.4.1] - 2026-12-01

Security, delegation confinement, and crash-safety hardening pass audited
across Waves 1–4.

### Changed & Fixed

- **`sigil-core` & `sigil-s`:** Preserved kernel `Deny` verdicts and flag
  reasons monotonically; tightened capability coverage (`matches_path`,
  `matches_execute`, `matches_network`, `matches_generic`), delegation
  chain and `revocation_epoch` validation, and `RevocationRegistry` cycle
  bounds; enforced `sha384` receipt digests and added single-parse
  `key_id` signature verification.
- **`sigil-mcp` & `sigil-multimodal`:** Enforced monotonic `Strict`-mode
  verdicts, fail-closed `deliver_within_budget`, strict JSON/XML schema and
  UTF-8 name checks (`xml_schema`), pre-state evidence persistence, and
  monotonic cross-modal / `Facts`-channel verdict composition.
- **`sigil-perception`, `sigil-sigstore`, `sigil-vt` & `zig/tiktoken`:**
  Bounded PNG/PDF/WAV/VLM decoding and `pinned` tool execution, hardened
  TUF/Fulcio/Rekor/SCT verification and duplicate-OID rejection, tightened
  VT/terminal escape handling, and aligned Zig `gpt2`/`cl100k`/`o200k`
  pre-tokenization and C FFI bounds.
- **`sigil-cli`:** Enforced descriptor-confined `O_NOFOLLOW` lock/tx
  directories, persistent sentinel-stored `dest_id` across remounts, a
  shared 40-hop symlink-DAG expansion budget, fail-closed raw-byte tx
  marker scanning, transactional keygen rollback/recovery, and
  `sigil keygen --recover-only`.

## [0.4.0] - 2026-11-24

Representation integrity for pixels, sound and vectors (mission RIC-MM-001).
SIGIL now judges the representation a model actually consumes, not only the
file it was given, and signs which one it judged.

### Changed: behaviour you will notice

- **Media and documents cap at `observe` unless SIGIL produced the model's
  view under a reference-matched profile** (RIC-R-8). An image, audio, video
  or document input with no `--profile`, an approximate profile, or a view no
  extractor read, gives an authority ceiling of `observe` where 0.3.x gave
  `act`. Documents are capped like images: a PDF rendered for a
  vision-language model reaches it as pixels.
- **Retrieved content without a signed retrieval assessment caps at
  `observe`** (RIC-RET-3). Retrieval never raises trust or the ceiling above
  the source's.
- **A configured custom DLP pattern file that is missing or malformed is an
  error**, not an empty pattern set.
- **The n-gram rarity detector is off by default** (`scan.rare_pattern_detection`).
  It judged each input against its own n-gram counts with no baseline, so
  0.3.x flagged every ordinary sentence longer than about 55 characters.
  Set it to `true` to keep the old behaviour.
- **Fewer false positives on benign speech.** The sub-audible and high-band
  audio detectors require 5 % of the file's energy, and SIGIL's own spectral
  report is no longer scanned as language. Measured in
  `docs/measurements/BENIGN-2026-11.md`.
- **Media inputs and retrieved chunks sent over the API cannot carry parity or
  a retrieval assessment**, so they always cap at `observe`: a caller cannot
  prove SIGIL assessed them.

### Added

- **Receipt v4.** A `consumed` block binds the representation the model
  receives: profile and its digest, the consumed bytes' digest, parity, the
  extractor that read it, the Qwen2-VL placeholder count and stream digest,
  the model interpreter's identity, and how the engine obtained the bytes
  (`delivery`: `engine-processed` or `sigil-supplied`). The signing message
  is length-prefixed and domain-separated (RIC-SPEC §5.1). v2 receipts still
  verify; a v2 receipt carrying `consumed` is rejected; v3 is reserved.
- **Preprocessor profiles** (`perceive --profile`):
  `qwen2-vl/smart-resize-bicubic@transformers-4.57.6-slow` and
  `thumbnail/nearest-80` for images, `audio/16k-decimate` and
  `whisper/16k-filtered` (via a digest-pinned ffmpeg, `--resampler-binary`)
  for audio. SIGIL produces the model's view, scans it, and reports view
  lines the source does not carry as a divergence finding.
- **The exact Qwen2-VL request ID stream** from digest-pinned tokenizer,
  chat template and processor files (`perceive --vlm-assets`,
  `sigil-cli vlm-request`), equal to Hugging Face's own output on the tested
  texts, files and requests. SIGIL does not redistribute those files; see
  `docs/reference-models/QWEN2-VL-2B.md`.
- **The retrieval boundary** (RIC-SPEC §4.3, RIC-RET-1 to 3): a signed
  `sigil-retrieval-v1` receipt binds the embedding model and the input it
  scored.
- **in-toto predicate v4** (`https://sigil.dev/ric/receipt/v4`) for receipts
  with a consumed block, with the consumed representation as a second
  subject. Receipts without one keep the v2 statement byte for byte.
- **Audio spectral facts**: inaudible-band energy and resampler-alias
  prediction, judged per reported slice.
- **Scanning of Unicode tag characters** and the instruction-override grammar
  class.
- **Extractor identity v2**, which binds an external tool's arguments and
  model weights as well as its binary.
- **Signed releases**: Linux x86_64 and aarch64 archives with SHA-384 sums,
  a CycloneDX SBOM, SLSA build provenance and Sigstore signatures
  (`docs/RELEASE-VERIFICATION.md`).

### Fixed

- Pillow 13's bicubic pass order is implemented from its source for every
  size, so a reference-matched bicubic profile no longer drops to
  `approximate` when both axes shrink.
- A pinned tool's spawn is retried, bounded, on `ETXTBSY` (text file busy).
- Spectral judgment: three bypasses, structure judged per reported slice, and
  slice and region rules combined rather than substituted.
- A negation only cancels an override it directly modifies.
- The divergence check no longer accepts a view line whose words are
  scattered across the source, and its cost is bounded (a line beyond the
  budget counts as divergent).

### Build

- Rust edition 2024, MSRV 1.88. `unsafe` is denied workspace-wide outside
  the two documented FFI boundaries. `thiserror` 2, `std::sync::LazyLock`.
- Functions are held to 50 lines by clippy's `too_many_lines` lint.
- The Dagger CI image installs Tesseract and ffmpeg, which the perception
  vectors run for real.

### Known limits

Tracked in `docs/missions/RIC-MM-001-OPEN.md`:

- OCR noise on photographs is reported as a LOW divergence: 22 of 24 benign
  photographs are flagged under the Qwen2-VL view and capped at `observe`.
  This fails closed; confidence gating is planned for 0.4.1.
- The `whisper/16k-filtered` view stays approximate
  (`docs/reference-models/FFMPEG-16K.md`).
- Receipt v3 compatibility cannot be tested: the line that defined it is not
  available.
- Linux archives only; macOS and Windows build from source.

## [0.3.2] - 2026-10-16

RIC v0.2 recursive delegation leases and security hardening. See the
[release notes](https://github.com/ckodex-labs/ckodex-sigil-ric/releases/tag/v0.3.2).

## [0.3.1] - 2026-10-14

The representation integrity engine. See the
[release notes](https://github.com/ckodex-labs/ckodex-sigil-ric/releases/tag/v0.3.1).

[Unreleased]: https://github.com/ckodex-labs/ckodex-sigil-ric/compare/v0.5.0...HEAD
[0.5.0]: https://github.com/ckodex-labs/ckodex-sigil-ric/compare/v0.4.0...v0.5.0
[0.4.1]: https://github.com/ckodex-labs/ckodex-sigil-ric/compare/v0.4.0...5068143
[0.4.0]: https://github.com/ckodex-labs/ckodex-sigil-ric/compare/v0.3.2...v0.4.0
[0.3.2]: https://github.com/ckodex-labs/ckodex-sigil-ric/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/ckodex-labs/ckodex-sigil-ric/releases/tag/v0.3.1
