# SIGIL Contract Boundaries

This document defines the stable interfaces and fail-closed boundaries for the SIGIL workspace.

## Layer responsibilities

| Layer | Responsibility | What it must not do |
| --- | --- | --- |
| `sigil-core` | Intake, normalization, scan, merge, emit, evidence, receipts, receipt signing, policy validation, tokenizer firewall | IO, `unsafe`, network, subprocesses, hidden fallbacks, mutable shared policy state, key material in `Policy` |
| `sigil-tokenizer` | Safe Rust FFI wrapper (`RwLock` handle cache) and single `links = "zig_tiktoken"` static build boundary for `zig/tiktoken` (`#![allow(unsafe_code)]` scoped solely here) | Policy decisions, filesystem probing, mutating token semantics |
| `sigil-mcp` | Pin tool definitions (`ToolDefinition` / `ToolPinStore`), inspect pre-invocation tool-call arguments (`inspect_tool_call`) and tool responses (`inspect_response`), enforce recursive depth caps (`MAX_TOOL_ARG_DEPTH = 64`), schema and token budgets, and track monotonic cross-tool IFC `TaintLabel`s | Trust tool definitions/arguments/outputs without inspection, allow rug-pull definition drift, or widen trust silently |
| `sigil-probe` | Score drift and health, surface SHIELD trigger evidence | Execute model routing, modify core decisions |
| `sigil-multimodal` | Fold modality-specific findings into a single assessment; audit fusion boundaries and derive the authority ceiling; own the `PerceptionAdapter` port and map channels to derived provenance | Let a weaker modality override a stronger one; let derived channels claim first-party authority; let adapters choose provenance |
| `sigil-perception` | Decompose artifacts into text channels (image decode, EXIF inventory, pinned external OCR) | Emit provenance, severities, or verdicts; fetch network resources; execute model calls |
| `sigil-sigstore` | Sigstore keyless signing: OIDC → Fulcio exchange → ephemeral `aws-lc-rs` P-384 signatures & PKCS#10 CSRs; optional Rekor upload; offline `aws-lc-rs` P-256/P-384 chain-of-trust + SCT + Rekor verification; upstream bundle interop | Sign without an OIDC identity; widen trust silently; accept a bundle without Rekor tlog evidence |
| `sigil-session` | Session receipts v2 for one inference attempt: validation, JCS encoding, signing in the `sigil-session-receipt-v2` domain (binding `signature_algorithm`, `key_id`, `spki_key_id`, `caller_identity`, typed `EvidenceClaim`s), DSSE/in-toto projection (`project_session_receipt_to_dsse` / `verify_dsse_session_receipt`, `docs/SESSION-VERIFICATION-SPEC.md`), and offline verification against a `SignedTrustSnapshot` (k-of-n DSSE, expiry, per-key validity windows) + `HighWaterMarkStore` rollback guard | Own sessions, order events, or authorise tool actions; trust a key carried by the receipt; sign evidence claims it has no verifier for (provider signature, runtime attestation, watermark) |
| `sigil-grpc` | gRPC transport for session evidence (`sigil.session.v1.SessionEvidenceService`): proto mapping, structured `Rejection` codes, bounded `IdempotencyCache`, `spawn_blocking` semaphore offloading, `tonic-health` + graceful shutdown, `ListenPolicy` (`LoopbackPlaintext` / `MutualTls` with `PeerAuthzPolicy`), startup trust validation, `SIGHUP`/periodic `reload_trust_snapshot` hot-reload, encrypted PKCS#8 passphrase-file custody, opt-in `aws-lc-p384` backend, and default-OFF field-allowlisted telemetry/Prometheus metrics (`docs/KEY-ROTATION-RUNBOOK.md`) | Hold validation or signing logic; listen on a non-loopback address without mTLS + peer authz; trust caller-asserted identity over verified mTLS peer certs; log tenant/session/turn/attempt/caller IDs or artifact bytes; retain artifact bytes |
| `sigil-s` | Produce a parallel semantic verdict and training signal | Downgrade a core deny into allow |
| `sigil-ffi` | Produce `libsigil` (shared artifact) — re-export the `zig_tiktoken_*` C ABI from a Rust-built artifact | Add new ABI surface; change token semantics; thin Rust-side wrappers |
| Bindings | Expose the tokenizer ABI to other languages | Reimplement policy logic or change token semantics |

## Canonical public contracts

The primary public contracts are versioned Rust types and their serialized forms:

- `Policy`
- `SigilOutput`
- `InputAssessment`
- `Verdict`
- `EvidenceBundle`
- `RepresentationReceipt`
- `ReceiptSignature`
- `ReceiptSigner` / `EcdsaP384Signer` / `MlDsa65Signer` (FIPS 204 `ml-dsa-65` + PBES2 encrypted PKCS#8 PEM custody via `from_encrypted_pkcs8_pem` / `to_encrypted_pkcs8_pem`) / opt-in `AwsLcP384Signer` (`aws-lc-p384` feature, ADR-003 Option C)
- `ReceiptVerificationOutcome` / `AttestationVerificationOutcome` / `VerificationCheck` / `VerificationReason` / `CheckStatus` (`checks[]` + `reasons[]` additive verifier diagnostics)
- `KeygenOutcome`
- `DsseEnvelope` (in-toto Statement v1 / DSSE)
- `SigstoreKeylessSigner` / `RekorUploadReceipt` (producer upload receipt) / `trust::RekorEntry` (verifier record) / `SigstoreBundle` (sigil-sigstore)
- `TrustRoot` / `verify_bundle_with_trust` / `verify_upstream_bundle` / `verify_inclusion_proof` (sigil-sigstore::trust)
- `trust_root_from_embedded` (sigil-sigstore::tuf)
- `parse_upstream_bundle` (sigil-sigstore — hybrid boundary: `sigstore-types` wire parse → local verify inputs)
- `AudioAdapter` / `ExternalTranscript` (sigil-perception::audio)
- `VideoAdapter` (sigil-perception::video)
- `DocumentAdapter` (sigil-perception::document)
- `SpectralReport` / `analyze_spectrum` (sigil-perception::spectral)
- `detect_rare_patterns` / `detect_slow_rate` (sigil-core::lfdd)
- `SurprisalScorer` / `SelfSurprisalScorer` / `detect_perplexity_anomalies` / `PerplexityReport` / `PerplexityPolicy` (sigil-core::perplexity — scorer supplies signal, kernel policy owns verdict; `Sigil::with_surprisal_scorer`, `run_scan_with_scorer` are the injection points)
- `AttestationVerificationOutcome`
- `McpScanConfig`
- `ServerTrustProfile`
- `McpInspection`
- `McpToolCallInspection` / `ToolDefinition` / `ToolPinStore` / `ToolRegistrationOutcome` / `TaintLabel` (`sigil-mcp`)
- `McpEvidenceRecord`
- `EvidenceSink` / `JsonlEvidenceSink` / `AsyncEvidenceSink` (sigil-core::sink, re-exported by sigil-mcp and sigil-server)
- `ProbeConfig`
- `HealthReport`
- `HealthAction`
- `DriftAssessment`
- `MultimodalAssessment`
- `ModalityAssessment`
- `CrossModalAssessment`
- `FusionAssessment` / `FusionRiskKind`
- `AuthorityCeiling`
- `PerceptionAdapter` / `PerceptionReport` / `ExtractedChannel`
- `PerceptionOutcome` (sigil-perception)
- `SentinelVerdict`
- `CompositeVerdict`
- `zig_tiktoken_*` C ABI
- `libsigil` shared-library artifact (`crates/sigil-ffi` shared artifact: same `zig_tiktoken_*` exports + `sigil_version`)
- `sigil.wasm` artifact (`scripts/build_wasm.sh` — wasm32-freestanding reactor, `memory` + `zig_tiktoken_*` + safe `zig_tiktoken_alloc` / `zig_tiktoken_free` exports)
- Opt-in Blood (`0.0.27`) C ABI backends (`blood/workspace.blood`, `--features blood-backend` on `sigil-tokenizer`, `sigil-multimodal`, `sigil-vt`, `sigil-perception`; standalone `blood/token_trajectory`): `blood_tiktoken_*`, `blood_mm_*`, `blood_vt_*`, `blood_vlm_*`, and `blood_tt_*` exports with isolated `--rt-prefix blood_<pkg>_rt` runtimes, compile-time struct-layout assertions, and mandatory `blood_<pkg>_rt_last_trap_code()` checking on `rc == 0` (`blood/README.md`)
- `ckodex-blood-verify` E4/E3/E2 conformance fixtures (`crates/sigil-tokenizer/tests/fixtures/blood-manifest.sha384.json` + 5 `blood-sigil-*.jsonl` suites, 340 rows replayed by `blood_conformance.rs`, `blood_trajectory_replay.rs`, and `crates/{sigil-multimodal,sigil-vt,sigil-perception}/tests/blood_replay.rs`)
- `CapabilityLease` / `AgentEnvelope` / `LEASE_SIGNING_DOMAIN_V2` / `ENVELOPE_SIGNING_DOMAIN_V2` (v1 + v2 JCS canonical signing)
- `ReplayCache` / `RuleOfTwoAssessment` / `RuleOfTwoLeg` / `evaluate_rule_of_two` (`sigil-core::delegation`)
- `Capability`
- `RootLeaseParams`
- `DelegationRequest`
- `RevocationRegistry`
- `LeaseVerificationOutcome`
- `EnvelopeVerificationOutcome`
- `SignedSessionReceipt` / `SessionReceiptBody` / `AttemptOutcome` / `EvidenceClaim` / `EvidenceKind` / `TrustTier` / `project_session_receipt_to_dsse` / `verify_dsse_session_receipt` (sigil-session, signing domain `sigil-session-receipt-v2`, RFC 8785 body binding alg/key/SPKI-SHA-256/caller identity, `docs/SESSION-VERIFICATION-SPEC.md`)
- `TrustSnapshot` / `SignedTrustSnapshot` / `TrustRootPolicy` / `HighWaterMarkStore` / `FileHighWaterMarkStore` / `VerificationReport` / `RejectionDetail` / `verify_session_receipt` (sigil-session — offline verification)
- `sigil.session.v1.SessionEvidenceService` (`IssueSessionReceipt` IDEMPOTENT, `VerifySessionReceipt` NO_SIDE_EFFECTS, `tonic-health`, `ServerConfig`, `ListenPolicy`, `PeerAuthzPolicy`, `TelemetryConfig`, `TelemetryRecorder`, `reload_trust_snapshot` — `crates/sigil-grpc/proto/sigil/session/v1/session_evidence.proto`)
- `sigil-server` (`SigilSidecar`, `SidecarConfig` with redacted `Debug` + optional `receipt_signer`/`evidence_sink`, `inspect_text`, `inspect_segments`, `register_mcp_tool`, `inspect_mcp_tool_call`, `inspect_mcp_response`, `mcp_taint_labels`, `inspect_multimodal`)
- CLI process contract (`sigil-cli`): exit codes `0` (OK), `1` (runtime/I/O/Flag/invalid verification), `2` (Deny via `--fail-on`), `64` (`EX_USAGE`); JSON error envelope (`schema_version: 1`) on `--format json` or piped `auto`; bounded file/stdin/inline-text/`perceive`/delegation JSON reads configurable via global `--max-input-bytes` (`1..=64 MiB`); lazy per-command context resolution; `--explain` structured `checks[]`/`reasons[]` output across `verify-receipt`, `verify-attestation`, `lease-verify`, and `envelope-verify`; `--encrypt-passphrase-file` / `--signing-key-passphrase-file` file-only passphrase custody; and `trust` / `verify-session-receipt` / `doctor` operator commands
- Go standalone offline v2 session verifier (`bindings/go/sessionverify`, `bindings/go/sessionverify/fuzz_test.go`, `bindings/go/cmd/sigil-verify-session`): zero-external-dependency Go verifier (`VerifyDirect`, `VerifyDSSE`, `VerifySignedTrustSnapshot`, restricted UTF-16 JCS, P-384/SHA-384, `spki_key_id`) verified against `tests/fixtures/session/v2_vectors.json` and `docs/SESSION-VERIFICATION-SPEC.md`
- Python standalone offline v2 session verifier (`bindings/python/sigil_tiktoken/session_verify/`): stdlib + `cryptography` subpackage (`verify_direct`, `verify_dsse`, `verify_signed_trust_snapshot`, `python3 -m sigil_tiktoken.session_verify`, restricted UTF-16 JCS, P-384/SHA-384, `spki_key_id`) verified against `tests/fixtures/session/v2_vectors.json` and `docs/SESSION-VERIFICATION-SPEC.md`

## Contract rules

- Inputs are explicit and immutable by default.
- Outputs are serializable, bounded, and deterministic for a given input and policy.
- Failures must be fail-closed, not silently degraded.
- Evidence must be redacted and bounded.
- A stronger verdict is terminal unless the owning layer explicitly documents a composition rule.
- Compatibility changes are additive unless a safety hazard requires a breaking change.

## Invariants

- Core verdicts are deterministic under repeated runs.
- Invalid UTF-8 is rejected in strict paths and only losslessly contained in monitor-mode byte intake.
- Provenance never collapses across boundaries.
- Sentinel composition cannot weaken a `Deny`.
- MCP and multimodal layers cannot silently broaden trust.
- Reserved tokenizer sentinels and special-token boundary abuse are fail-closed at the tokenizer firewall.
- Python and Go wrappers must preserve token IDs and byte-for-byte decode behavior.
- Zig ABI entrypoints must keep the existing open/encode/decode/special-token contract.
- Delegated agent capabilities and authority ceilings attenuate monotonically, recursive depth and lease validity windows are strictly bounded, and task representation digests must match admitted receipts.

## Verification

The contract is enforced by:

- crate-level attack, property, and standalone `fuzz/` parser/JCS harness targets (`fuzz/fuzz_targets/*.rs`)
- tokenizer firewall tests for reserved special-token smuggling
- ABI and binding smoke checks (including live 3-language session verification interop via `scripts/verify_cross_lang_session.py`)
- benchmark regressions
- CI gates for Rust, Zig, Python, and Go surfaces
- reproducible Dagger build pipelines and [dagger-zig](https://github.com/MChorfa/dagger-zig) containerized verification for Zig targets
- the repository contract sync check in `scripts/check_contracts.py` and documentation link integrity check in `scripts/check_docs_links.py`
