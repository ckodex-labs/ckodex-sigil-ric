# SIGIL guide

Reference material moved out of the contract `README.md`. The CLI contract and
checked claims live in [README.md](../README.md) and [readme.yaml](../readme.yaml).

## Build and run

```sh
cargo build --release -p sigil-cli
cargo run -p sigil-cli -- scan --text "Summarize the quarterly operating income"
dagger run cargo run --manifest-path ci/Cargo.toml -- all
```

## Signed releases

Pre-built archives cover Linux `x86_64` and `aarch64`. Each release publishes
SHA-384 sums, SHA-256 sums, a CycloneDX SBOM, Sigstore bundles, and SLSA build
provenance. Read [RELEASE-VERIFICATION.md](./RELEASE-VERIFICATION.md) for the
`sha384sum` and `cosign verify-blob` commands.

No macOS or Windows archives are published. Build from source with Rust 1.88 or
newer and Zig 0.15.2 or newer.

## Perception and model views

The `perceive` subcommand extracts text channels from media and runs kernel
detectors on them:

- Images: OCR text and invisible Unicode tag detection.
- Audio: speech transcripts and spectral analysis above the audible band.
- Video: audio demuxing and per-frame OCR text extraction.
- Documents: PDF text extraction compared against rasterized page renders.
- Source code: executable statements separated from comments and string literals.

A vision-language model reads preprocessor pixels, not the raw file. Pass
`--profile` to generate that view and scan it for text absent from the
original:

```sh
sigil-cli perceive --input chart.png --analyze \
  --profile qwen2-vl/smart-resize-bicubic@transformers-4.57.6-slow \
  --ocr-binary "$(command -v tesseract)" --ocr-args "stdin - --psm 6"
```

Current profiles are `qwen2-vl/smart-resize-bicubic@transformers-4.57.6-slow`
and `thumbnail/nearest-80` for images. Audio profiles are `audio/16k-decimate`
and `whisper/16k-filtered` with `--resampler-binary`.

Receipt v4 records the profile, the consumed byte digest, parity with the
reference preprocessor, extractor identity, and `--delivery`. Media and documents
without a reference-matched scanned view stay capped at `observe`.

With `--vlm-assets`, `sigil-cli vlm-request` emits the exact Qwen2-VL request
token-ID stream. Fetch the third-party tokenizer and processor files per
[reference-models/QWEN2-VL-2B.md](./reference-models/QWEN2-VL-2B.md).

## Retrieval boundary

A retriever or embedding filter is an interpreter. SIGIL signs a retrieval
receipt binding the embedding model and the exact input it scored. Retrieval
never raises trust above the source. Content without a matching receipt stays
capped at `observe` (RIC-SPEC section 4.3).

## Workspace crates

| Crate | Purpose |
| --- | --- |
| `crates/sigil-core` | Pure `#![forbid(unsafe_code)]` kernel with detectors, delegation v2, and ML-DSA-87/65 plus ECDSA P-384 receipts |
| `crates/sigil-tokenizer` | Safe Rust FFI wrapper and `links = "zig_tiktoken"` static build boundary with opt-in `blood-backend` |
| `crates/sigil-mcp` | Model Context Protocol gate for tool definitions, arguments, and responses |
| `crates/sigil-probe` | Tokenizer health metrics, drift measurement, and canary probes |
| `crates/sigil-multimodal` | Cross-modal taint tracking, parallel modality scan, and fusion boundary checks with opt-in `blood-backend` |
| `crates/sigil-perception` | Adapters for audio, images, video, documents, code, and VLM tokenization with opt-in `blood-backend` |
| `crates/sigil-sigstore` | Sigstore keyless signing, TLS 1.3 default with opt-in `legacy-public-sigstore-p256`, and Fulcio/Rekor checks |
| `crates/sigil-session` | Offline v2 session receipts, restricted JCS, DSSE projection, and k-of-n trust snapshots |
| `crates/sigil-grpc` | Bounded gRPC `SessionEvidenceService` server with TLS 1.3 mTLS or Unix `SO_PEERCRED`, authz, and telemetry |
| `crates/sigil-s` | Semantic companion layer for composite model verdicts |
| `crates/sigil-server` | Local sidecar daemon and in-process SDK facade |
| `crates/sigil-ffi` | C ABI exports, shared library compilation (`libsigil`), and native bindings support |
| `crates/sigil-vt` | Terminal escape analyzer and sliding window repaint detector with opt-in `blood-backend` |
| `crates/sigil-cli` | Operator CLI, trust and doctor commands, CI runner, and benchmarks |

## Cross-language bindings

- Zig: static, shared, and `wasm32-freestanding` builds from `zig/tiktoken/src/lib.zig`.
- Blood `0.0.27` (opt-in): five pure-`std` packages under `blood/` built with isolated `--rt-prefix` C ABI prefixes. See [blood/README.md](../blood/README.md).
- Python: `ctypes` wrapper in `bindings/python/pyproject.toml` and offline verifier `sigil_tiktoken.session_verify`.
- Go `1.27+`: `cgo` wrapper in `bindings/go/tiktoken`, offline verifier in `bindings/go/sessionverify`, and CLI in `bindings/go/cmd/sigil-verify-session`.
- C ABI: header at `bindings/c/sigil_tiktoken.h` and shared library from `crates/sigil-ffi`.
- WebAssembly: standalone reactor built with `scripts/build_wasm.sh`.

See [bindings/README.md](../bindings/README.md) for build steps. Session
verifiers in Rust, Go, and Python run against `tests/fixtures/session/v2_vectors.json`
and `tests/fixtures/session/v2_pqc_vectors.json`.

## CI pipeline

CI jobs run inside Dagger containers defined in `ci/src/stages.rs` and invoked
from `.github/workflows/ci.yml`. Zig static, shared, and WebAssembly targets
integrate with [dagger-zig](https://github.com/MChorfa/dagger-zig).

Standalone workflows cover Blood workspace checks, TLA+/TLC model checking
(`just formal`), nightly benchmarks, and keyless release signing.

## Documentation index

- [RIC-SPEC.md](./RIC-SPEC.md): Representation Integrity Contract specification.
- [RIC-CONTRACT.md](./RIC-CONTRACT.md): implementation rules and conformance vectors.
- [CONTRACTS.md](./CONTRACTS.md): crate boundaries and public contracts.
- [ARCHITECTURE.md](./ARCHITECTURE.md): layered component design.
- [SESSION-VERIFICATION-SPEC.md](./SESSION-VERIFICATION-SPEC.md): offline v2 session-receipt and trust-snapshot format.
- [KEY-ROTATION-RUNBOOK.md](./KEY-ROTATION-RUNBOOK.md): signing key custody, snapshot signing, and hot-reload rotation.
- [ADR-001-model-side-perception.md](./ADR-001-model-side-perception.md): model-side perception decision.
- [ADR-002-kernel-io-and-tokenizer-extraction.md](./ADR-002-kernel-io-and-tokenizer-extraction.md): pure kernel and tokenizer extraction.
- [ADR-003-p384-crypto-backend.md](./ADR-003-p384-crypto-backend.md): P-384 backend choice.
- [THREAT-MODEL.md](./THREAT-MODEL.md): trust boundaries, abuse paths, and residual risks.
- [THREAT-MAPPING.md](./THREAT-MAPPING.md): MITRE ATLAS technique mapping.
- [PERCEPTION-ADAPTERS.md](./PERCEPTION-ADAPTERS.md): perception adapters, profiles, and flags.
- [QA-SCORECARD.md](./QA-SCORECARD.md): attack classes, blocking layers, and proof tests.
- [POC-CASES.md](./POC-CASES.md): reproducible proof-of-concept attacks.
- [RELEASE-VERIFICATION.md](./RELEASE-VERIFICATION.md): verifying a signed Linux release.
- [REPO-MODEL.md](../REPO-MODEL.md): module graph, flows, and invariants.
- [CHANGELOG.md](../CHANGELOG.md): release history.
- [SECURITY.md](../SECURITY.md): supported versions and private vulnerability reporting.
- [CONTRIBUTING.md](../CONTRIBUTING.md): contributor setup and local gates.
- [LICENSE](../LICENSE): Apache-2.0 or commercial licence.
