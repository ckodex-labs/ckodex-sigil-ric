# SIGIL architecture

SIGIL enforces representation integrity between what security controls inspect and what an AI model executes. The engine prevents prompt injection, terminal escape tampering, and boundary loss during tokenization and multimodal fusion.

## Layered security architecture

```mermaid
flowchart TD
    subgraph Ingress["Intake channels"]
        RawPrompt["Raw user prompts"]
        MCPResponse["MCP tool returns"]
        MediaStream["Media and perception streams"]
    end

    subgraph Boundary["Representation integrity boundary"]
        Perception["sigil-perception: OCR, ASR, stream demux"]
        MCPGate["sigil-mcp: schema gate and taint tracking"]
        Core["sigil-core: tokenizer firewall and detectors"]
        VT["sigil-vt: terminal repaint analyzer"]
        Multimodal["sigil-multimodal: fusion boundary auditor"]
    end

    subgraph Delegation["RIC v0.2 recursive delegation and assurance"]
        Receipt["ECDSA P-384 admission receipts"]
        Sigstore["Sigstore keyless attestations"]
        Lease["Capability lease and authority ceiling"]
        Envelope["Agent envelope and revocation registry"]
    end

    subgraph Execution["Execution runtimes"]
        CLI["sigil-cli: operator runner and benchmarks"]
        FFI["sigil-ffi: C ABI, Zig tiktoken, WebAssembly"]
        Server["sigil-server: local daemon"]
        Semantic["sigil-s: semantic companion"]
    end

    RawPrompt --> Core
    MediaStream --> Perception --> Multimodal --> Core
    MCPResponse --> MCPGate --> Multimodal
    Core <--> VT
    Core --> Receipt
    Core --> Sigstore
    Receipt --> Envelope
    Lease --> Envelope
    Envelope --> CLI
    Envelope --> FFI
    Envelope --> Server
    Envelope --> Semantic
```

The architecture consists of fourteen modular crates (plus the opt-in 5-member `blood/` workspace):

### Core execution and boundaries

- `crates/sigil-tokenizer`: wraps the Zig tiktoken static library (`links = "zig_tiktoken"`) or the opt-in Blood `tiktoken` staticlib (`--features blood-backend`) behind a safe `RwLock` cache so `sigil-core` stays `#![forbid(unsafe_code)]`.
- `crates/sigil-core`: owns intake normalization, token boundary mapping, prompt injection detectors, data loss prevention scans, and cryptographic receipt generation using ECDSA P-384.
- `crates/sigil-vt`: provides virtual terminal window emulation to detect cursor repaints, line erases, and escape sequences that attempt to forge visual terminal output.
- `crates/sigil-s`: acts as the semantic sentinel companion layer, evaluating composite model risk scores without permitting lower-confidence assessments to weaken core security denials.

### Protocols and integration

- `crates/sigil-mcp`: gates tool responses from Model Context Protocol servers against declared schemas and injection signatures before output enters a prompt context.
- `crates/sigil-perception`: adapts binary assets into text channels, covering images with OCR, audio with speech recognition, video with stream demuxing, documents with render comparisons, and code with comment splits.
- `crates/sigil-multimodal`: audits fusion boundaries across heterogeneous channels to ensure that benign inputs do not synthesize malicious commands when combined.
- `crates/sigil-sigstore`: provides keyless signing through Fulcio OIDC tokens and verification of transparency log bundles.

### Services and operational interfaces

- `crates/sigil-probe`: monitors tokenizer health, canary token stability, and distribution drift metrics.
- `crates/sigil-session`: implements offline v2 session receipts, restricted JCS canonicalization, DSSE/in-toto projection, k-of-n `SignedTrustSnapshot`, and high-water-mark rollback protection.
- `crates/sigil-grpc`: serves `sigil.session.v1.SessionEvidenceService` over bounded tonic/tower gRPC with mTLS/peer authz, health, hot-reload, and allowlisted telemetry.
- `crates/sigil-server`: hosts local daemon endpoints and sidecar interfaces for containerized applications.
- `crates/sigil-ffi`: exports standard C ABI entry points and packages the WebAssembly reactor target.
- `crates/sigil-cli`: supplies operator commands, CI test runners, and performance benchmark suites.

## Opt-in Blood (`0.0.27`) workspace

`blood/workspace.blood` groups five pure-`std`, zero-`std.Unsafe` Blood packages built with unique `--rt-prefix blood_<pkg>_rt` runtime prefixes so staticlibs link without symbol collisions:

- `blood/tiktoken/` (`blood_tiktoken_*`) → `crates/sigil-tokenizer --features blood-backend` (embeds `zig/tiktoken/src/assets/*.tiktoken` via `.incbin`, opaque `std.hot` handles guarded by `Mutex<u64>`).
- `blood/multimodal/` (`blood_mm_*`) → `crates/sigil-multimodal --features blood-backend` (R1–R4 fusion auditor, RIC-R-7/8 trust and ceiling clamps).
- `blood/vt/` (`blood_vt_*`) → `crates/sigil-vt --features blood-backend` (OSC classifier, CSI decoder, `sgr_conceals`, `find_terminator`).
- `blood/vlm/` (`blood_vlm_*`) → `crates/sigil-perception --features blood-backend` (GPT-2 byte table, Qwen2-VL grid/placeholder/stream math, `ids_sha384`).
- `blood/token_trajectory/` (`blood_tt_*`) → standalone Blood library validating monotonic provenance/taint/ceiling/stage/span transitions and stream divergence.

Default Cargo builds remain unchanged. Every Rust `blood_backend` module asserts emitted C struct size/alignment at compile time and checks `blood_<pkg>_rt_last_trap_code()` whenever an `@export` returns `0`. See [blood/README.md](../blood/README.md) for build commands and pre-alpha caveats.

## Containerized pipeline and toolchain architecture

All CI lanes and release builds execute inside reproducible Dagger containers, ensuring identical results across development machines and GitHub Actions runners.

For Zig compilation targets, the pipeline integrates with [dagger-zig](https://github.com/MChorfa/dagger-zig). This native Zig SDK for Dagger drives:

- Containerized compilation of `libzig_tiktoken.a` and `libzig_tiktoken.so`.
- Standalone compilation and validation of the `sigil.wasm` WebAssembly module.
- Verification of cross-runtime tokenization parity against Python and Go bindings.
- Differential conformance tests comparing the virtual terminal scanner with ghostty terminal tables.

```mermaid
flowchart LR
    Source["Repository source"] --> DaggerEngine["Dagger engine container"]
    DaggerEngine --> RustCI["Rust CI driver ci/"]
    DaggerEngine --> ZigSDK["dagger-zig SDK"]

    RustCI --> Tests["cargo nextest run --workspace: 933 tests"]
    RustCI --> Clippy["clippy: 0 warnings"]
    RustCI --> Reports["ci-out: scorecard and launch reports"]

    ZigSDK --> StaticLib["libzig_tiktoken.a"]
    ZigSDK --> SharedLib["libzig_tiktoken.so"]
    ZigSDK --> WasmMod["sigil.wasm"]
    ZigSDK --> Parity["Polyglot parity: Python and Go"]
```

See [SIGIL-SPEC.md](../SIGIL-SPEC.md) for the complete mathematical and behavioral specification.
