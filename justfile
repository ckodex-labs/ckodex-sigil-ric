# SIGIL developer task runner

set shell := ["bash", "-euo", "pipefail", "-c"]

# Check formatting across the workspace
fmt:
    cargo fmt --all -- --check

# Run strict workspace clippy lints
clippy:
    cargo clippy --workspace --all-targets -- -D warnings

# Run full workspace test suite via nextest (fallback to cargo test if absent)
test:
    if command -v cargo-nextest >/dev/null 2>&1; then cargo nextest run --workspace; else cargo test --workspace; fi

# Run fast workspace test suite excluding asset-bound .ref-models tests
test-quick:
    if command -v cargo-nextest >/dev/null 2>&1; then cargo nextest run --workspace --profile quick; else cargo test --workspace -- --skip vlm_ --skip retrieval_; fi

# Verify contract docs, QA scorecard, and sigil-core purity
contracts:
    python3 scripts/check_contracts.py
    python3 scripts/check_docs_links.py

# Verify relative Markdown links across docs and READMEs
docs-links:
    python3 scripts/check_docs_links.py

# Run supply-chain policy checks (cargo-deny)
audit:
    cargo deny check advisories bans sources

# Lint gRPC protobuf definitions with buf
buf:
    cd crates/sigil-grpc/proto && buf lint

# Build the standalone wasm32-freestanding reactor module
wasm:
    bash scripts/build_wasm.sh

# Run tests with the opt-in aws-lc-p384 P-384 crypto backend
test-aws-lc:
    if command -v cargo-nextest >/dev/null 2>&1; then cargo nextest run -p sigil-core -p sigil-session -p sigil-grpc --features aws-lc-p384; else cargo test -p sigil-core -p sigil-session -p sigil-grpc --features aws-lc-p384; fi

# Build the libsigil FFI shared library
ffi:
    cargo build -p sigil-ffi --release
    bash scripts/build_ffi_shared.sh

# Build Zig static archive and run Go vet, binding, and session-verifier tests
go-test:
    mkdir -p zig/tiktoken/zig-out/lib
    zig build-lib -O ReleaseSafe -fPIC -fcompiler-rt -fno-stack-check -femit-bin=zig/tiktoken/zig-out/lib/libzig_tiktoken.a zig/tiktoken/src/lib.zig
    cd bindings/go && go vet ./... && go test ./...

# Compile-check and run Python binding tests or smoke benchmark against libsigil
py-test: ffi
    PYTHONDONTWRITEBYTECODE=1 python3 -m py_compile bindings/python/sigil_tiktoken/*.py bindings/python/sigil_tiktoken/session_verify/*.py bindings/python/benchmark.py
    if [ -d bindings/python/tests ] && command -v pytest >/dev/null 2>&1; then PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/bindings/python" pytest -p no:cacheprovider -v bindings/python/tests/; else PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$PWD/bindings/python" python3 bindings/python/benchmark.py --json --rounds 1 --corpus bench/corpora/small.json >/dev/null; fi

# Run 3-language live session-evidence interoperability checks (Rust, Go, Python)
interop:
    python3 scripts/verify_cross_lang_session.py

# Run the throughput benchmark preset in release mode
bench-throughput:
    cargo run -p sigil-cli --release -- bench --preset throughput

# Run DTIG canonical health check
dtig:
    dtig health --root . --fail-on-non-conformant

# Run the full local verification suite
verify-all: fmt clippy test test-aws-lc contracts docs-links audit buf wasm ffi go-test py-test interop dtig
