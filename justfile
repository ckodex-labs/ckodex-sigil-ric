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

# Run supply-chain policy checks (cargo-deny)
audit:
    cargo deny check advisories bans sources

# Lint gRPC protobuf definitions with buf
buf:
    cd crates/sigil-grpc/proto && buf lint

# Build the standalone wasm32-freestanding reactor module
wasm:
    bash scripts/build_wasm.sh
