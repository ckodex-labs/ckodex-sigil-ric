# SIGIL `cargo-fuzz` Harness

Standalone `cargo-fuzz` crate (`sigil-fuzz`) isolated from the root Cargo workspace via an empty `[workspace]` table.

## Prerequisites

`libfuzzer-sys` and sanitizers require the nightly Rust toolchain and `cargo-fuzz`:

```bash
rustup toolchain install nightly
cargo +nightly install cargo-fuzz
```

> **Note on offline / CI environments:** `fuzz/` is intentionally excluded from offline workspace checks because `libfuzzer-sys` is not vendored in the offline Cargo cache and `cargo-fuzz` sanitizer instrumentation requires a `nightly` toolchain.

## Targets

| Target | Crate / Surface |
| --- | --- |
| `fuzz_core_scan` | `sigil-core` (`Sigil::new` with `cl100k_base`, `Mode::Monitor` + `Mode::Strict`, `IntakePolicy`) |
| `fuzz_pdf_document` | `sigil-perception` (`DocumentAdapter::default().perceive` on raw and `%PDF-`-prefixed bytes, exercising `check_pdf_nesting_bounds` + `lopdf`) |
| `fuzz_image_audio` | `sigil-perception` (`ImageAdapter::perceive` + `AudioAdapter::perceive`) |
| `fuzz_vt_scanner` | `sigil-vt` + `sigil-core` (`VtScanner::new().scan(...)` + `detect_terminal_escapes`) |
| `fuzz_session_jcs_verify` | `sigil-session` (`canonicalize`, `SignedSessionReceipt::from_json`, `SignedTrustSnapshot::from_json`, `TrustSnapshot::from_json`, `TrustRootPolicy::from_json`) |
| `fuzz_delegation_jcs` | `sigil-core::delegation` (`CapabilityLease` / `AgentEnvelope` serde, `canonical_message_v2` JCS encoding, `validate_lease`, `validate_envelope`, `RevocationRegistry::is_revoked`) |

## Running

Run from the repository root (pass `--fuzz-dir fuzz` if needed, or `cd fuzz` depending on `cargo-fuzz` version):

```bash
cargo +nightly fuzz run fuzz_core_scan -- -max_total_time=60
cargo +nightly fuzz run fuzz_pdf_document -- -max_total_time=60
cargo +nightly fuzz run fuzz_image_audio -- -max_total_time=60
cargo +nightly fuzz run fuzz_vt_scanner -- -max_total_time=60
cargo +nightly fuzz run fuzz_session_jcs_verify -- -max_total_time=60
cargo +nightly fuzz run fuzz_delegation_jcs -- -max_total_time=60
```

## Corpus Seeding

Seed initial corpora from `tests/fixtures/` before launching runs:

```bash
mkdir -p fuzz/corpus/fuzz_image_audio
cp tests/fixtures/multimodal/attack_source.png fuzz/corpus/fuzz_image_audio/
cp tests/fixtures/multimodal/attack_96k.wav fuzz/corpus/fuzz_image_audio/

mkdir -p fuzz/corpus/fuzz_session_jcs_verify
cp tests/fixtures/session/v2_vectors.json fuzz/corpus/fuzz_session_jcs_verify/
cp tests/fixtures/receipts/v2_tokenize.json fuzz/corpus/fuzz_session_jcs_verify/
cp tests/fixtures/receipts/v4_tokenize.json fuzz/corpus/fuzz_session_jcs_verify/
cp tests/fixtures/receipts/v4_perceive_qwen.json fuzz/corpus/fuzz_session_jcs_verify/

mkdir -p fuzz/corpus/fuzz_core_scan
cp tests/fixtures/multimodal/specimens.json fuzz/corpus/fuzz_core_scan/

mkdir -p fuzz/corpus/fuzz_delegation_jcs
cp tests/fixtures/receipts/v4_tokenize.json fuzz/corpus/fuzz_delegation_jcs/
```
