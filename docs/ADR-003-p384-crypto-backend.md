# ADR-003: P-384 Cryptographic Backend Strategy & `RUSTSEC-2026-0387` Remediation

- **Status:** Adopted (Wave P.8 — `sigil-core`/`sigil-session`/`sigil-grpc` opt-in `aws-lc-p384` + `sigil-sigstore` consolidated onto `aws-lc-rs`)
- **Scope:** `sigil-core` (`signing`), `sigil-sigstore` (`signer`, `csr`, `rekor_upload`, `trust::chain`), `sigil-session` (`sign`, `trust`), `sigil-grpc` (`sigil-session-server`), `deny.toml`
- **Tracks:** `RUSTSEC-2026-0387` derogation in `deny.toml`
- **Supersedes:** nothing

---

## Context

SIGIL binds representation receipts (`RepresentationReceipt`), DSSE attestations (`DsseEnvelope`), capability leases (`CapabilityLease`), agent envelopes (`AgentEnvelope`), and session trust snapshots (`SignedTrustSnapshot`) with **ECDSA P-384 / SHA-384** (`algorithm = "ecdsa-p384-sha384"`).

### Current Dependency Graph

Inspection of `Cargo.lock` and workspace manifests (`crates/*/Cargo.toml`) establishes the following cryptographic dependency paths:

1. **`sigil-core` (`0.5.0`)**
   - Declares `#![forbid(unsafe_code)]` in `crates/sigil-core/src/lib.rs` (enforced by `scripts/check_contracts.py` per ADR-002).
   - Depends on `p384 = "0.13"` (`p384 0.13.1`, features `["ecdsa", "pkcs8"]`) in `crates/sigil-core/Cargo.toml`.
   - Defines the `ReceiptSigner` port trait, `EcdsaP384Signer`, and inline verification primitives (`verify_receipt_signature*`, `verifying_key_id*`) in `crates/sigil-core/src/signing.rs`.
   - Transitive chain: `p384 0.13.1` → `ecdsa 0.16.9` → `elliptic-curve 0.13.8` → `crypto-bigint 0.5.5` (and `primeorder 0.13.6`).
   - All downstream workspace crates that consume `sigil-core` (`sigil-cli`, `sigil-server`, `sigil-mcp`, `sigil-probe`, `sigil-multimodal`, `sigil-perception`, `sigil-s`, `sigil-vt`, `sigil-session`, `sigil-grpc`, `sigil-sigstore`) inherit `crypto-bigint 0.5.5`.

2. **`sigil-sigstore` (`0.5.0`)**
   - Uses **`aws-lc-rs 1.18.1`** (shared with `sigstore-trust-root 0.11.0` → `sigstore-crypto 0.11.0`) for ephemeral Fulcio P-384 key generation/signing (`signer.rs`, `rekor_upload.rs`), PKCS#10 CSR signing (`csr.rs`), and SPKI/SEC1/prehash ECDSA P-256/P-384 verification (`trust/ecdsa.rs`). `p256 0.13` and `p384 0.13` remain **dev-dependencies only** for X.509 test certificate construction.

3. **`sigil-session` (`0.5.0`) & `sigil-grpc` (`0.5.0`)**
   - `sigil-session` wraps `sigil-core::signing` (`EcdsaP384Signer`, `ReceiptSigner`, `verify_receipt_signature_inline_returning_key_id`, `verifying_key_id_inline`) in `crates/sigil-session/src/trust.rs` and `sign.rs`.
   - `sigil-grpc` (`sigil-session-server` binary) runs network-facing receipt issuance and verification (`SessionEvidence::from_p384` in `crates/sigil-grpc/src/service.rs`, `EcdsaP384Signer::from_pkcs8_pem` in `crates/sigil-grpc/src/main.rs`) and also lists `p256 0.13.2` and `p384 0.13.1` in `[dev-dependencies]`.

### Supply-Chain Advisory (`RUSTSEC-2026-0387`)

`cargo-deny` (`deny.toml`) flags `crypto-bigint 0.5.5` under **`RUSTSEC-2026-0387`** (constant-time timing variability in `crypto-bigint`, reachable through `elliptic-curve 0.13.8` / `p384 0.13.1` / `p256 0.13.2`). Currently `deny.toml` carries an explicit derogation:

```toml
{ id = "RUSTSEC-2026-0387", reason = "2026-12-13: crypto-bigint 0.5.5 via elliptic-curve/p384/p256 has no offline-compatible patch (0.7.x is semver-breaking); tracked by P.8 ADR migration to aws-lc-rs" }
```

The workspace is offline-capable (`--offline` with a pinned `Cargo.lock`) and enforces MSRV `1.88` (Rust edition `2024`). `crypto-bigint 0.7.x` is semver-breaking against `elliptic-curve 0.13.8` / `p384 0.13.1` / `p256 0.13.2`, so an in-place patch update via `cargo update` is not available without upgrading the entire RustCrypto `0.14` stack (which also ripples into `der`, `pkcs8`, `sec1`, `spki`, and `x509-cert`).

At the same time, secret-bearing signing operations (`EcdsaP384Signer::sign` in `sigil-core` and `sigil-session-server`, plus `SigstoreKeylessSigner::sign` in `sigil-sigstore`) are the primary side-channel exposure surface, whereas public-key verification operates on public inputs.

---

## Options Evaluated

### Option A: Stay on RustCrypto (`p384 0.13.1` / `p256 0.13.2`) and upgrade when `p384 0.14` / `crypto-bigint >= 0.7.6` ships

- **Pros:**
  - Pure-Rust compilation with zero C compiler, CMake, or assembler toolchain dependencies; preserves trivial cross-compilation and air-gapped builds.
  - Preserves deterministic RFC 6979 nonces in `EcdsaP384Signer::sign` with no test or caller behavioral changes.
  - Requires no immediate changes to `sigil-core`, `sigil-sigstore`, `sigil-session`, or `sigil-grpc`.
- **Cons:**
  - Leaves `RUSTSEC-2026-0387` active on secret-key scalar operations in `EcdsaP384Signer` and `SigstoreKeylessSigner` until upstream RustCrypto cuts stable `0.14` releases across `p384`, `p256`, `ecdsa`, `elliptic-curve`, `pkcs8`, `sec1`, and `x509-cert`, and until those crates are mirrored into the offline lockfile.
  - Provides no FIPS 140-3 cryptographic module option for sovereign/regulated server deployments.
  - Leaves `sigil-session-server` (`sigil-grpc`) on slower pure-Rust P-384 signing/verification while `aws-lc-rs 1.18.1` is already compiled in the workspace for `sigil-sigstore`.

### Option B: Replace RustCrypto P-384 unconditionally with `aws-lc-rs`

- **Pros:**
  - `aws-lc-rs 1.18.1` is already present in `Cargo.lock` (via `sigstore-crypto 0.11.0`), uses constant-time assembly implementations, carries FIPS 140-3 validation lineage, and delivers higher P-384 signing/verification throughput.
  - Removes `p384` (and, if `sigil-sigstore` P-256/P-384 verification and CSR paths are also migrated, removes `p256` and `crypto-bigint 0.5.5`) from the dependency graph immediately.
- **Cons:**
  - Forces `aws-lc-rs`'s C/CMake/NASM build toolchain onto **every** `sigil-core` consumer—including minimal library builds, `sigil-ffi` embeds, and air-gapped environments that do not enable `sigil-sigstore`.
  - Increases build surface and platform sensitivity (`cc`, CMake version, target-specific assembly flags) in offline/hermetic builds.
  - `aws-lc-rs` ECDSA signing uses hedged/randomized nonces rather than deterministic RFC 6979 nonces; any caller or conformance vector asserting byte-identical signatures for a fixed scalar would break unless updated to verify cryptographic validity instead of signature byte equality.
  - Couples `sigil-core`'s default build to a C/asm FFI crate (even though `sigil-core` itself keeps `#![forbid(unsafe_code)]` by calling safe Rust wrappers).

### Option C (Recommended): Feature-gated `ReceiptSigner` / verifier backend (`pure-rust` default + opt-in `aws-lc-p384` feature)

Keep the semantic signing and verification contract in `sigil-core` backend-agnostic while routing the P-384 implementation behind a Cargo feature boundary:

1. **Preserve the `sigil-core` semantic contract and pure-Rust default:**
   - `ReceiptSigner`, `ReceiptSignature`, `SignatureVerifyError`, `receipt_message`, and `verify_receipt_signature*` remain the single authoritative contract.
   - Default features keep the pure-Rust `p384` backend so `sigil-core`, `sigil-cli` (when built without Sigstore or in constrained air-gap toolchains), `sigil-ffi`, and MSRV `1.88` builds compile with zero C/CMake dependencies.
   - `sigil-core` retains `#![forbid(unsafe_code)]` in all feature configurations; any `aws-lc-rs` calls use safe wrapper APIs and are audited under the ADR-002 purity gate (`scripts/check_contracts.py` checks `unsafe`, `std::fs`, `std::process`, `std::net` in `crates/sigil-core/src`).

2. **Add opt-in `aws-lc-p384` feature for constant-time / FIPS / high-throughput deployments:**
   - Introduce `aws-lc-p384` on `sigil-core` (with `aws-lc-rs` as an optional dependency) implementing `EcdsaP384Signer` key loading/generation/signing and `verify_signature_with_key` / `parse_verifying_key_inline` over the exact same wire formats:
     - `algorithm`: `"ecdsa-p384-sha384"`
     - `signature`: 96-byte fixed-width `r || s` encoded as 192 lowercase hex characters
     - `key_id`: first 8 bytes of `SHA-256(uncompressed_97_byte_sec1_point)` as 16 lowercase hex characters
     - `spki_key_id` (in `sigil-session`): `SHA-256(spki_der)` as 64 lowercase hex characters
     - Key encodings: PKCS#8 PEM private keys, SPKI PEM public keys, and 97-byte uncompressed SEC1 hex points
   - Propagate `aws-lc-p384` through `sigil-session` and enable it on `sigil-grpc` (`sigil-session-server`) so network-facing receipt issuance and high-throughput verification use constant-time `aws-lc-rs` primitives without imposing CMake on pure-Rust library consumers.
   - In `sigil-sigstore` (which already pulls `aws-lc-rs 1.18.1` unconditionally via `sigstore-crypto 0.11.0`), ephemeral P-384 key generation/signing (`signer.rs`, `rekor_upload.rs`), CSR signing (`csr.rs`), and `verify_ecdsa_spki_or_sec1` / `verify_cert_prehash` (`trust/ecdsa.rs`) have been migrated to `aws-lc-rs`, moving `p256`/`p384` into `[dev-dependencies]`.

3. **Nonce & determinism contract:**
   - Document explicitly that `ReceiptSigner::sign` guarantees a valid `ecdsa-p384-sha384` signature (`r || s`, 96 bytes), **not** byte-identical signatures across repeated calls under `aws-lc-p384` (which uses randomized nonces, whereas `pure-rust` uses RFC 6979). Verification, `key_id`, `spki_key_id`, `receipt_message`, and `DsseEnvelope` payloads are 100% interoperable across both backends.

---

## Decision

Adopt **Option C**: keep pure-Rust `p384` as the default `sigil-core` backend for air-gap and MSRV portability, and add an opt-in `aws-lc-p384` feature targeting `sigil-core`, `sigil-session`, and `sigil-grpc` (`sigil-session-server`), alongside consolidating `sigil-sigstore` onto the `aws-lc-rs 1.18.1` dependency it already carries.

---

## Deprecation & Retirement Criteria for `RUSTSEC-2026-0387` in `deny.toml`

The `RUSTSEC-2026-0387` ignore entry in `deny.toml` is a **time-bounded derogation** (per CKODEX governance rules: derogation records failed state truthfully without rewriting it to pass). It MUST NOT be removed prematurely while `crypto-bigint 0.5.5` remains reachable, and it MUST be retired as soon as **either** of the following paths completes:

1. **Path 1 — Upstream RustCrypto Upgrade (Pure-Rust Default Fixed):**
   - `p384 >= 0.14` and `p256 >= 0.14` (with `crypto-bigint >= 0.7.6` or the upstream-fixed version resolving `RUSTSEC-2026-0387`) are released, compatible with workspace MSRV (`1.88`) and `der`/`pkcs8`/`sec1`/`x509-cert`, and mirrored into the offline lockfile (`Cargo.lock`).
   - Action: Upgrade `p384`/`p256` across `sigil-core`, `sigil-sigstore`, and `sigil-grpc` dev-dependencies, then delete the `RUSTSEC-2026-0387` ignore entry from `deny.toml`.

2. **Path 2 — Full `aws-lc-rs` Cutover (if `0.14` remains unavailable or air-gap CMake becomes baseline):**
   - Air-gapped CI/release builders standardize on C/CMake availability and `sigil-core`, `sigil-sigstore`, and `sigil-grpc` remove `p384`/`p256` from dependencies and dev-dependencies, eliminating `crypto-bigint 0.5.5` from `Cargo.lock`.
   - Action: Delete the `RUSTSEC-2026-0387` ignore entry from `deny.toml`.

### Mandatory Verification Gate Before Removing the Derogation

Before `RUSTSEC-2026-0387` is removed from `deny.toml`, all of the following MUST pass offline:

1. `cargo tree --offline -i crypto-bigint` confirms either zero dependents or only a non-advisory version (`>= 0.7.6` / patched release).
2. `cargo deny check advisories` passes with `RUSTSEC-2026-0387` removed from `[advisories].ignore` (both default features and `--all-features`).
3. Cross-backend interoperability tests pass: signatures produced by the `pure-rust` backend verify under `aws-lc-p384`, and signatures produced by `aws-lc-p384` verify under `pure-rust`, with identical `key_id`, `spki_key_id`, and `DsseEnvelope` outcomes.
4. `python3 scripts/check_contracts.py` confirms `sigil-core` retains `#![forbid(unsafe_code)]` with zero `std::fs` / `std::process` / `std::net` / `unsafe` violations.

---

## Consequences

- **Positive:** Protects network-facing `sigil-session-server` and FIPS deployments with constant-time `aws-lc-rs` P-384 without breaking pure-Rust air-gapped library builds or forcing CMake onto downstream `sigil-core` users who do not enable `sigil-sigstore`.
- **Negative / Trade-offs:** Requires maintaining dual-backend CI matrix coverage (`default` and `--features aws-lc-p384`) and keeping signature-equality assertions in tests decoupled from deterministic RFC 6979 nonces when `aws-lc-p384` is active.
- **Follow-up (remaining):** Path 1/2 retirement of the `RUSTSEC-2026-0387` derogation in `deny.toml` once `p384`/`p256` `0.14` (`crypto-bigint >= 0.7.6`) is available offline or air-gap policy standardizes on C/CMake `aws-lc-rs`. `sigil-core` / `sigil-session` / `sigil-grpc` opt-in `aws-lc-p384`, cross-backend interop tests (`crates/sigil-core/tests/crypto_interop.rs`), and `sigil-sigstore` runtime `aws-lc-rs` consolidation are implemented.

---

## Resolution Update (2026-12-31)

**Path 1 completed.** The workspace upgraded to `p384 0.14.0` (`crypto-bigint 0.7.12`), retired the `RUSTSEC-2026-0387` derogation (`[advisories].ignore = []` in `deny.toml`), banned `p256` and `x-wing` in `deny.toml`, added FIPS 204 `ML-DSA-65` and `ML-DSA-87` signers/verifiers in `sigil-core`, and separated the strict CNSA 2.0 sovereign profile (`TLS13_AES_256_GCM_SHA384`, `MLKEM1024` / `SECP384R1MLKEM1024`, `ML-DSA-87`, RSA `>= 3072`) from commercial PQC (`TLS13_CHACHA20_POLY1305_SHA256`, `MLKEM768`, `ML-DSA-65`). `sigil-sigstore` enforces the same sovereign TLS 1.3 profile by default unless `--features legacy-public-sigstore-p256` is explicitly enabled as an external third-party boundary derogation.
