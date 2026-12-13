# Verifying a SIGIL release

Every release from v0.4.0 on is triggered by `.github/workflows/release.yml`
from the tagged commit and built inside the Dagger pipeline
(`ci/src/stages.rs`, stages `release` and `sbom`). Signing is keyless:
Sigstore certificates are issued to the GitHub OIDC identity of the signing
workflow, so there is no long-lived signing key.

From v0.5.0 on, builds, SBOM generation, SLSA L3 build provenance, and keyless
signing run inside the isolated reusable workflow
`.github/workflows/release-build-reusable.yml`:

- `release.yml` (`verify` → `build-and-attest` → `publish`) separates release
  publishing (`publish`, which holds only `contents: write`) from the build
  and attestation boundary (`build-and-attest`, which holds `contents: read`,
  `id-token: write`, and `attestations: write`, and never receives `contents: write`).
- `release-build-reusable.yml` (`on: workflow_call`, `permissions: {}`) runs
  `build` (`x86_64` and `aarch64`, `contents: read`), `sbom` (`contents: read`),
  and `attest` (`contents: read`, `id-token: write`, `attestations: write`),
  verifies `SHA384SUMS`, computes `SHA256SUMS`, emits SLSA build provenance and
  CycloneDX SBOM attestations, signs every artifact with `cosign sign-blob`,
  and hands the signed bundle (`dist-signed`) back to `publish`.

Each release carries:

| File | What it is |
|---|---|
| `sigil-<version>-<arch>-unknown-linux-gnu.tar.gz` | `sigil-cli`, `sigil-session-server`, `libsigil.a` and `libsigil.so`, the C header, licences, README and changelog, for x86_64 and aarch64 Linux (glibc 2.35 or later, built in `rust:1.88-bookworm`) |
| `SHA384SUMS`, `SHA256SUMS` | checksums of the archives (and, for SHA-256, the SBOM) |
| `sigil-<version>.cdx.json` | CycloneDX SBOM of the source tree (syft) |
| `*.sigstore.json` | a Sigstore bundle per file: signature, certificate and transparency-log proof |

GitHub also stores SLSA build provenance and an SBOM attestation for each
archive (`gh attestation`).

## 1. Checksums

    sha384sum --check SHA384SUMS        # macOS: shasum -a 384 -c SHA384SUMS

## 2. Signature (cosign 2.x or 3.x)

For releases built through the isolated reusable workflow (`v0.5.0` and later),
the OIDC `job_workflow_ref` identity belongs to `.github/workflows/release-build-reusable.yml`:

    v=v0.5.0
    f=sigil-${v#v}-x86_64-unknown-linux-gnu.tar.gz
    cosign verify-blob "$f" --bundle "$f.sigstore.json" \
      --certificate-identity "https://github.com/ckodex-labs/ckodex-sigil-ric/.github/workflows/release-build-reusable.yml@refs/tags/$v" \
      --certificate-oidc-issuer https://token.actions.githubusercontent.com

(For `v0.4.x` releases signed before the reusable workflow split, substitute
`.github/workflows/release.yml@refs/tags/$v`.)

The identity pins both the reusable build-and-attest workflow file and the tag:
a signature made by any other workflow, branch or repository does not verify.
Check `SHA384SUMS.sigstore.json` the same way to trust the checksum file.

## 3. Build provenance and SBOM attestation (GitHub CLI)

    gh attestation verify "$f" --repo ckodex-labs/ckodex-sigil-ric \
      --signer-workflow ckodex-labs/ckodex-sigil-ric/.github/workflows/release-build-reusable.yml
    gh attestation verify "$f" --repo ckodex-labs/ckodex-sigil-ric \
      --signer-workflow ckodex-labs/ckodex-sigil-ric/.github/workflows/release-build-reusable.yml \
      --predicate-type https://cyclonedx.org/bom

The provenance names the isolated reusable workflow, the triggering workflow
run, the commit and the runner that built the archive.

## 4. Rebuild it yourself

The archive is byte-stable for a commit on a given architecture: entries
sorted, owner 0, mtimes set to the commit time, gzip without a timestamp.

    git checkout "$v"
    dagger run cargo run --release --manifest-path ci/Cargo.toml -- release
    sha384sum dist/*.tar.gz

A rebuild of the same commit gave the same archive digest twice in a row on
the maintainer's machine (2026-11-23). Whether a rebuild on a different host
matches depends on the Rust toolchain image resolving to the same build, which
this release does not pin by digest.

## What is not in a release

SIGIL's Qwen2-VL interpreter needs Qwen2-VL-2B's tokenizer and processor
files. They are not redistributed; fetch them from their original repository
(`docs/reference-models/QWEN2-VL-2B.md`). No macOS or Windows binaries are
published yet; build from source with `cargo build --release -p sigil-cli -p sigil-grpc`.
