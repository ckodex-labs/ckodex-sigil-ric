//! Container bases — toolchain images with caches mounted.
//!
//! Every lane runs in a `rust:<ver>-bookworm` container with the repo
//! mounted at `/src` and persistent cache volumes for the cargo
//! registry, git checkouts, and the target dir (keyed per toolchain so
//! MSRV and 1.90 artifacts never mix).

use dagger_sdk::{Container, Directory, HostDirectoryOpts, Query};

/// Product MSRV — mirrors `rust-version` in the workspace Cargo.toml.
/// Floor is 1.88: image 0.25.10 / icu 2.3.x / idna_adapter declare it,
/// and clap_lex 1.x needs edition-2024-capable Cargo to even parse.
pub const MSRV: &str = "1.88";

/// Repo checkout mounted read-only-ish (target/ is a cache overlay).
pub fn source(client: &Query) -> Directory {
    client.host().directory_opts(
        ".",
        HostDirectoryOpts {
            exclude: Some(vec![
                "target",
                "ci/target",
                ".git",
                "ci-out",
                ".ref-models",
                "reports",
                "research_notes",
                "claude-code-mission",
            ]),
            include: None,
            no_cache: None,
            gitignore: None,
        },
    )
}

/// rust:<ver> + rustfmt + llvm-tools-preview + pinned Zig, cargo
/// caches mounted. Zig is a workspace build dependency — sigil-tokenizer's
/// build.rs compiles libzig_tiktoken.a unconditionally. Tesseract and
/// ffmpeg are test dependencies: the model-view vectors run real OCR
/// (CV-RIC-029) and the whisper/16k-filtered view runs real ffmpeg, and
/// both fail rather than skip when the tool is missing.
///
/// Container image digest pinning: every toolchain image is pinned by its
/// multi-arch OCI manifest digest so upstream tag mutability cannot alter builds.
fn rust_image(version: &str) -> &'static str {
    match version {
        "1.88" => "rust:1.88-bookworm@sha256:af306cfa71d987911a781c37b59d7d67d934f49684058f96cf72079c3626bfe0",
        "1.90" => "rust:1.90-bookworm@sha256:3914072ca0c3b8aad871db9169a651ccfce30cf58303e5d6f2db16d1d8a7e58f",
        other => panic!("unpinned rust container image version: {other}"),
    }
}

pub fn rust(client: &Query, version: &str) -> Container {
    let image = rust_image(version);
    let target_cache = client.cache_volume(format!("sigil-target-{version}"));
    client
        .container()
        .from(image)
        .with_exec(sh(
            "rustup component add rustfmt clippy llvm-tools-preview && \
             apt-get update -qq && \
             apt-get install -y -qq python3 python3-pip xz-utils curl ca-certificates \
               tesseract-ocr ffmpeg && \
             pip3 install --break-system-packages --quiet tiktoken==0.12.0",
        ))
        .with_exec(sh(ZIG_INSTALL))
        .with_mounted_directory("/src", source(client))
        .with_mounted_cache(
            "/usr/local/cargo/registry",
            client.cache_volume("sigil-cargo-registry"),
        )
        .with_mounted_cache(
            "/usr/local/cargo/git",
            client.cache_volume("sigil-cargo-git"),
        )
        .with_mounted_cache("/src/target", target_cache)
        .with_workdir("/src")
}

/// `rust()` plus the Qwen2-VL reference files the interpreter tests need.
/// SIGIL does not redistribute them; the script fetches them from their
/// Hugging Face repository at the pinned revision and checks each SHA-384,
/// and skips any file already present with its pinned digest (cached across
/// runs in the `sigil-ref-models-v1` volume).
pub fn with_ref_assets(client: &Query, ctr: Container) -> Container {
    ctr.with_mounted_cache(
        "/src/.ref-models",
        client.cache_volume("sigil-ref-models-v1"),
    )
    .with_exec(sh(
        "scripts/reference/fetch_qwen2vl_assets.sh .ref-models/qwen2-vl-2b",
    ))
}

/// `rust()` plus the Go 1.27 toolchain — only the bindings lane
/// compiles/tests Go code (required for stdlib `crypto/mldsa`).
pub fn rust_go(client: &Query, version: &str) -> Container {
    rust(client, version).with_exec(sh(GO_INSTALL))
}

/// Wrap a shell string for `with_exec`.
pub fn sh(cmd: &str) -> Vec<String> {
    vec!["sh".to_string(), "-c".to_string(), cmd.to_string()]
}

const ZIG_INSTALL: &str = r#"set -eu
arch=$(uname -m)
case "$arch" in
  x86_64) sha="02aa270f183da276e5b5920b1dac44a63f1a49e55050ebde3aecc9eb82f93239" ;;
  aarch64) sha="958ed7d1e00d0ea76590d27666efbf7a932281b3d7ba0c6b01b0ff26498f667f" ;;
  *) echo "unsupported arch: $arch" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "https://ziglang.org/download/0.15.2/zig-${arch}-linux-0.15.2.tar.xz" -o "$tmp/zig.tar.xz"
echo "${sha}  $tmp/zig.tar.xz" | sha256sum -c -
tar -xJf "$tmp/zig.tar.xz" -C /opt
ln -sf "/opt/zig-${arch}-linux-0.15.2/zig" /usr/local/bin/zig
zig version"#;

const GO_INSTALL: &str = r#"set -eu
arch=$(uname -m)
case "$arch" in
  x86_64) goarch="amd64"; sha="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91" ;;
  aarch64) goarch="arm64"; sha="6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb" ;;
  *) echo "unsupported arch: $arch" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "https://go.dev/dl/go1.27.5.linux-${goarch}.tar.gz" -o "$tmp/go.tar.gz"
echo "${sha}  $tmp/go.tar.gz" | sha256sum -c -
tar -xzf "$tmp/go.tar.gz" -C /usr/local
ln -sf /usr/local/go/bin/go /usr/local/bin/go
go version"#;

/// cargo-llvm-cov (taiki-e v0.9.4) and cargo-nextest (0.9.154) pinned binaries
/// verified against SHA-256 digests before extraction.
pub const LLVM_COV_INSTALL: &str = r#"set -eu
arch=$(uname -m)
case "$arch" in
  x86_64)
    cov_sha="d01fe75620737e7319bedcee93cd3a44d312ed0c0702cff6d4ea3e1a1f98b482"
    nxt_sha="4168dffaa1d41dd9490c7027e4f59fe654d0a139cebcc96bf418d42c7c4b0e31"
    ;;
  aarch64)
    cov_sha="ec696360f94e7fca7ab941f4ac234edb5e6172c3132eff7fd6458b240f8d22b9"
    nxt_sha="991bd6d0abb41769429936b95e3ae3f925e61a6098cc205d73aca3b1bffabe80"
    ;;
  *) echo "unsupported arch: $arch" >&2; exit 1 ;;
esac
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "https://github.com/taiki-e/cargo-llvm-cov/releases/download/v0.9.4/cargo-llvm-cov-${arch}-unknown-linux-gnu.tar.gz" -o "$tmp/cov.tar.gz"
echo "${cov_sha}  $tmp/cov.tar.gz" | sha256sum -c -
tar -xzf "$tmp/cov.tar.gz" -C /usr/local/cargo/bin
curl -fsSL "https://github.com/nextest-rs/nextest/releases/download/cargo-nextest-0.9.154/cargo-nextest-0.9.154-${arch}-unknown-linux-gnu.tar.gz" -o "$tmp/nxt.tar.gz"
echo "${nxt_sha}  $tmp/nxt.tar.gz" | sha256sum -c -
tar -xzf "$tmp/nxt.tar.gz" -C /usr/local/cargo/bin
cargo llvm-cov --version
cargo nextest --version"#;
