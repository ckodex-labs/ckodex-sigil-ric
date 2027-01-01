//! Pipeline stages — one function per CI lane, each returning a
//! Container (or exporting artifacts) so failures propagate as errors.

use crate::base::{rust, rust_go, sh, source, with_ref_assets, LLVM_COV_INSTALL, MSRV};
use dagger_sdk::Query;
use eyre::Result;

/// cargo deny check advisories bans licenses sources
pub async fn deny(client: &Query) -> Result<()> {
    rust(client, MSRV)
        .with_exec(sh("set -eu; command -v cargo-deny >/dev/null 2>&1 || { \
             arch=$(uname -m); \
             case \"$arch\" in \
               x86_64) sha=\"f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c\" ;; \
               aarch64) sha=\"7058ed596d0c395c793f8b9da2a5f9c1701bcf80988bead0e3774b30fc15b68d\" ;; \
               *) echo \"unsupported arch: $arch\" >&2; exit 1 ;; \
             esac; \
             tmp=$(mktemp -d); trap 'rm -rf \"$tmp\"' EXIT; \
             curl -fsSL \"https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-${arch}-unknown-linux-musl.tar.gz\" -o \"$tmp/deny.tar.gz\"; \
             echo \"${sha}  $tmp/deny.tar.gz\" | sha256sum -c -; \
             tar -xzf \"$tmp/deny.tar.gz\" --strip-components=1 -C /usr/local/cargo/bin --wildcards '*/cargo-deny'; \
             }"))
        .with_exec(sh(
            "CARGO_HOME=/tmp/cargo-deny-home cargo deny check advisories bans licenses sources",
        ))
        .sync()
        .await?;
    Ok(())
}

/// buf lint in crates/sigil-grpc/proto
pub async fn buf(client: &Query) -> Result<()> {
    client
        .container()
        .from(BUF_IMAGE)
        .with_mounted_directory("/src", source(client))
        .with_workdir("/src/crates/sigil-grpc/proto")
        .with_exec(vec!["buf".to_string(), "lint".to_string()])
        .sync()
        .await?;
    Ok(())
}

/// buf breaking check in crates/sigil-grpc/proto against a git ref/target.
/// Opt-in stage once proto v1 freezes.
pub async fn buf_breaking(client: &Query, against: &str) -> Result<()> {
    client
        .container()
        .from(BUF_IMAGE)
        .with_mounted_directory("/src", source(client))
        .with_workdir("/src/crates/sigil-grpc/proto")
        .with_exec(vec![
            "buf".to_string(),
            "breaking".to_string(),
            "--against".to_string(),
            against.to_string(),
        ])
        .sync()
        .await?;
    Ok(())
}

/// cargo fmt --all -- --check
pub async fn fmt(client: &Query) -> Result<()> {
    rust(client, MSRV)
        .with_exec(sh("cargo fmt --all -- --check"))
        .sync()
        .await?;
    Ok(())
}

/// python3 scripts/check_contracts.py && python3 scripts/check_docs_links.py
pub async fn contracts(client: &Query) -> Result<()> {
    rust(client, MSRV)
        .with_exec(sh(
            "python3 scripts/check_contracts.py && python3 scripts/check_docs_links.py",
        ))
        .sync()
        .await?;
    Ok(())
}

/// cargo test --workspace
pub async fn test(client: &Query) -> Result<()> {
    with_ref_assets(client, rust(client, MSRV))
        .with_exec(sh("cargo test --workspace"))
        .sync()
        .await?;
    Ok(())
}

/// cargo clippy --workspace --all-targets -- -D warnings
pub async fn clippy(client: &Query) -> Result<()> {
    rust(client, MSRV)
        .with_exec(sh("cargo clippy --workspace --all-targets -- -D warnings"))
        .with_exec(sh(
            "cargo clippy -p sigil-grpc --features aws-lc-p384 --all-targets -- -D warnings",
        ))
        .sync()
        .await?;
    Ok(())
}

/// Coverage gate: nextest + llvm-cov ≥80% lines in one pass, export lcov.info to ./ci-out/.
pub async fn coverage(client: &Query) -> Result<()> {
    let ctr = with_ref_assets(client, rust(client, MSRV))
        .with_exec(sh(LLVM_COV_INSTALL))
        .with_exec(sh(
            "mkdir -p /out && cargo llvm-cov nextest --workspace --lcov \
             --output-path /out/lcov.info --fail-under-lines 80",
        ));
    ctr.file("/out/lcov.info")
        .export("ci-out/lcov.info")
        .await?;
    Ok(())
}

/// Zig tokenizer static lib (ReleaseSafe) — smoke that lib.zig builds.
pub async fn zig_build(client: &Query) -> Result<()> {
    rust(client, MSRV)
        .with_exec(sh(
            "zig build-lib -O ReleaseSafe -fPIC -fcompiler-rt -fno-stack-check \
             -femit-bin=/tmp/libzig_tiktoken.a zig/tiktoken/src/lib.zig",
        ))
        .sync()
        .await?;
    Ok(())
}

/// Benchmark regression for one preset (small|medium); exports the
/// result JSON to ./ci-out/bench-<preset>.json.
pub async fn bench(client: &Query, preset: &str) -> Result<()> {
    let out = format!("/out/bench-{preset}.json");
    let ctr = rust(client, MSRV)
        .with_exec(sh("mkdir -p /out"))
        .with_exec(sh(&format!(
            "cargo run -p sigil-cli --release -- bench --preset {preset} \
             --report-format json --baseline-dir bench/baselines --output {out}"
        )));
    ctr.file(&out)
        .export(format!("ci-out/bench-{preset}.json"))
        .await?;
    Ok(())
}

/// Binding smoke tests — zig libs, Python py_compile + benchmark,
/// libsigil cdylib + wasm artifact, Go test + bench binary.
pub async fn bindings(client: &Query) -> Result<()> {
    rust_go(client, MSRV)
        .with_exec(sh("mkdir -p zig/tiktoken/zig-out/lib && \
             zig build-lib -dynamic -O ReleaseSafe -fPIC -fcompiler-rt -fno-stack-check \
               -femit-bin=zig/tiktoken/zig-out/lib/libzig_tiktoken.so \
               zig/tiktoken/src/lib.zig && \
             zig build-lib -O ReleaseSafe -fPIC -fcompiler-rt -fno-stack-check \
               -femit-bin=zig/tiktoken/zig-out/lib/libzig_tiktoken.a \
               zig/tiktoken/src/lib.zig"))
        .with_exec(sh(
            "export SIGIL_TIKTOKEN_LIB=$PWD/zig/tiktoken/zig-out/lib/libzig_tiktoken.so \
             PYTHONPATH=$PWD/bindings/python PYTHONDONTWRITEBYTECODE=1 && \
             pip3 install --break-system-packages --quiet cryptography pytest && \
             python3 -m py_compile bindings/python/sigil_tiktoken/__init__.py \
               bindings/python/sigil_tiktoken/session_verify/*.py \
               bindings/python/benchmark.py && \
             python3 bindings/python/benchmark.py --json --rounds 1 \
               --corpus bench/corpora/small.json",
        ))
        .with_exec(sh("cargo build -p sigil-ffi --release && \
             bash scripts/build_ffi_shared.sh && scripts/build_wasm.sh && \
             ls -l target/release/libsigil.* zig/tiktoken/zig-out/sigil.wasm"))
        .with_exec(sh(
            "export SIGIL_TIKTOKEN_LIB=$PWD/target/release/libsigil.so \
             PYTHONPATH=$PWD/bindings/python PYTHONDONTWRITEBYTECODE=1 && \
             pytest -p no:cacheprovider bindings/python/tests/test_session_verify.py && \
             python3 bindings/python/benchmark.py --json --rounds 1 \
               --corpus bench/corpora/small.json",
        ))
        .with_exec(sh("cd bindings/go && go vet ./... && go test ./... && \
             go run ./cmd/sigil-bench --json --rounds 1 \
               --corpus ../../bench/corpora/small.json"))
        .with_exec(sh("cargo build -p sigil-cli --release && \
             SIGIL_TIKTOKEN_LIB=\"$PWD/target/release/libsigil.so\" \
             PATH=\"$PWD/target/release:$PATH\" PYTHONDONTWRITEBYTECODE=1 \
             python3 scripts/verify_cross_lang_session.py"))
        .sync()
        .await?;
    Ok(())
}

/// Nightly benchmark trend: all four presets + telemetry + burn-in +
/// staged-rollout renders. Unlike `reports` this lane collects signal —
/// no `--fail-on-not-ready`. Exports everything to ./ci-out/nightly/.
pub async fn bench_nightly(client: &Query) -> Result<()> {
    let mut ctr = rust(client, MSRV).with_exec(sh("mkdir -p /out"));
    for preset in ["small", "medium", "stress", "throughput"] {
        let baseline_arg = if preset == "throughput" {
            ""
        } else {
            " --baseline-dir bench/baselines"
        };
        ctr = ctr.with_exec(sh(&format!(
            "cargo run -p sigil-cli --release -- bench --preset {preset} \
             --report-format json{baseline_arg} --output /out/{preset}.json"
        )));
    }
    ctr = ctr
        .with_exec(sh("cargo run -p sigil-cli --release -- telemetry \
             --benchmark /out/small.json --benchmark /out/medium.json \
             --benchmark /out/stress.json --deployment-mode monitor \
             --monitor-shadow-enabled --false-positive-rate 0.0 \
             --false-positive-rate-threshold 0.01 \
             --unresolved-high-severity-findings 0 --rollback-ready \
             --source nightly-benchmark \
             --evidence-ref /out/small.json --evidence-ref /out/medium.json \
             --evidence-ref /out/stress.json --output /out/telemetry.json"))
        .with_exec(sh("python3 scripts/render_burn_in_report.py \
             --benchmark /out/stress.json --telemetry /out/telemetry.json \
             --markdown-out /out/burn-in.md --json-out /out/burn-in.json"))
        .with_exec(sh("python3 scripts/render_launch_readiness.py \
             --stage staged_rollout --assume-commands-pass \
             --burn-in-report /out/burn-in.json \
             --markdown-out /out/staged-rollout.md \
             --json-out /out/staged-rollout.json"));
    ctr.directory("/out").export("ci-out/nightly").await?;
    Ok(())
}

/// Adaptive red-team, hostile-parser, hostile-VT, hostile-session, and gRPC
/// load-resilience suite (Wave 3.4 nightly lane).
pub async fn red_team(client: &Query) -> Result<()> {
    rust(client, MSRV)
        .with_exec(sh("cargo test -p sigil-core --test red_team_adaptive && \
             cargo test -p sigil-perception --test hostile_parsers && \
             cargo test -p sigil-vt --test hostile_vt && \
             cargo test -p sigil-session --test hostile_session && \
             cargo test -p sigil-grpc --test grpc_load_resilience"))
        .sync()
        .await?;
    Ok(())
}

/// vt-conformance lane: libghostty-vt cross-check needs Rust 1.90 +
/// pinned Zig — confined to this lane, the runtime path never sees it.
pub async fn conformance(client: &Query) -> Result<()> {
    rust(client, "1.90")
        .with_exec(sh("cargo test -p sigil-vt --features conformance"))
        .with_exec(sh("cargo clippy -p sigil-vt --features conformance \
             --all-targets -- -D warnings"))
        .sync()
        .await?;
    Ok(())
}

/// Report lane: contracts render + launch readiness + burn-in smoke +
/// staged-rollout smoke; exports generated artifacts to ./ci-out/.
pub async fn reports(client: &Query) -> Result<()> {
    let ctr = rust(client, MSRV)
        .with_exec(sh("mkdir -p /out"))
        .with_exec(sh("python3 scripts/render_qa_scorecard.py \
             --markdown-out /out/qa-scorecard.generated.md \
             --json-out /out/qa-scorecard.generated.json \
             --comment-out /out/qa-scorecard.comment.md"))
        .with_exec(sh("python3 scripts/render_launch_readiness.py \
             --stage internal_qa --assume-commands-pass \
             --markdown-out /out/launch-readiness.generated.md \
             --json-out /out/launch-readiness.generated.json"))
        .with_exec(sh("cargo run -p sigil-cli -- telemetry \
             --benchmark bench/baselines/correctness/small.json \
             --benchmark bench/baselines/correctness/medium.json \
             --benchmark bench/baselines/correctness/stress.json \
             --deployment-mode monitor --monitor-shadow-enabled \
             --false-positive-rate 0.0 --false-positive-rate-threshold 0.01 \
             --unresolved-high-severity-findings 0 --rollback-ready \
             --source ci-smoke \
             --evidence-ref bench/baselines/correctness/small.json \
             --evidence-ref bench/baselines/correctness/medium.json \
             --evidence-ref bench/baselines/correctness/stress.json \
             --output /out/burn-in-smoke.telemetry.json"))
        .with_exec(sh("python3 scripts/render_burn_in_report.py \
             --benchmark bench/baselines/correctness/stress.json \
             --telemetry /out/burn-in-smoke.telemetry.json \
             --markdown-out /out/burn-in-smoke.generated.md \
             --json-out /out/burn-in-smoke.generated.json \
             --fail-on-not-ready"))
        .with_exec(sh("python3 scripts/render_launch_readiness.py \
             --stage staged_rollout --assume-commands-pass \
             --burn-in-report /out/burn-in-smoke.generated.json \
             --markdown-out /out/staged-rollout-smoke.generated.md \
             --json-out /out/staged-rollout-smoke.generated.json"));
    ctr.directory("/out").export("ci-out").await?;
    Ok(())
}

/// Release artifacts for the engine's own platform, exported to ./dist/:
/// `sigil-<version>-<triple>.tar.gz` (sigil-cli, sigil-session-server, libsigil
/// static and shared, the C header, licences, README, changelog) and its `.sha384`. The archive
/// is byte-stable for a commit: sorted entries, fixed owner, mtime from
/// SOURCE_DATE_EPOCH, gzip without a timestamp. Signing and provenance are
/// not done here; the release workflow does them keylessly with the
/// workflow's GitHub OIDC identity, so no key reaches this pipeline.
pub async fn release(client: &Query, source_date_epoch: &str) -> Result<()> {
    rust(client, MSRV)
        .with_env_variable("SOURCE_DATE_EPOCH", source_date_epoch)
        .with_exec(sh(RELEASE_BUILD))
        .directory("/dist")
        .export("dist")
        .await?;
    Ok(())
}

/// CycloneDX SBOM of the source tree (Cargo.lock and the Python reference
/// scripts' imports), exported to ./dist/sigil-<version>.cdx.json.
pub async fn sbom(client: &Query, version: &str) -> Result<()> {
    let name = format!("sigil-{version}.cdx.json");
    client
        .container()
        .from(SYFT_IMAGE)
        .with_mounted_directory("/src", source(client))
        .with_exec(vec![
            "/syft".to_string(),
            "scan".to_string(),
            "dir:/src".to_string(),
            "--source-name".to_string(),
            "sigil".to_string(),
            "--source-version".to_string(),
            version.to_string(),
            "--exclude".to_string(),
            "./.ref-models/**".to_string(),
            "-o".to_string(),
            format!("cyclonedx-json=/out/{name}"),
        ])
        .file(format!("/out/{name}"))
        .export(format!("dist/{name}"))
        .await?;
    Ok(())
}

/// Syft, pinned by OCI multi-arch manifest digest (2026-11-23).
const SYFT_IMAGE: &str = "anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a";

/// Buf, pinned by OCI multi-arch manifest digest (2026-12-13).
const BUF_IMAGE: &str = "bufbuild/buf:1.76.0@sha256:d81ef436d89faaffda2f5241ebccc9e4a5a9c3aed626a2dab1a54086b01487ed";

const RELEASE_BUILD: &str = r#"set -eu
ver=$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -1)
triple=$(rustc -vV | sed -n 's/^host: //p')
cargo build --release --locked -p sigil-cli -p sigil-ffi
cargo build --release --locked -p sigil-grpc --features aws-lc-p384
scripts/build_ffi_shared.sh
name="sigil-$ver-$triple"
d="/stage/$name"
mkdir -p "$d/bin" "$d/lib" "$d/include" /dist
cp target/release/sigil-cli target/release/sigil-session-server "$d/bin/"
strip "$d/bin/sigil-cli" "$d/bin/sigil-session-server"
cp target/release/libsigil.a target/release/libsigil.so "$d/lib/"
cp bindings/c/sigil_tiktoken.h "$d/include/"
cp LICENSE LICENSE-APACHE README.md CHANGELOG.md "$d/"
"$d/bin/sigil-cli" --version
"$d/bin/sigil-session-server" --help >/dev/null
tar --sort=name --owner=0 --group=0 --numeric-owner --mtime="@$SOURCE_DATE_EPOCH"   -C /stage -cf - "$name" | gzip -n -9 > "/dist/$name.tar.gz"
(cd /dist && sha384sum "$name.tar.gz" > "$name.tar.gz.sha384")"#;
