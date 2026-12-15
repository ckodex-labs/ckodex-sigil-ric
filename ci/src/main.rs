//! sigil-ci — Dagger CI driver.
//!
//! Usage (always via the engine): `dagger run cargo run -- <stage>`
//! where <stage> is one of the names below, or `all` for the full
//! verify lane. GitHub Actions jobs are thin wrappers that call
//! exactly this — no pipeline logic lives in YAML.

mod base;
mod stages;

use dagger_sdk::connect;
use eyre::{eyre, Result};

const STAGES: &[&str] = &[
    "all",
    "fmt",
    "contracts",
    "deny",
    "buf",
    "buf-breaking",
    "test",
    "clippy",
    "coverage",
    "zig-build",
    "bench",
    "bench-nightly",
    "red-team",
    "bindings",
    "conformance",
    "reports",
    "release",
    "sbom",
];

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let stage = args.first().cloned().unwrap_or_else(|| "all".into());
    let arg = args.get(1).cloned();

    connect(move |client| async move {
        match stage.as_str() {
            // The full verify lane, concurrent within one engine session.
            // contracts/fmt/zig-build never touch the cargo target lock, so
            // they overlap the compile-bound lanes; coverage runs nextest +
            // llvm-cov in one pass (into target/llvm-cov-target), avoiding a
            // redundant `cargo test --workspace` pass; clippy and reports'
            // cargo run share /src/target via cargo's target lock.
            // join! (not try_join!) — a failing lane must not cancel
            // siblings, so every lane's exports still land in ci-out.
            "all" => {
                // Pre-unpack the shared registry serially: concurrent cargo
                // invocations racing to unpack the same crate corrupt the
                // cache volume (flock does not hold across cache mounts).
                // After this, parallel lanes only read it.
                base::rust(&client, base::MSRV)
                    .with_exec(base::sh("cargo fetch"))
                    .sync()
                    .await?;
                let (contracts_r, fmt_r, deny_r, buf_r, zig_r, clippy_r, coverage_r, reports_r) =
                    tokio::join!(
                        stages::contracts(&client),
                        stages::fmt(&client),
                        stages::deny(&client),
                        stages::buf(&client),
                        stages::zig_build(&client),
                        stages::clippy(&client),
                        stages::coverage(&client),
                        stages::reports(&client),
                    );
                let failed: Vec<String> = [
                    ("contracts", contracts_r),
                    ("fmt", fmt_r),
                    ("deny", deny_r),
                    ("buf", buf_r),
                    ("zig-build", zig_r),
                    ("clippy", clippy_r),
                    ("coverage", coverage_r),
                    ("reports", reports_r),
                ]
                .into_iter()
                .filter_map(|(lane, r)| r.err().map(|e| format!("{lane}: {e}")))
                .collect();
                if !failed.is_empty() {
                    return Err(eyre!("verify lane failures:\n{}", failed.join("\n")));
                }
            }
            "fmt" => stages::fmt(&client).await?,
            "deny" => stages::deny(&client).await?,
            "buf" => stages::buf(&client).await?,
            "buf-breaking" => {
                let against = arg.unwrap_or_else(default_buf_against);
                stages::buf_breaking(&client, &against).await?;
            }
            "release" => stages::release(&client, &source_date_epoch()?).await?,
            "sbom" => stages::sbom(&client, &workspace_version()?).await?,
            "contracts" => stages::contracts(&client).await?,
            "test" => stages::test(&client).await?,
            "clippy" => stages::clippy(&client).await?,
            "coverage" => stages::coverage(&client).await?,
            "zig-build" => stages::zig_build(&client).await?,
            "bench" => {
                let preset = arg.unwrap_or_else(|| "small".into());
                stages::bench(&client, &preset).await?;
            }
            "bench-nightly" => stages::bench_nightly(&client).await?,
            "red-team" => stages::red_team(&client).await?,
            "bindings" => stages::bindings(&client).await?,
            "conformance" => stages::conformance(&client).await?,
            "reports" => stages::reports(&client).await?,
            other => {
                return Err(eyre!(
                    "unknown stage '{other}' — expected one of: {}",
                    STAGES.join(", ")
                ))
            }
        }
        Ok(())
    })
    .await
    .map_err(|e| eyre!("dagger pipeline failed: {e}"))
}

/// The commit time of HEAD, so a release archive's mtimes depend only on the
/// commit (reproducible builds).
fn source_date_epoch() -> Result<String> {
    let out = std::process::Command::new("git")
        .args(["log", "-1", "--format=%ct"])
        .output()?;
    if !out.status.success() {
        return Err(eyre!(
            "git log failed: SOURCE_DATE_EPOCH needs a git checkout"
        ));
    }
    Ok(String::from_utf8(out.stdout)?.trim().to_string())
}

/// `[workspace.package] version` from the root Cargo.toml.
fn workspace_version() -> Result<String> {
    let manifest = std::fs::read_to_string("Cargo.toml")?;
    manifest
        .lines()
        .find_map(|l| {
            l.strip_prefix("version = \"")
                .and_then(|v| v.strip_suffix('"'))
        })
        .map(str::to_string)
        .ok_or_else(|| eyre!("no version in Cargo.toml"))
}

/// Default `--against` target for `buf-breaking` when no CLI argument is given.
/// Uses `BUF_AGAINST` if set, otherwise the repository's `main` branch proto dir.
fn default_buf_against() -> String {
    if let Ok(against) = std::env::var("BUF_AGAINST") {
        if !against.trim().is_empty() {
            return against;
        }
    }
    let repo = std::env::var("GITHUB_REPOSITORY")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "ckodex-labs/ckodex-sigil-ric".to_string());
    format!("https://github.com/{repo}.git#branch=main,subdir=crates/sigil-grpc/proto")
}
