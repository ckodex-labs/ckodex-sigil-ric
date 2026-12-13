use std::{env, path::PathBuf, process::Command};

fn check_zig_version(zig: &str) {
    let output = Command::new(zig)
        .arg("version")
        .output()
        .unwrap_or_else(|err| panic!("failed to invoke {zig} version: {err}"));
    if !output.status.success() {
        panic!("{zig} version failed with status {}", output.status);
    }

    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let mut parts = version.split('.');
    let major_minor = match (parts.next(), parts.next()) {
        (Some(major), Some(minor)) => format!("{major}.{minor}"),
        _ => version.clone(),
    };

    if major_minor != "0.15" {
        if env::var("SIGIL_STRICT_ZIG_VERSION").as_deref() == Ok("1") {
            panic!("expected zig 0.15.x, found {version} (SIGIL_STRICT_ZIG_VERSION=1)");
        }
        println!(
            "cargo:warning=expected zig 0.15.x, found {version} (set SIGIL_STRICT_ZIG_VERSION=1 to fail)"
        );
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=ZIG");
    println!("cargo:rerun-if-env-changed=SIGIL_STRICT_ZIG_VERSION");

    let zig = env::var("ZIG").unwrap_or_else(|_| "zig".to_string());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|path| path.parent())
        .expect("workspace root");
    let zig_dir = repo_root.join("zig/tiktoken");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_lib = out_dir.join("libzig_tiktoken.a");

    for source in [
        "src/lib.zig",
        "src/unicode_props.zig",
        "src/assets/r50k_base.tiktoken",
        "src/assets/p50k_base.tiktoken",
        "src/assets/cl100k_base.tiktoken",
        "src/assets/o200k_base.tiktoken",
    ] {
        println!("cargo:rerun-if-changed={}", zig_dir.join(source).display());
    }

    check_zig_version(&zig);

    let status = Command::new(&zig)
        .current_dir(&zig_dir)
        .arg("build-lib")
        .arg("-O")
        .arg("ReleaseSafe")
        .arg("-fPIC")
        .arg("-fcompiler-rt")
        .arg("-fno-stack-check")
        .arg(format!("-femit-bin={}", out_lib.display()))
        .arg("src/lib.zig")
        .status()
        .unwrap_or_else(|err| panic!("failed to invoke {zig}: {err}"));

    if !status.success() {
        panic!("{zig} build-lib failed with status {status}");
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=zig_tiktoken");
    println!("cargo:lib_dir={}", out_dir.display());
}
