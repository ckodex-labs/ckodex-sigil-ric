use std::{env, path::PathBuf, process::Command};

fn main() {
    if env::var_os("CARGO_FEATURE_BLOOD_BACKEND").is_none() {
        return;
    }
    println!("cargo:rerun-if-env-changed=BLOOD");

    let blood = env::var("BLOOD").unwrap_or_else(|_| "blood".to_string());
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root");
    let pkg_dir = repo_root.join("blood/multimodal");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out_lib = out_dir.join("libblood_multimodal.a");

    for src in ["package.blood", "fusion.blood", "ffi.blood"] {
        println!("cargo:rerun-if-changed={}", pkg_dir.join(src).display());
    }
    println!(
        "cargo:rerun-if-changed={}",
        repo_root.join("blood/workspace.blood").display()
    );

    let status = Command::new(&blood)
        .current_dir(repo_root.join("blood"))
        .args(["build", "multimodal", "--release", "--emit", "staticlib"])
        .args(["--rt-prefix", "blood_multimodal_rt"])
        .arg("-o")
        .arg(&out_lib)
        .status()
        .unwrap_or_else(|e| panic!("failed to invoke {blood} (set BLOOD=/path/to/blood): {e}"));
    if !status.success() {
        panic!("{blood} build multimodal failed with status {status}");
    }

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=blood_multimodal");
}
