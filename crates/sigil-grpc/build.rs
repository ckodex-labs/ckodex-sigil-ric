//! Compile the session evidence proto with protox (pure Rust), so builds do
//! not depend on a system `protoc` and work in air-gapped CI.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "proto/sigil/session/v1/session_evidence.proto";
    println!("cargo:rerun-if-changed={proto}");
    let descriptors = protox::compile([proto], ["proto"])?;
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        .compile_fds(descriptors)?;
    Ok(())
}
