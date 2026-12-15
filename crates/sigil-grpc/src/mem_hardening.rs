//! Process-level memory protection and core-dump suppression (`P0-05`).

/// Disable core dumps (`RLIMIT_CORE = 0`) so secret keys in process memory
/// cannot be written to disk on abort or signal.
///
/// # Errors
/// Returns an error description if the platform resource limit call fails.
#[cfg(unix)]
pub fn harden_process_memory() -> Result<(), String> {
    use rustix::process::{Resource, Rlimit, setrlimit};

    let zero = Rlimit {
        current: Some(0),
        maximum: Some(0),
    };
    setrlimit(Resource::Core, zero).map_err(|err| format!("failed to set RLIMIT_CORE=0: {err}"))
}

#[cfg(not(unix))]
pub fn harden_process_memory() -> Result<(), String> {
    Ok(())
}
