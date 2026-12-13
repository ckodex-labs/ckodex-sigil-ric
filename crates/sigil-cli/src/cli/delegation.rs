//! `sigil-cli` lease and envelope commands (RIC §4.4).

mod dest_lock;
mod dest_resolve;
mod envelope;
mod envelope_checks;
mod fs_tx;
mod lease;
mod revoke;
mod verify_checks;

pub use envelope::{
    EnvelopeVerificationOutcome, envelope_create_command, envelope_create_command_with_limit,
    envelope_verify_command, envelope_verify_command_with_limit,
};
pub use lease::{
    LeaseVerificationOutcome, lease_create_command, lease_create_command_with_limit,
    lease_verify_command, lease_verify_command_with_limit,
};
pub use revoke::{lease_revoke_command, lease_revoke_command_with_limit};

#[cfg(all(unix, test))]
pub(crate) use dest_lock::init_locked_dest_id;
#[cfg(test)]
pub(crate) use dest_lock::registry_lock_path;
pub(crate) use dest_lock::{RegistryLockGuard, is_valid_dest_id};
#[cfg(unix)]
pub(crate) use dest_lock::{
    entry_matches_dest_lock, lock_resolved_dest, read_locked_dest_id, write_new_locked_dest_id,
};
pub(crate) use dest_resolve::{ResolvedDest, resolve_dest};
#[cfg(unix)]
pub(crate) use dest_resolve::{fd_dev_ino, open_existing_verified_subdir, open_verified_subdir};
#[cfg(unix)]
pub(crate) use fs_tx::{
    ensure_regular_if_present_at, is_regular_at, list_entry_names_at, read_regular_at,
    rename_entry_at, same_entry_inode_at, stage_file_in_dir_fd, unlink_if_exists_at,
    write_entry_atomic_at,
};
