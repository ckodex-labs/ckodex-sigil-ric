mod keygen;
mod keygen_fencing;
mod keygen_recovery;
mod keygen_tx;
pub(crate) mod verify;

#[cfg(test)]
pub(super) use keygen::build_pub_fence_payload;
pub use keygen::{
    KeygenOutcome, KeygenRecoveryOutcome, keygen_command, recover_keygen_pair,
    restrict_private_key_permissions,
};
#[cfg(all(unix, test))]
pub(super) use keygen_fencing::parse_two_id_marker_bytes;
#[cfg(all(unix, test))]
pub(super) use keygen_recovery::{commit_key_pair_with, recover_interrupted_keygen};
#[cfg(all(unix, test))]
pub(super) use keygen_tx::{
    KeygenJournal, KeygenPhase, KeygenTxHandles, keygen_journal_name, keygen_pair_tag,
    keygen_pub_fence_name, open_keygen_tx_handles, persist_keygen_journal, sha256_hex,
};
pub use verify::{
    AttestationVerificationOutcome, CheckStatus, ReceiptVerificationOutcome, VerificationCheck,
    VerificationReason, attest_command, attest_command_with_passphrase, load_receipt,
    verify_attestation_command, verify_attestation_command_with_limit, verify_receipt_command,
    verify_receipt_command_with_limit,
};

pub use super::delegation::*;
pub use super::perceive::*;
