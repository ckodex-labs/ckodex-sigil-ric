use super::proof::exit_unless_valid;
use crate::cli::doctor::{DoctorCommand, render_doctor, run_doctor_checks};
use crate::cli::output::Printer;
use crate::cli::trust::{
    TrustCommand, TrustSubcommand, VerifySessionReceiptCommand,
    render_session_receipt_verification_explained, render_trust_inspect, render_trust_sign,
    render_trust_snapshot, render_trust_verify, trust_add_key_command, trust_init_command,
    trust_inspect_command, trust_revoke_command, trust_sign_command_with_passphrase,
    trust_verify_command, verify_session_receipt_command,
};
use anyhow::Result;
use std::path::PathBuf;

pub(super) fn trust(
    printer: Printer,
    command: &TrustCommand,
    passphrase_file: Option<&PathBuf>,
) -> Result<()> {
    match &command.action {
        TrustSubcommand::Init(cmd) => {
            let outcome = trust_init_command(cmd)?;
            printer.emit(&outcome, render_trust_snapshot)
        }
        TrustSubcommand::AddKey(cmd) => {
            let outcome = trust_add_key_command(cmd)?;
            printer.emit(&outcome, render_trust_snapshot)
        }
        TrustSubcommand::Revoke(cmd) => {
            let outcome = trust_revoke_command(cmd)?;
            printer.emit(&outcome, render_trust_snapshot)
        }
        TrustSubcommand::Sign(cmd) => {
            let outcome = trust_sign_command_with_passphrase(cmd, passphrase_file)?;
            printer.emit(&outcome, render_trust_sign)
        }
        TrustSubcommand::Inspect(cmd) => {
            let outcome = trust_inspect_command(cmd)?;
            printer.emit(&outcome, render_trust_inspect)
        }
        TrustSubcommand::Verify(cmd) => {
            let outcome = trust_verify_command(cmd)?;
            printer.emit(&outcome, render_trust_verify)?;
            exit_unless_valid(outcome.valid);
            Ok(())
        }
    }
}

pub(super) fn verify_session_receipt(
    printer: Printer,
    command: &VerifySessionReceiptCommand,
) -> Result<()> {
    let outcome = verify_session_receipt_command(command)?;
    printer.emit(&outcome, |o| {
        render_session_receipt_verification_explained(o, command.explain)
    })?;
    exit_unless_valid(outcome.valid);
    Ok(())
}

pub(super) fn doctor(
    printer: Printer,
    vocab_name: &str,
    policy_path: Option<&PathBuf>,
    signing_key_path: Option<&PathBuf>,
    passphrase_file: Option<&PathBuf>,
    command: &DoctorCommand,
) -> Result<()> {
    let outcome = run_doctor_checks(
        vocab_name,
        policy_path,
        signing_key_path,
        passphrase_file,
        command,
    );
    printer.emit(&outcome, render_doctor)?;
    exit_unless_valid(outcome.healthy);
    Ok(())
}
