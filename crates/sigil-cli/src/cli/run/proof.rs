use crate::cli::commands::*;
use crate::cli::helpers::inline_key_path_hint;
use crate::cli::human_reports;
use crate::cli::output::Printer;
use crate::cli::types::*;
use anyhow::Result;
use sigil_core::signing::ReceiptSigner;

pub(super) fn keygen(printer: Printer, command: &KeygenCommand) -> Result<()> {
    if command.recover_only {
        let outcome = recover_keygen_pair(&command.out_private, &command.out_public)?;
        return printer.emit(&outcome, |o| {
            format!(
                "  keygen recovery checked (recovered: {})\n  private     {}\n  public      {}\n",
                o.recovered, o.private_key_path, o.public_key_path
            )
        });
    }
    let outcome = keygen_command(command)?;
    printer.emit(&outcome, |o| human_reports::render_keygen(o, printer.color))
}

pub(super) fn verify_receipt(printer: Printer, command: &VerifyReceiptCommand) -> Result<()> {
    let outcome = verify_receipt_command(command)?;
    printer.emit(&outcome, |o| {
        human_reports::render_verification(
            o.valid,
            &format!(
                "  algorithm   {}\n  key id      {}\n",
                o.algorithm.as_deref().unwrap_or("-"),
                o.key_id.as_deref().unwrap_or("-")
            ),
            o.error.as_deref(),
            printer.color,
        )
    })?;
    exit_unless_valid(outcome.valid);
    Ok(())
}

pub(super) fn attest(
    printer: Printer,
    command: &AttestCommand,
    passphrase_file: Option<&std::path::PathBuf>,
) -> Result<()> {
    let envelope = attest_command_with_passphrase(command, passphrase_file)?;
    printer.emit(&envelope, |e| {
        human_reports::render_attest(e, printer.color)
    })
}

pub(super) fn verify_attestation(
    printer: Printer,
    command: &VerifyAttestationCommand,
) -> Result<()> {
    let outcome = verify_attestation_command(command)?;
    printer.emit(&outcome, |o| {
        human_reports::render_verification(
            o.valid,
            &format!(
                "  payload     {}\n",
                o.payload_type.as_deref().unwrap_or("-")
            ),
            o.error.as_deref(),
            printer.color,
        )
    })?;
    exit_unless_valid(outcome.valid);
    Ok(())
}

pub(super) fn lease_create(
    printer: Printer,
    receipt_signer: Option<&dyn ReceiptSigner>,
    command: &LeaseCreateCommand,
) -> Result<()> {
    let lease = lease_create_command(command, receipt_signer)?;
    printer.emit(&lease, |l| human_reports::render_lease(l, printer.color))
}

pub(super) fn lease_verify(printer: Printer, command: &LeaseVerifyCommand) -> Result<()> {
    let mut outcome = lease_verify_command(command)?;
    if !outcome.valid {
        let hint = inline_key_path_hint(command.key.as_deref(), "--key-file")
            .or_else(|| first_hop_key_hint(&command.hop_keys));
        append_hint(&mut outcome.error, hint);
    }
    printer.emit(&outcome, |o| {
        human_reports::render_lease_verification(o, printer.color)
    })?;
    exit_unless_valid(outcome.valid);
    Ok(())
}

pub(super) fn envelope_create(
    printer: Printer,
    receipt_signer: Option<&dyn ReceiptSigner>,
    command: &EnvelopeCreateCommand,
) -> Result<()> {
    let envelope = envelope_create_command(command, receipt_signer)?;
    printer.emit(&envelope, |e| {
        human_reports::render_envelope(e, printer.color)
    })
}

pub(super) fn envelope_verify(printer: Printer, command: &EnvelopeVerifyCommand) -> Result<()> {
    let mut outcome = envelope_verify_command(command)?;
    if !outcome.valid {
        let hint = inline_key_path_hint(command.key.as_deref(), "--key-file")
            .or_else(|| inline_key_path_hint(command.receipt_key.as_deref(), "--receipt-key-file"))
            .or_else(|| first_hop_key_hint(&command.hop_keys));
        append_hint(&mut outcome.error, hint);
    }
    printer.emit(&outcome, |o| {
        human_reports::render_envelope_verification(o, printer.color)
    })?;
    exit_unless_valid(outcome.valid);
    Ok(())
}

pub(super) fn lease_revoke(printer: Printer, command: &LeaseRevokeCommand) -> Result<()> {
    let registry = lease_revoke_command(command)?;
    printer.emit(&registry, |r| {
        human_reports::render_lease_revoke(r, printer.color)
    })
}

fn first_hop_key_hint(hop_keys: &[String]) -> Option<String> {
    hop_keys.iter().find_map(|k| {
        if sigil_core::signing::verifying_key_id_inline(k).is_err()
            && std::path::Path::new(k).exists()
        {
            Some(format!(
                "`{k}` is an existing path on disk; `--hop-key` expects an inline hex or PEM key"
            ))
        } else {
            None
        }
    })
}

fn append_hint(error: &mut Option<String>, hint: Option<String>) {
    let Some(hint) = hint else {
        return;
    };
    let msg = match error.take() {
        Some(existing) => format!("{existing} (hint: {hint})"),
        None => hint,
    };
    *error = Some(msg);
}

/// Verification subcommands exit 1 after printing an invalid outcome.
pub(super) fn exit_unless_valid(valid: bool) {
    if !valid {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        std::process::exit(1);
    }
}
