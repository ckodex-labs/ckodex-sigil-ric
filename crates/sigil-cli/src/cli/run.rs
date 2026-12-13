use crate::cli::helpers::*;
use crate::cli::output::*;
use crate::cli::types::*;
use anyhow::{Result, anyhow};
use clap::Parser;
use sigil_core::policy::Policy;
use sigil_core::signing::ReceiptSigner;
use sigil_core::sink::JsonlEvidenceSink;
use sigil_core::{SigilError, TokenizerActor, Vocab};
use sigil_sigstore::{OidcSource, SigstoreKeylessSigner};
use std::sync::{Arc, Mutex};

mod bench;
mod gate;
mod proof;
mod text;
mod trust;

/// BSD sysexits(3) `EX_USAGE` for command-line argument / usage errors.
pub const EX_USAGE: i32 = 64;

pub fn run() -> Result<()> {
    let cli = Cli::parse();
    let format = cli.format;
    dispatch(cli).inspect_err(|err| {
        report_runtime_error(format, err);
    })
}

/// Entrypoint returning the process exit code:
/// `0` = OK, `1` = runtime/I/O/Flag/verification invalid, `2` = Deny,
/// `64` (`EX_USAGE`) = CLI argument/usage parse error.
pub fn run_exit_code() -> i32 {
    match Cli::try_parse() {
        Ok(cli) => {
            let format = cli.format;
            match dispatch(cli) {
                Ok(()) => 0,
                Err(err) => {
                    report_runtime_error(format, &err);
                    1
                }
            }
        }
        Err(err) => handle_clap_error(err),
    }
}

fn handle_clap_error(err: clap::Error) -> i32 {
    use clap::error::ErrorKind;
    if matches!(
        err.kind(),
        ErrorKind::DisplayHelp | ErrorKind::DisplayVersion
    ) {
        let _ = err.print();
        return 0;
    }
    let format = detect_format_from_args();
    if wants_json(format) {
        let raw = err.to_string();
        let trimmed = raw.split("\n\nUsage:").next().unwrap_or(&raw).trim();
        let summary = trimmed.strip_prefix("error: ").unwrap_or(trimmed);
        emit_error(
            format,
            "usage_error",
            summary,
            Some("Run with --help for usage information."),
            None,
        );
    } else {
        let _ = err.print();
    }
    EX_USAGE
}

fn detect_format_from_args() -> OutputFormat {
    let mut format = OutputFormat::Auto;
    let mut args = std::env::args_os().skip(1);
    while let Some(arg) = args.next() {
        if arg == "--" {
            break;
        }
        let Some(s) = arg.to_str() else {
            continue;
        };
        if let Some(val) = s.strip_prefix("--format=") {
            if let Some(parsed) = parse_output_format(val) {
                format = parsed;
            }
        } else if s == "--format"
            && let Some(next) = args.next()
            && let Some(val) = next.to_str()
            && let Some(parsed) = parse_output_format(val)
        {
            format = parsed;
        }
    }
    format
}

fn parse_output_format(val: &str) -> Option<OutputFormat> {
    match val {
        "auto" => Some(OutputFormat::Auto),
        "json" => Some(OutputFormat::Json),
        "human" => Some(OutputFormat::Human),
        _ => None,
    }
}

fn report_runtime_error(format: OutputFormat, err: &anyhow::Error) {
    let (code, message, hint) = classify_error(err);
    let detail = format!("{err:?}");
    emit_error(format, code, &message, hint.as_deref(), Some(&detail));
}

fn classify_error(err: &anyhow::Error) -> (&'static str, String, Option<String>) {
    let message = format!("{err:#}");
    if message.contains("exceeds maximum allowed size") {
        return (
            "input_too_large",
            message,
            Some("Reduce input size or pass `--max-input-bytes` (up to 67108864).".to_string()),
        );
    }
    for cause in err.chain() {
        if let Some(sigil_err) = cause.downcast_ref::<SigilError>() {
            let code = match sigil_err {
                SigilError::InputTooLarge => "input_too_large",
                SigilError::InvalidUtf8 => "invalid_utf8",
                SigilError::PolicyParse(_) => "invalid_policy",
                SigilError::Json(_) => "invalid_json",
                SigilError::Io(_) => "io_error",
                SigilError::Schema(_) => "schema_error",
                SigilError::Tokenizer(_) => "tokenizer_error",
            };
            return (code, message, None);
        }
        if cause.is::<std::io::Error>() {
            return ("io_error", message, None);
        }
        if cause.is::<serde_json::Error>() {
            return ("invalid_json", message, None);
        }
        if cause.is::<toml::de::Error>() {
            return ("invalid_toml", message, None);
        }
    }
    let hint = if message.contains("unknown tokenizer vocab") {
        Some("Use `--vocab cl100k_base` or `--vocab o200k_base`.".to_string())
    } else {
        None
    };
    ("runtime_error", message, hint)
}

#[derive(Clone, Copy, Default)]
struct ContextNeeds {
    policy: bool,
    vocab: bool,
    signer: bool,
    sink: bool,
}

const VOCAB_ONLY: ContextNeeds = ContextNeeds {
    policy: false,
    vocab: true,
    signer: false,
    sink: false,
};

const POLICY_VOCAB_SIGNER: ContextNeeds = ContextNeeds {
    policy: true,
    vocab: true,
    signer: true,
    sink: false,
};

const FULL_PIPELINE: ContextNeeds = ContextNeeds {
    policy: true,
    vocab: true,
    signer: true,
    sink: true,
};

/// Everything the global flags resolve to before a subcommand runs.
struct Context {
    printer: Printer,
    policy: Policy,
    vocab_name: String,
    vocab: Vocab,
    actor: TokenizerActor,
    receipt_signer: Option<Arc<dyn ReceiptSigner>>,
    evidence_sink: Option<Arc<Mutex<JsonlEvidenceSink>>>,
    max_input_bytes: u64,
}

struct GlobalOpts<'a> {
    policy: Option<&'a std::path::PathBuf>,
    vocab: &'a str,
    signing_key: Option<&'a std::path::PathBuf>,
    signing_key_passphrase_file: Option<&'a std::path::PathBuf>,
    sigstore_keyless: bool,
    evidence_log: Option<&'a std::path::PathBuf>,
    max_input_bytes: u64,
    format: OutputFormat,
    color: ColorMode,
}

impl Context {
    fn resolve_for(opts: &GlobalOpts<'_>, needs: ContextNeeds) -> Result<Self> {
        let printer = Printer::detect(opts.format, opts.color);
        let policy = if needs.policy {
            load_policy(opts.policy)?
        } else {
            Policy::default()
        };
        let vocab_name = opts.vocab.to_string();
        let vocab = Vocab::tiktoken(vocab_name.clone());
        if needs.vocab {
            vocab.validate().map_err(|_| {
                anyhow!("unknown tokenizer vocab `{vocab_name}` (try cl100k_base or o200k_base)")
            })?;
        }
        let actor = TokenizerActor::new(vocab.clone());
        let receipt_signer = if needs.signer {
            resolve_receipt_signer(
                opts.signing_key,
                opts.signing_key_passphrase_file,
                opts.sigstore_keyless,
            )?
        } else {
            None
        };
        let evidence_sink = if needs.sink {
            open_evidence_sink(opts.evidence_log)?
        } else {
            None
        };
        Ok(Self {
            printer,
            policy,
            vocab_name,
            vocab,
            actor,
            receipt_signer,
            evidence_sink,
            max_input_bytes: opts.max_input_bytes,
        })
    }
}

fn resolve_receipt_signer(
    signing_key: Option<&std::path::PathBuf>,
    passphrase_file: Option<&std::path::PathBuf>,
    sigstore_keyless: bool,
) -> Result<Option<Arc<dyn ReceiptSigner>>> {
    if signing_key.is_none() && passphrase_file.is_some() {
        return Err(anyhow!(
            "--signing-key-passphrase-file requires --signing-key"
        ));
    }
    if let Some(key_path) = signing_key {
        load_signing_key_with_passphrase(Some(key_path), passphrase_file)
    } else if sigstore_keyless {
        let signer: Arc<dyn ReceiptSigner> = Arc::new(
            SigstoreKeylessSigner::new(&OidcSource::Ambient, false)
                .map_err(|err| anyhow!("sigstore keyless: {err}"))?,
        );
        eprintln!(
            "sigstore keyless: Fulcio certificate obtained (key_id {})",
            signer.key_id()
        );
        Ok(Some(signer))
    } else {
        Ok(None)
    }
}

fn dispatch(cli: Cli) -> Result<()> {
    let max_input_bytes = resolve_max_input_bytes(cli.max_input_bytes)?;
    let opts = GlobalOpts {
        policy: cli.policy.as_ref(),
        vocab: &cli.vocab,
        signing_key: cli.signing_key.as_ref(),
        signing_key_passphrase_file: cli.signing_key_passphrase_file.as_ref(),
        sigstore_keyless: cli.sigstore_keyless,
        evidence_log: cli.evidence_log.as_ref(),
        max_input_bytes,
        format: cli.format,
        color: cli.color,
    };
    let printer = Printer::detect(opts.format, opts.color);
    match cli.command {
        Commands::Keygen(command) => proof::keygen(printer, &command),
        Commands::Completions(command) => {
            text::completions(&command);
            Ok(())
        }
        Commands::Telemetry(command) => bench::telemetry(&command),
        Commands::VerifyReceipt(command) => {
            proof::verify_receipt(printer, &command, max_input_bytes)
        }
        Commands::Attest(command) => {
            proof::attest(printer, &command, opts.signing_key_passphrase_file)
        }
        Commands::VerifyAttestation(command) => {
            proof::verify_attestation(printer, &command, max_input_bytes)
        }
        Commands::LeaseVerify(command) => proof::lease_verify(printer, &command, max_input_bytes),
        Commands::EnvelopeVerify(command) => {
            proof::envelope_verify(printer, &command, max_input_bytes)
        }
        Commands::LeaseRevoke(command) => proof::lease_revoke(printer, &command, max_input_bytes),
        Commands::LeaseCreate(command) => {
            let signer = signer_for(&opts)?;
            proof::lease_create(printer, signer.as_deref(), &command, max_input_bytes)
        }
        Commands::EnvelopeCreate(command) => {
            let signer = signer_for(&opts)?;
            proof::envelope_create(printer, signer.as_deref(), &command, max_input_bytes)
        }
        other => dispatch_with_context(&opts, other),
    }
}

fn signer_for(opts: &GlobalOpts<'_>) -> Result<Option<Arc<dyn ReceiptSigner>>> {
    resolve_receipt_signer(
        opts.signing_key,
        opts.signing_key_passphrase_file,
        opts.sigstore_keyless,
    )
}

fn dispatch_with_context(opts: &GlobalOpts<'_>, command: Commands) -> Result<()> {
    match command {
        Commands::Tokenize(c) | Commands::Scan(c) => {
            text::scan(Context::resolve_for(opts, FULL_PIPELINE)?, &c)
        }
        Commands::Mcp(c) => gate::mcp(Context::resolve_for(opts, FULL_PIPELINE)?, c),
        Commands::Sentinel(c) => gate::sentinel(Context::resolve_for(opts, FULL_PIPELINE)?, &c),
        Commands::Multimodal(c) => {
            gate::multimodal(Context::resolve_for(opts, POLICY_VOCAB_SIGNER)?, c)
        }
        Commands::Perceive(c) => {
            gate::perceive(Context::resolve_for(opts, POLICY_VOCAB_SIGNER)?, c)
        }
        Commands::TokenizeBatch(c) => {
            text::tokenize_batch(&Context::resolve_for(opts, VOCAB_ONLY)?, &c)
        }
        Commands::Decode(c) => text::decode(&Context::resolve_for(opts, VOCAB_ONLY)?, &c),
        Commands::DecodeBatch(c) => {
            text::decode_batch(&Context::resolve_for(opts, VOCAB_ONLY)?, &c)
        }
        Commands::Bench(c) => {
            bench::bench(&Context::resolve_for(opts, ContextNeeds::default())?, &c)
        }
        Commands::Probe(c) => {
            gate::probe(&Context::resolve_for(opts, ContextNeeds::default())?, &c)
        }
        Commands::VlmRequest(c) => {
            gate::vlm_request(&Context::resolve_for(opts, ContextNeeds::default())?, &c)
        }
        Commands::Trust(c) => {
            let ctx = Context::resolve_for(opts, ContextNeeds::default())?;
            trust::trust(ctx.printer, &c, opts.signing_key_passphrase_file)
        }
        Commands::VerifySessionReceipt(c) => {
            let ctx = Context::resolve_for(opts, ContextNeeds::default())?;
            trust::verify_session_receipt(ctx.printer, &c)
        }
        Commands::Doctor(c) => {
            let ctx = Context::resolve_for(opts, ContextNeeds::default())?;
            trust::doctor(
                ctx.printer,
                &ctx.vocab_name,
                opts.policy,
                opts.signing_key,
                opts.signing_key_passphrase_file,
                &c,
            )
        }
        _ => unreachable!("non-context commands dispatched earlier"),
    }
}
