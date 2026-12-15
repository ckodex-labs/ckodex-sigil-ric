use crate::cli::types::*;
use anyhow::{Context, Result, anyhow};
use sigil_core::engine::Sigil;
use sigil_core::policy::Policy;
use sigil_core::signing::ReceiptSigner;
use sigil_core::sink::{EvidenceSink, JsonlEvidenceSink};
use sigil_core::types::{EvidenceBundle, Verdict};
use sigil_core::{EcdsaP384Signer, Vocab};
use sigil_mcp::ResponseSchema;
use sigil_multimodal::MultimodalEngine;
use std::fs;
use std::io::IsTerminal;
use std::path::PathBuf;

pub const MAX_POLICY_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_KEY_BYTES: u64 = 256 * 1024;
pub const MAX_PASSPHRASE_BYTES: u64 = 4096;
pub const MAX_SCHEMA_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

/// Validate and resolve `--max-input-bytes`. `None` defaults to
/// [`MAX_INPUT_BYTES`] (64 MiB); `0` and values above 64 MiB fail closed.
pub fn resolve_max_input_bytes(flag: Option<u64>) -> Result<u64> {
    match flag {
        None => Ok(MAX_INPUT_BYTES),
        Some(0) => Err(anyhow!("--max-input-bytes must be greater than 0")),
        Some(n) if n > MAX_INPUT_BYTES => Err(anyhow!(
            "--max-input-bytes ({n}) exceeds hard ceiling of {MAX_INPUT_BYTES} bytes (64 MiB)"
        )),
        Some(n) => Ok(n),
    }
}

/// Open `path`, verify via `fstat` on the open descriptor that it is a regular
/// file within `max_bytes`, and read at most `max_bytes` bytes.
pub fn read_bounded_bytes(path: &std::path::Path, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let file = fs::File::open(path).with_context(|| format!("read {label} {}", path.display()))?;
    let metadata = file
        .metadata()
        .with_context(|| format!("stat {label} {}", path.display()))?;
    if !metadata.is_file() {
        return Err(anyhow!("{} is not a regular file", path.display()));
    }
    if metadata.len() > max_bytes {
        return Err(anyhow!(
            "{label} {} exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    let limit = max_bytes.saturating_add(1);
    file.take(limit)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {label} {}", path.display()))?;
    let max_usize = usize::try_from(max_bytes).unwrap_or(usize::MAX);
    if bytes.len() > max_usize {
        return Err(anyhow!(
            "{label} {} exceeds maximum allowed size ({max_bytes} bytes)",
            path.display()
        ));
    }
    Ok(bytes)
}

/// Open `path`, verify via `fstat` on the open descriptor that it is a regular
/// file within `max_bytes`, and read at most `max_bytes` bytes into UTF-8 text.
pub fn read_bounded_to_string(
    path: &std::path::Path,
    max_bytes: u64,
    label: &str,
) -> Result<String> {
    let bytes = read_bounded_bytes(path, max_bytes, label)?;
    String::from_utf8(bytes)
        .with_context(|| format!("{label} {} is not valid UTF-8", path.display()))
}

pub fn load_policy(path: Option<&PathBuf>) -> Result<Policy> {
    let Some(path) = path else {
        return Ok(Policy::default());
    };
    let contents = read_bounded_to_string(path, MAX_POLICY_BYTES, "policy")?;
    let pattern_files = read_pattern_files(path, &contents)?;
    Ok(Policy::from_toml_str_with_patterns(
        &contents,
        &pattern_files,
    )?)
}

fn read_pattern_files(
    policy_path: &std::path::Path,
    contents: &str,
) -> Result<std::collections::BTreeMap<String, String>> {
    let mut files = std::collections::BTreeMap::new();
    let Ok(val) = toml::from_str::<toml::Table>(contents) else {
        return Ok(files);
    };
    let Some(items) = val
        .get("scan")
        .and_then(|s| s.get("dlp"))
        .and_then(|d| d.get("custom_patterns"))
        .and_then(toml::Value::as_array)
    else {
        return Ok(files);
    };
    let base_dir = policy_path.parent();
    for entry in items.iter().filter_map(toml::Value::as_str) {
        if entry.ends_with(".toml") && !files.contains_key(entry) {
            let entry_path = std::path::Path::new(entry);
            let resolved = if entry_path.is_relative() {
                match base_dir {
                    Some(dir) if !dir.as_os_str().is_empty() => dir.join(entry_path),
                    _ => entry_path.to_path_buf(),
                }
            } else {
                entry_path.to_path_buf()
            };
            let raw = read_bounded_to_string(
                &resolved,
                MAX_POLICY_BYTES,
                "scan.dlp.custom_patterns file",
            )?;
            files.insert(entry.to_string(), raw);
        }
    }
    Ok(files)
}

/// Resolve either an inline key string or an explicit `--*-file` path without
/// probing the filesystem when an inline string is passed (ADR-002).
pub fn resolve_key_input(
    inline: Option<&str>,
    file: Option<&PathBuf>,
    label: &str,
) -> Result<Option<String>> {
    if let Some(path) = file {
        let contents = read_bounded_to_string(path, MAX_KEY_BYTES, label)?;
        return Ok(Some(contents));
    }
    Ok(inline.map(str::to_string))
}

/// If an inline key flag value failed parsing and matches an existing path on
/// disk, return an explicit hint suggesting `file_flag` (`--key-file` etc.).
/// Never called when inline key parsing succeeded.
pub fn inline_key_path_hint(inline: Option<&str>, file_flag: &str) -> Option<String> {
    let val = inline?;
    if sigil_core::signing::verifying_key_id_inline(val).is_err()
        && std::path::Path::new(val).exists()
    {
        Some(format!(
            "`{val}` is an existing path on disk; pass `{file_flag} {val}` to read a key from a file"
        ))
    } else {
        None
    }
}

/// Read a passphrase from a bounded regular file, trimming trailing line endings.
pub fn read_passphrase_file(path: &std::path::Path) -> Result<String> {
    let mut raw = read_bounded_to_string(path, MAX_PASSPHRASE_BYTES, "passphrase file")?;
    while raw.ends_with(['\r', '\n']) {
        raw.pop();
    }
    if raw.is_empty() {
        return Err(anyhow!("passphrase file {} is empty", path.display()));
    }
    Ok(raw)
}

/// Load an `EcdsaP384Signer` from PKCS#8 PEM with optional passphrase file.
pub fn load_p384_signer(
    path: &std::path::Path,
    passphrase_file: Option<&PathBuf>,
) -> Result<EcdsaP384Signer> {
    let pem = read_bounded_to_string(path, MAX_KEY_BYTES, "signing key")?;
    let passphrase = passphrase_file
        .map(|p| read_passphrase_file(p))
        .transpose()?;
    EcdsaP384Signer::from_pkcs8_pem_with_passphrase(&pem, passphrase.as_deref()).map_err(|_| {
        anyhow!(
            "invalid or encrypted PKCS#8 PEM signing key in {} (check format or --signing-key-passphrase-file)",
            path.display()
        )
    })
}

/// Load the `--signing-key` PEM file into a shared signer, if provided.
pub fn load_signing_key(
    path: Option<&PathBuf>,
) -> Result<Option<std::sync::Arc<dyn ReceiptSigner>>> {
    load_signing_key_with_passphrase(path, None)
}

/// Load the `--signing-key` PEM file with an optional passphrase file.
pub fn load_signing_key_with_passphrase(
    path: Option<&PathBuf>,
    passphrase_file: Option<&PathBuf>,
) -> Result<Option<std::sync::Arc<dyn ReceiptSigner>>> {
    let Some(path) = path else {
        return Ok(None);
    };
    let signer = load_p384_signer(path, passphrase_file)?;
    Ok(Some(std::sync::Arc::new(signer)))
}

/// Open the shared `--evidence-log` JSONL sink, if the flag is set.
pub fn open_evidence_sink(
    path: Option<&PathBuf>,
) -> Result<Option<std::sync::Arc<std::sync::Mutex<JsonlEvidenceSink>>>> {
    path.map(|p| {
        let file = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(p)
            .with_context(|| format!("open evidence log {}", p.display()))?;
        Ok(std::sync::Arc::new(std::sync::Mutex::new(
            JsonlEvidenceSink::new(file),
        )))
    })
    .transpose()
}

/// Construct the core engine, attaching the receipt signer and evidence
/// sink when configured.
pub fn build_sigil(
    vocab: Vocab,
    policy: Policy,
    receipt_signer: Option<&std::sync::Arc<dyn ReceiptSigner>>,
    evidence_sink: Option<&std::sync::Arc<std::sync::Mutex<JsonlEvidenceSink>>>,
) -> Result<Sigil> {
    let terminal_escapes = policy.scan.terminal_escapes.enabled;
    let mut sigil = Sigil::new(vocab, policy)?;
    if let Some(signer) = receipt_signer {
        sigil = sigil.with_receipt_signer(std::sync::Arc::clone(signer));
    }
    if let Some(sink) = evidence_sink {
        let sink: std::sync::Arc<std::sync::Mutex<dyn EvidenceSink<EvidenceBundle> + Send>> =
            sink.clone();
        sigil = sigil.with_evidence_sink(sink);
    }
    if terminal_escapes {
        let scanner: std::sync::Arc<
            dyn sigil_core::terminal::TerminalSequenceScanner + Send + Sync,
        > = std::sync::Arc::new(sigil_vt::VtScanner::new());
        sigil = sigil.with_terminal_scanner(scanner);
    }
    Ok(sigil)
}

/// Construct the multimodal engine, attaching the receipt signer when configured.
pub fn build_multimodal_engine(
    policy: Policy,
    vocab: Vocab,
    receipt_signer: Option<&std::sync::Arc<dyn ReceiptSigner>>,
) -> Result<MultimodalEngine> {
    let engine = MultimodalEngine::new(policy, vocab)?;
    Ok(match receipt_signer {
        Some(signer) => engine.with_receipt_signer(std::sync::Arc::clone(signer)),
        None => engine,
    })
}

pub fn read_text(command: &TextCommand) -> Result<String> {
    read_text_with_limit(command, MAX_INPUT_BYTES)
}

pub fn read_text_with_limit(command: &TextCommand, max_bytes: u64) -> Result<String> {
    read_command_text_with_limit(&command.input, &command.text, max_bytes)
}

pub fn read_batch_text(command: &BatchTextCommand) -> Result<Vec<String>> {
    read_batch_text_with_limit(command, MAX_INPUT_BYTES)
}

pub fn read_batch_text_with_limit(
    command: &BatchTextCommand,
    max_bytes: u64,
) -> Result<Vec<String>> {
    match (&command.input, command.text.is_empty()) {
        (Some(path), true) if path.as_os_str() == "-" => {
            Ok(serde_json::from_str(&read_stdin_with_limit(max_bytes)?)?)
        }
        (Some(path), true) => load_json_array_with_limit(Some(path), max_bytes),
        (None, false) => {
            let total = command
                .text
                .iter()
                .fold(0u64, |acc, s| acc.saturating_add(s.len() as u64));
            ensure_within_limit(total, max_bytes)?;
            Ok(command.text.clone())
        }
        (Some(_), false) => Err(anyhow!("--input and --text are mutually exclusive")),
        (None, true) => Err(anyhow!(
            "provide either --input or one or more --text values"
        )),
    }
}

pub fn read_token_ids(command: &TokenIdsCommand) -> Result<Vec<u32>> {
    if command.ids.is_empty() {
        Err(anyhow!("provide at least one --ids value"))
    } else {
        Ok(command.ids.clone())
    }
}

pub fn read_token_batches(command: &TokenIdsBatchCommand) -> Result<Vec<Vec<u32>>> {
    read_token_batches_with_limit(command, MAX_INPUT_BYTES)
}

pub fn read_token_batches_with_limit(
    command: &TokenIdsBatchCommand,
    max_bytes: u64,
) -> Result<Vec<Vec<u32>>> {
    match command.input.as_ref() {
        Some(path) if path.as_os_str() == "-" => {
            Ok(serde_json::from_str(&read_stdin_with_limit(max_bytes)?)?)
        }
        Some(path) => load_json_array_with_limit(Some(path), max_bytes),
        None => Err(anyhow!(
            "provide --input with a JSON array of token-id arrays"
        )),
    }
}

pub fn read_command_text(input: &Option<PathBuf>, text: &Option<String>) -> Result<String> {
    read_command_text_with_limit(input, text, MAX_INPUT_BYTES)
}

fn ensure_within_limit(bytes_len: u64, max_bytes: u64) -> Result<()> {
    if bytes_len > max_bytes {
        return Err(anyhow!(
            "input exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(())
}

pub fn read_command_text_with_limit(
    input: &Option<PathBuf>,
    text: &Option<String>,
    max_bytes: u64,
) -> Result<String> {
    match (input, text) {
        (Some(path), None) if path.as_os_str() == "-" => read_stdin_with_limit(max_bytes),
        (Some(path), None) => read_bounded_to_string(path, max_bytes, "input"),
        (None, Some(text)) => {
            ensure_within_limit(text.len() as u64, max_bytes)?;
            Ok(text.clone())
        }
        (Some(_), Some(_)) => Err(anyhow!("--input and --text are mutually exclusive")),
        // Piped stdin is an implicit source so `cat payload | sigil-cli scan`
        // works; an interactive terminal errors instead of blocking. Empty
        // piped stdin still errors — a vacuous Allow must never be silent.
        (None, None) if !std::io::stdin().is_terminal() => {
            let piped = read_stdin_with_limit(max_bytes)?;
            if piped.is_empty() {
                Err(anyhow!(
                    "stdin was empty — provide --input, --text, or piped input"
                ))
            } else {
                Ok(piped)
            }
        }
        (None, None) => Err(anyhow!("provide --input, --text, or piped stdin")),
    }
}

pub fn read_stdin_with_limit(max_bytes: u64) -> Result<String> {
    use std::io::Read;
    let mut buf = String::new();
    let limit = max_bytes.saturating_add(1);
    let mut handle = std::io::stdin().lock().take(limit);
    handle.read_to_string(&mut buf).context("read stdin")?;
    if buf.len() > usize::try_from(max_bytes).unwrap_or(usize::MAX) {
        return Err(anyhow!(
            "input exceeds maximum allowed size ({max_bytes} bytes)"
        ));
    }
    Ok(buf)
}

/// Map an assessment verdict onto the process exit code selected by
/// --fail-on: Deny exits 2 under `deny`/`flag`, Flag exits 1 only under
/// `flag`, `never` always exits 0. Output is flushed first so emitted
/// JSON is never truncated by the early exit.
pub fn exit_on_verdict(verdict: &Verdict, fail_on: FailOn) {
    let code = match verdict {
        Verdict::Deny { .. } if fail_on != FailOn::Never => 2,
        Verdict::Flag { .. } if fail_on == FailOn::Flag => 1,
        _ => 0,
    };
    if code != 0 {
        use std::io::Write;
        let _ = std::io::stdout().flush();
        std::process::exit(code);
    }
}

pub fn parse_schema(path: &std::path::Path) -> Result<ResponseSchema> {
    let text = read_bounded_to_string(path, MAX_SCHEMA_BYTES, "schema")?;
    Ok(serde_json::from_str(&text)?)
}

pub fn load_json_array<T: for<'de> serde::Deserialize<'de>>(
    path: Option<&PathBuf>,
) -> Result<Vec<T>> {
    load_json_array_with_limit(path, MAX_INPUT_BYTES)
}

pub fn load_json_array_with_limit<T: for<'de> serde::Deserialize<'de>>(
    path: Option<&PathBuf>,
    max_bytes: u64,
) -> Result<Vec<T>> {
    match path {
        Some(path) => {
            let text = read_bounded_to_string(path, max_bytes, "input")?;
            Ok(serde_json::from_str(&text)?)
        }
        None => Ok(Vec::new()),
    }
}
