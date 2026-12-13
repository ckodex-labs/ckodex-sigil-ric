//! `sigil-cli` lease and envelope commands (RIC §4.4).

use crate::cli::types::*;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use sigil_core::signing::ReceiptSigner;
use std::fs;

/// Outcome of sigil-cli lease-verify.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct LeaseVerificationOutcome {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub depth: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegatee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_ceiling: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chain_length: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Outcome of sigil-cli envelope-verify.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EnvelopeVerificationOutcome {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lease_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delegatee: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub representation_digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

fn load_receipt_from_path(path: &std::path::Path) -> Result<sigil_core::RepresentationReceipt> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("read receipt from {}", path.display()))?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)
        .with_context(|| format!("parse receipt JSON from {}", path.display()))?;
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let receipt_value = value.get("receipt").unwrap_or(&value);
    let receipt: sigil_core::RepresentationReceipt = serde_json::from_value(receipt_value.clone())
        .with_context(|| format!("deserialize RepresentationReceipt from {}", path.display()))?;
    Ok(receipt)
}

fn load_lease_from_path(path: &std::path::Path) -> Result<sigil_core::CapabilityLease> {
    let contents =
        fs::read_to_string(path).with_context(|| format!("read lease from {}", path.display()))?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)
        .with_context(|| format!("parse lease JSON from {}", path.display()))?;
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let lease_value = value.get("lease").unwrap_or(&value);
    let lease: sigil_core::CapabilityLease = serde_json::from_value(lease_value.clone())
        .with_context(|| format!("deserialize CapabilityLease from {}", path.display()))?;
    Ok(lease)
}

fn load_envelope_from_path(path: &std::path::Path) -> Result<sigil_core::AgentEnvelope> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("read envelope from {}", path.display()))?;
    let mut value: serde_json::Value = serde_json::from_str(&contents)
        .with_context(|| format!("parse envelope JSON from {}", path.display()))?;
    if let Some(result) = value.get("result") {
        value = result.clone();
    }
    let envelope: sigil_core::AgentEnvelope = serde_json::from_value(value)
        .with_context(|| format!("deserialize AgentEnvelope from {}", path.display()))?;
    Ok(envelope)
}

fn load_revocation_registry_from_path(
    path: &std::path::Path,
) -> Result<sigil_core::RevocationRegistry> {
    let contents = fs::read_to_string(path)
        .with_context(|| format!("read revocation registry from {}", path.display()))?;
    let registry: sigil_core::RevocationRegistry = serde_json::from_str(&contents)
        .with_context(|| format!("parse RevocationRegistry JSON from {}", path.display()))?;
    Ok(registry)
}

/// Seconds since the Unix epoch, or 0 when the clock is before it.
fn unix_now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};

    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Writes `value` as pretty JSON to `path`.
fn write_pretty_json<T: Serialize>(path: &std::path::Path, value: &T) -> Result<()> {
    let json = serde_json::to_string_pretty(value)?;
    fs::write(path, json).with_context(|| format!("write {}", path.display()))
}

/// Creates a new root or delegated capability lease.
pub fn lease_create_command(
    command: &LeaseCreateCommand,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<sigil_core::CapabilityLease> {
    use sigil_core::{Capability, CapabilityLease};
    use std::collections::BTreeSet;

    let representation_digest = lease_representation_digest(command)?;
    let capabilities: BTreeSet<Capability> = command.capabilities.iter().cloned().collect();
    let now = unix_now_secs();

    let lease: CapabilityLease = if let Some(ref parent_path) = command.parent {
        let parent_lease = load_lease_from_path(parent_path)?;
        delegate_lease(
            command,
            &parent_lease,
            capabilities,
            representation_digest,
            now,
            signer,
        )?
    } else {
        issue_root_lease(command, capabilities, representation_digest, now, signer)
    };

    if let Some(ref out_path) = command.out {
        write_pretty_json(out_path, &lease)?;
    }

    Ok(lease)
}

/// The digest a new lease binds to: from `--receipt` when given, else `--representation-digest`.
fn lease_representation_digest(command: &LeaseCreateCommand) -> Result<String> {
    if let Some(ref receipt_path) = command.receipt {
        let receipt = load_receipt_from_path(receipt_path)?;
        Ok(receipt.canonical_digest)
    } else if let Some(ref digest) = command.representation_digest {
        Ok(digest.clone())
    } else {
        Err(anyhow!(
            "either --receipt or --representation-digest must be provided"
        ))
    }
}

fn delegate_lease(
    command: &LeaseCreateCommand,
    parent_lease: &sigil_core::CapabilityLease,
    capabilities: std::collections::BTreeSet<sigil_core::Capability>,
    representation_digest: String,
    now: u64,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<sigil_core::CapabilityLease> {
    use sigil_core::{DelegationRequest, delegate};

    let request = DelegationRequest {
        delegatee: command.delegatee.clone(),
        capabilities,
        authority_ceiling: command.ceiling,
        representation_digest,
        validity_seconds: command.validity,
    };
    delegate(
        parent_lease,
        &request,
        now,
        parent_lease.revocation_epoch,
        signer,
    )
    .map_err(|e| anyhow!("delegation failed: {e}"))
}

fn issue_root_lease(
    command: &LeaseCreateCommand,
    capabilities: std::collections::BTreeSet<sigil_core::Capability>,
    representation_digest: String,
    now: u64,
    signer: Option<&dyn ReceiptSigner>,
) -> sigil_core::CapabilityLease {
    use sigil_core::{RootLeaseParams, create_root_lease};

    let principal = command
        .principal
        .clone()
        .unwrap_or_else(|| "agent://root".to_string());
    let mut params = RootLeaseParams::new(principal, &command.delegatee, representation_digest);
    params.capabilities = capabilities;
    params.authority_ceiling = command.ceiling;
    params.max_depth = command.max_depth;
    params.validity_seconds = command.validity;
    params.issued_at = now;
    params.revocation_epoch = 1;
    create_root_lease(params, signer)
}

fn require_key_present(
    key: Option<&str>,
    verdict: std::result::Result<(), sigil_core::DelegationError>,
) -> std::result::Result<(), sigil_core::DelegationError> {
    verdict.and_then(|()| {
        if key.is_none() {
            Err(sigil_core::DelegationError::Signature(
                "verification key (--key) is required for authority-bearing verification"
                    .to_string(),
            ))
        } else {
            Ok(())
        }
    })
}

fn require_root_lease_standalone(
    lease: &sigil_core::CapabilityLease,
) -> std::result::Result<(), sigil_core::DelegationError> {
    if lease.depth > 0 || lease.parent_lease_id.is_some() {
        return Err(sigil_core::DelegationError::BrokenChain {
            expected: None,
            actual: format!(
                "{} is a delegated lease (depth {}); pass --chain for ancestor verification",
                lease.lease_id, lease.depth
            ),
        });
    }
    Ok(())
}

/// Verifies a capability lease or full delegation chain.
pub fn lease_verify_command(command: &LeaseVerifyCommand) -> Result<LeaseVerificationOutcome> {
    use sigil_core::{CapabilityLease, validate_chain, validate_chain_with_keys, validate_lease};

    let now = command.now.unwrap_or_else(unix_now_secs);
    let registry = match command.revocation_registry {
        Some(ref reg_path) => Some(load_revocation_registry_from_path(reg_path)?),
        None => None,
    };

    let resolved_key = crate::cli::helpers::resolve_key_input(
        command.key.as_deref(),
        command.key_file.as_ref(),
        "verification key",
    )?;

    if let Some(ref chain_path) = command.chain {
        let contents = fs::read_to_string(chain_path)
            .with_context(|| format!("read chain from {}", chain_path.display()))?;
        let chain: Vec<CapabilityLease> = serde_json::from_str(&contents)
            .with_context(|| format!("parse chain JSON from {}", chain_path.display()))?;
        let verdict = if !command.hop_keys.is_empty() {
            let hops: Vec<&str> = command.hop_keys.iter().map(String::as_str).collect();
            validate_chain_with_keys(&chain, now, registry.as_ref(), &hops)
        } else {
            require_key_present(
                resolved_key.as_deref(),
                validate_chain(&chain, now, registry.as_ref(), resolved_key.as_deref()),
            )
        };
        Ok(lease_outcome(chain.last(), chain.len(), verdict))
    } else if let Some(ref lease_path) = command.lease {
        let lease = load_lease_from_path(lease_path)?;
        let verdict = require_key_present(
            resolved_key.as_deref(),
            validate_lease(&lease, now, registry.as_ref(), resolved_key.as_deref()),
        )
        .and_then(|()| require_root_lease_standalone(&lease));
        Ok(lease_outcome(Some(&lease), 1, verdict))
    } else {
        Err(anyhow!("either --lease or --chain must be specified"))
    }
}

/// Reports a validation verdict against the lease at the end of the chain.
fn lease_outcome<E: std::fmt::Display>(
    lease: Option<&sigil_core::CapabilityLease>,
    chain_length: usize,
    verdict: std::result::Result<(), E>,
) -> LeaseVerificationOutcome {
    LeaseVerificationOutcome {
        valid: verdict.is_ok(),
        lease_id: lease.map(|l| l.lease_id.clone()),
        depth: lease.map(|l| l.depth),
        delegatee: lease.map(|l| l.delegatee.clone()),
        authority_ceiling: lease.map(|l| l.authority_ceiling.to_string()),
        chain_length: Some(chain_length),
        error: verdict.err().map(|e| e.to_string()),
    }
}

/// Creates and signs an agent envelope binding a task receipt to a lease.
pub fn envelope_create_command(
    command: &EnvelopeCreateCommand,
    signer: Option<&dyn ReceiptSigner>,
) -> Result<sigil_core::AgentEnvelope> {
    use sigil_core::{AgentEnvelope, payload_matches_receipt};

    let lease = load_lease_from_path(&command.lease)?;
    let receipt = load_receipt_from_path(&command.receipt)?;

    if lease.representation_digest != receipt.canonical_digest {
        return Err(anyhow!(
            "representation digest mismatch: lease specifies {}, receipt canonical digest is {}",
            lease.representation_digest,
            receipt.canonical_digest
        ));
    }

    let payload = envelope_payload(command)?;
    payload_matches_receipt(&payload, &receipt)
        .map_err(|e| anyhow!("payload representation check failed: {e}"))?;
    let envelope_id = new_envelope_id(&lease, &receipt, payload.len(), unix_now_secs());

    let mut envelope = AgentEnvelope {
        envelope_id,
        lease,
        receipt,
        payload,
        signature: None,
    };
    if let Some(signer) = signer {
        sign_envelope(&mut envelope, signer);
    }

    if let Some(ref out_path) = command.out {
        write_pretty_json(out_path, &envelope)?;
    }

    Ok(envelope)
}

/// The task payload: `--payload`, else the contents of `--payload-file`, else empty.
fn envelope_payload(command: &EnvelopeCreateCommand) -> Result<String> {
    if let Some(ref p) = command.payload {
        Ok(p.clone())
    } else if let Some(ref path) = command.payload_file {
        fs::read_to_string(path).with_context(|| format!("read payload file {}", path.display()))
    } else {
        Ok(String::new())
    }
}

fn new_envelope_id(
    lease: &sigil_core::CapabilityLease,
    receipt: &sigil_core::RepresentationReceipt,
    payload_len: usize,
    now: u64,
) -> String {
    use sha2::{Digest, Sha384};
    use sigil_core::signing::hex_digest;

    let seed = format!(
        "envelope|{}|{}|{}|{}",
        lease.lease_id, receipt.canonical_digest, payload_len, now
    );
    let mut hasher = Sha384::new();
    hasher.update(seed.as_bytes());
    let id_hash = hex_digest(&hasher.finalize());
    format!("env_{}", &id_hash[..16])
}

fn sign_envelope(envelope: &mut sigil_core::AgentEnvelope, signer: &dyn ReceiptSigner) {
    use sigil_core::signing::{ReceiptSignature, hex_digest};

    let msg = envelope.canonical_message();
    let sig_bytes = signer.sign(msg.as_bytes());
    envelope.signature = Some(ReceiptSignature {
        algorithm: signer.algorithm(),
        key_id: signer.key_id(),
        signature: hex_digest(&sig_bytes),
    });
}

fn resolve_envelope_chain<'a>(
    command: &EnvelopeVerifyCommand,
    envelope: &'a sigil_core::AgentEnvelope,
    now: u64,
    registry: Option<&sigil_core::RevocationRegistry>,
    owned: &'a mut Vec<sigil_core::CapabilityLease>,
) -> std::result::Result<&'a [sigil_core::CapabilityLease], sigil_core::DelegationError> {
    use sigil_core::{CapabilityLease, DelegationError, validate_envelope};

    if let Some(ref chain_path) = command.chain {
        let contents = fs::read_to_string(chain_path)
            .map_err(|e| DelegationError::Signature(format!("read chain: {e}")))?;
        *owned = serde_json::from_str::<Vec<CapabilityLease>>(&contents)
            .map_err(|e| DelegationError::Signature(format!("parse chain: {e}")))?;
        return Ok(owned.as_slice());
    }
    validate_envelope(envelope, now, registry, None)?;
    require_root_lease_standalone(&envelope.lease)?;
    Ok(std::slice::from_ref(&envelope.lease))
}

fn verify_envelope_verdict(
    command: &EnvelopeVerifyCommand,
    envelope: &sigil_core::AgentEnvelope,
    now: u64,
    registry: Option<&sigil_core::RevocationRegistry>,
) -> std::result::Result<(), sigil_core::DelegationError> {
    use sigil_core::{DelegationError, validate_envelope_in_chain};

    let mut owned_chain = Vec::new();
    let chain = resolve_envelope_chain(command, envelope, now, registry, &mut owned_chain)?;
    let env_key = crate::cli::helpers::resolve_key_input(
        command.key.as_deref(),
        command.key_file.as_ref(),
        "verification key",
    )
    .map_err(|e| DelegationError::Signature(e.to_string()))?
    .ok_or_else(|| {
        DelegationError::Signature(
            "verification key (--key or --key-file) is required for authority-bearing verification"
                .to_string(),
        )
    })?;
    let receipt_key = crate::cli::helpers::resolve_key_input(
        command.receipt_key.as_deref(),
        command.receipt_key_file.as_ref(),
        "receipt verification key",
    )
    .map_err(|e| DelegationError::Signature(e.to_string()))?
    .unwrap_or_else(|| env_key.clone());
    let hops: Vec<&str> = if command.hop_keys.is_empty() {
        vec![env_key.as_str(); chain.len()]
    } else {
        command.hop_keys.iter().map(String::as_str).collect()
    };
    validate_envelope_in_chain(
        envelope,
        chain,
        now,
        registry,
        &receipt_key,
        &hops,
        &env_key,
    )
}

/// Verifies an agent envelope and its bound representation receipt.
pub fn envelope_verify_command(
    command: &EnvelopeVerifyCommand,
) -> Result<EnvelopeVerificationOutcome> {
    let envelope = load_envelope_from_path(&command.envelope)?;
    let now = command.now.unwrap_or_else(unix_now_secs);
    let registry = match command.revocation_registry {
        Some(ref reg_path) => Some(load_revocation_registry_from_path(reg_path)?),
        None => None,
    };
    let verdict = verify_envelope_verdict(command, &envelope, now, registry.as_ref());
    Ok(EnvelopeVerificationOutcome {
        valid: verdict.is_ok(),
        envelope_id: Some(envelope.envelope_id.clone()),
        lease_id: Some(envelope.lease.lease_id.clone()),
        delegatee: Some(envelope.lease.delegatee.clone()),
        representation_digest: Some(envelope.lease.representation_digest.clone()),
        error: verdict.err().map(|e| e.to_string()),
    })
}

#[cfg(unix)]
pub(crate) struct RegistryLockGuard(fs::File);

#[cfg(unix)]
impl Drop for RegistryLockGuard {
    fn drop(&mut self) {
        let _ = rustix::fs::flock(&self.0, rustix::fs::FlockOperation::Unlock);
    }
}

#[cfg(not(unix))]
pub(crate) struct RegistryLockGuard;

pub(crate) fn is_reserved_dir_name(name: &str) -> bool {
    let folded = name.to_uppercase().to_lowercase();
    folded == ".sigil-locks" || folded == ".sigil-tx"
}

pub(crate) fn has_reserved_internal_dir(path: &std::path::Path) -> bool {
    path.components()
        .any(|c| is_reserved_dir_name(&c.as_os_str().to_string_lossy()))
}

pub(crate) struct ResolvedDest {
    pub(crate) canon_parent: std::path::PathBuf,
    pub(crate) file_name: std::ffi::OsString,
    pub(crate) dest_id: String,
    #[cfg(unix)]
    pub(crate) lock_dev: i128,
    #[cfg(unix)]
    pub(crate) lock_ino: u64,
    #[cfg(unix)]
    pub(crate) dir_fd: fs::File,
    #[cfg(unix)]
    pub(crate) lock_names_fd: fs::File,
    #[cfg(unix)]
    pub(crate) lock_file: fs::File,
}

#[cfg(unix)]
pub(crate) fn fd_dev_ino(file: &fs::File) -> Result<(i128, u64)> {
    let st = rustix::fs::fstat(file)
        .map_err(std::io::Error::from)
        .context("fstat verified file descriptor")?;
    Ok((i128::from(st.st_dev), st.st_ino))
}

#[cfg(unix)]
fn verify_private_dir_meta(dir_file: &fs::File, display: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let dir_meta = dir_file
        .metadata()
        .with_context(|| format!("stat private dir {}", display.display()))?;
    if !dir_meta.is_dir()
        || dir_meta.uid() != rustix::process::geteuid().as_raw()
        || dir_meta.permissions().mode() & 0o077 != 0
    {
        return Err(anyhow!(
            "private dir {} has unsafe owner or permissions",
            display.display()
        ));
    }
    Ok(())
}

#[cfg(unix)]
pub(crate) fn open_verified_subdir(
    parent_fd: &fs::File,
    parent_display: &std::path::Path,
    name: &str,
) -> Result<fs::File> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let display = parent_display.join(name);
    match rustix::fs::mkdirat(parent_fd, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {}
        Err(err) => {
            return Err(std::io::Error::from(err))
                .with_context(|| format!("create private dir {}", display.display()));
        }
    }
    let fd = rustix::fs::openat(
        parent_fd,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|err| {
        anyhow!(
            "private dir {} invalid or symlinked: {err}",
            display.display()
        )
    })?;
    let dir_file = fs::File::from(fd);
    verify_private_dir_meta(&dir_file, &display)?;
    Ok(dir_file)
}

#[cfg(unix)]
pub(crate) fn open_existing_verified_subdir(
    parent_fd: &fs::File,
    parent_display: &std::path::Path,
    name: &str,
) -> Result<Option<fs::File>> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let display = parent_display.join(name);
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let fd = match rustix::fs::openat(parent_fd, name, flags, Mode::empty()) {
        Ok(fd) => fd,
        Err(Errno::NOENT) => return Ok(None),
        Err(err) => {
            return Err(anyhow!(
                "private dir {} invalid or symlinked: {err}",
                display.display()
            ));
        }
    };
    let dir_file = fs::File::from(fd);
    verify_private_dir_meta(&dir_file, &display)?;
    Ok(Some(dir_file))
}

#[cfg(unix)]
fn open_dir_nofollow(path: &std::path::Path) -> Result<fs::File> {
    use rustix::fs::{Mode, OFlags};
    let fd = rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)
    .with_context(|| format!("open directory {}", path.display()))?;
    Ok(fs::File::from(fd))
}

#[cfg(unix)]
fn matches_existing_reserved_dir(parent_fd: &fs::File, candidate_fd: &fs::File) -> Result<bool> {
    use rustix::fs::AtFlags;
    use rustix::io::Errno;

    let (c_dev, c_ino) = fd_dev_ino(candidate_fd)?;
    for name in [".sigil-locks", ".sigil-tx"] {
        match rustix::fs::statat(parent_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
            Ok(st) if i128::from(st.st_dev) == c_dev && st.st_ino == c_ino => return Ok(true),
            Ok(_) | Err(Errno::NOENT) => {}
            Err(err) => {
                return Err(std::io::Error::from(err))
                    .with_context(|| format!("stat reserved directory {name}"));
            }
        }
    }
    Ok(false)
}

#[cfg(unix)]
const MAX_SYMLINK_EXPANSIONS: u32 = 40;

#[cfg(unix)]
fn step_symlink_dir_component(
    cur_canon: &mut std::path::PathBuf,
    cur_fd: &mut fs::File,
    seg: &std::ffi::OsStr,
    symlinks_followed: &mut u32,
) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    use std::os::unix::ffi::OsStringExt;

    let st = rustix::fs::statat(&*cur_fd, seg, AtFlags::SYMLINK_NOFOLLOW)
        .map_err(std::io::Error::from)
        .with_context(|| format!("stat component {}", cur_canon.join(seg).display()))?;
    if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
        return Err(anyhow!(
            "parent component {} is not a directory",
            cur_canon.join(seg).display()
        ));
    }
    if *symlinks_followed >= MAX_SYMLINK_EXPANSIONS {
        return Err(anyhow!("too many levels of symbolic links"));
    }
    *symlinks_followed += 1;
    let target_c = rustix::fs::readlinkat(&*cur_fd, seg, Vec::new())
        .map_err(std::io::Error::from)
        .with_context(|| format!("read symlink {}", cur_canon.join(seg).display()))?;
    let target_path = std::path::PathBuf::from(std::ffi::OsString::from_vec(target_c.into_bytes()));
    if target_path.is_absolute() {
        *cur_canon = std::path::PathBuf::from("/");
        *cur_fd = open_dir_nofollow(std::path::Path::new("/"))?;
    }
    walk_components(cur_canon, cur_fd, &target_path, false, symlinks_followed)
}

#[cfg(unix)]
fn step_normal_dir_component(
    cur_canon: &mut std::path::PathBuf,
    cur_fd: &mut fs::File,
    seg: &std::ffi::OsStr,
    create_parent: bool,
    symlinks_followed: &mut u32,
) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    if is_reserved_dir_name(&seg.to_string_lossy()) {
        return Err(anyhow!(
            "target path cannot reside inside reserved lock/tx directory: {}",
            cur_canon.join(seg).display()
        ));
    }
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let next_fd = match rustix::fs::openat(&*cur_fd, seg, dir_flags, Mode::empty()) {
        Ok(fd) => fs::File::from(fd),
        Err(Errno::NOENT) if create_parent => {
            match rustix::fs::mkdirat(&*cur_fd, seg, Mode::from_raw_mode(0o755)) {
                Ok(()) | Err(Errno::EXIST) => {}
                Err(err) => {
                    return Err(std::io::Error::from(err))
                        .with_context(|| format!("create dir {}", cur_canon.join(seg).display()));
                }
            }
            let fd = rustix::fs::openat(&*cur_fd, seg, dir_flags, Mode::empty())
                .map_err(std::io::Error::from)
                .with_context(|| format!("open created dir {}", cur_canon.join(seg).display()))?;
            fs::File::from(fd)
        }
        Err(Errno::NOENT) => {
            return Err(anyhow!(
                "parent directory does not exist for {}",
                cur_canon.join(seg).display()
            ));
        }
        Err(Errno::LOOP | Errno::NOTDIR) => {
            return step_symlink_dir_component(cur_canon, cur_fd, seg, symlinks_followed);
        }
        Err(err) => {
            return Err(std::io::Error::from(err))
                .with_context(|| format!("open component {}", cur_canon.join(seg).display()));
        }
    };
    if matches_existing_reserved_dir(&*cur_fd, &next_fd)? {
        return Err(anyhow!(
            "target canonical parent cannot reside inside reserved lock/tx directory: {}",
            cur_canon.join(seg).display()
        ));
    }
    cur_canon.push(seg);
    *cur_fd = next_fd;
    Ok(())
}

#[cfg(unix)]
fn walk_components(
    cur_canon: &mut std::path::PathBuf,
    cur_fd: &mut fs::File,
    path: &std::path::Path,
    create_parent: bool,
    symlinks_followed: &mut u32,
) -> Result<()> {
    use rustix::fs::{Mode, OFlags};
    use std::path::Component;

    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir | Component::CurDir => {}
            Component::ParentDir => {
                let fd = rustix::fs::openat(
                    &*cur_fd,
                    "..",
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::empty(),
                )
                .map_err(std::io::Error::from)
                .with_context(|| format!("step to parent of {}", cur_canon.display()))?;
                if !cur_canon.pop() || cur_canon.as_os_str().is_empty() {
                    *cur_canon = std::path::PathBuf::from("/");
                }
                if has_reserved_internal_dir(cur_canon) {
                    return Err(anyhow!(
                        "target canonical parent cannot reside inside reserved lock/tx directory: {}",
                        cur_canon.display()
                    ));
                }
                *cur_fd = fs::File::from(fd);
            }
            Component::Normal(seg) => {
                step_normal_dir_component(
                    cur_canon,
                    cur_fd,
                    seg,
                    create_parent,
                    symlinks_followed,
                )?;
            }
        }
    }
    Ok(())
}

#[cfg(unix)]
fn resolve_or_create_parent_fd(
    parent: &std::path::Path,
    create_parent: bool,
) -> Result<(std::path::PathBuf, fs::File)> {
    let mut cur_canon = std::path::PathBuf::from("/");
    let mut cur_fd = open_dir_nofollow(std::path::Path::new("/"))?;
    let abs = if parent.is_absolute() {
        parent.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current directory")?
            .join(parent)
    };
    let mut symlinks_followed = 0u32;
    walk_components(
        &mut cur_canon,
        &mut cur_fd,
        &abs,
        create_parent,
        &mut symlinks_followed,
    )?;
    Ok((cur_canon, cur_fd))
}

pub(crate) fn is_valid_dest_id(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

#[cfg(unix)]
fn generate_dest_id(dest: &ResolvedDest) -> String {
    use sha2::{Digest, Sha256};
    use std::collections::hash_map::RandomState;
    use std::hash::BuildHasher;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = Sha256::new();
    hasher.update(b"sigil-dest-v2\0");
    for idx in 0..4u64 {
        hasher.update(RandomState::new().hash_one(idx).to_le_bytes());
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0u128, |d| d.as_nanos());
    hasher.update(nanos.to_le_bytes());
    hasher.update(std::process::id().to_le_bytes());
    hasher.update(COUNTER.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    hasher.update(dest.lock_ino.to_le_bytes());
    hasher.update(dest.file_name.as_bytes());
    let digest = hasher.finalize();
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(unix)]
pub(crate) fn read_locked_dest_id(
    dest: &ResolvedDest,
    _lock: &RegistryLockGuard,
) -> Result<Option<String>> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = &dest.lock_file;
    file.seek(SeekFrom::Start(0))
        .with_context(|| format!("seek lock sentinel {:?}", dest.file_name))?;
    let mut buf = Vec::new();
    (&dest.lock_file)
        .take(65)
        .read_to_end(&mut buf)
        .with_context(|| format!("read lock sentinel {:?}", dest.file_name))?;
    if buf.is_empty() {
        return Ok(None);
    }
    let text = std::str::from_utf8(&buf).map_err(|_| {
        anyhow!(
            "corrupted destination id in lock sentinel {:?}",
            dest.file_name
        )
    })?;
    let trimmed = text.strip_suffix('\n').unwrap_or(text);
    if !is_valid_dest_id(trimmed) {
        return Err(anyhow!(
            "corrupted destination id in lock sentinel {:?}",
            dest.file_name
        ));
    }
    dest.lock_file
        .sync_all()
        .with_context(|| format!("sync lock sentinel {:?}", dest.file_name))?;
    dest.lock_names_fd
        .sync_all()
        .context("sync .sigil-locks/names")?;
    Ok(Some(trimmed.to_string()))
}

#[cfg(unix)]
pub(crate) fn write_new_locked_dest_id(
    dest: &mut ResolvedDest,
    _lock: &RegistryLockGuard,
) -> Result<()> {
    use std::io::{Seek, SeekFrom, Write};

    let id = generate_dest_id(dest);
    let mut writer = &dest.lock_file;
    writer
        .seek(SeekFrom::Start(0))
        .and_then(|_| writer.write_all(id.as_bytes()))
        .and_then(|_| writer.set_len(id.len() as u64))
        .with_context(|| format!("write destination id to lock sentinel {:?}", dest.file_name))?;
    dest.lock_file
        .sync_all()
        .with_context(|| format!("sync lock sentinel {:?}", dest.file_name))?;
    dest.lock_names_fd
        .sync_all()
        .context("sync .sigil-locks/names")?;
    dest.dest_id = id;
    Ok(())
}

#[cfg(unix)]
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn init_locked_dest_id(dest: &mut ResolvedDest, lock: &RegistryLockGuard) -> Result<()> {
    if let Some(id) = read_locked_dest_id(dest, lock)? {
        dest.dest_id = id;
        return Ok(());
    }
    write_new_locked_dest_id(dest, lock)
}

#[cfg(unix)]
fn open_lock_sentinel(
    dir_fd: &fs::File,
    canon_parent: &std::path::Path,
    file_name: &std::ffi::OsStr,
) -> Result<(fs::File, fs::File, i128, u64)> {
    use rustix::fs::{Mode, OFlags};

    let locks_fd = open_verified_subdir(dir_fd, canon_parent, ".sigil-locks")?;
    let locks_display = canon_parent.join(".sigil-locks");
    let lock_names_fd = open_verified_subdir(&locks_fd, &locks_display, "names")?;
    let lock_fd = rustix::fs::openat(
        &lock_names_fd,
        file_name,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::from_raw_mode(0o600),
    )
    .map_err(|err| anyhow!("open lock sentinel {:?}: {err}", file_name))?;
    let lock_file = fs::File::from(lock_fd);
    let st = rustix::fs::fstat(&lock_file)
        .map_err(std::io::Error::from)
        .with_context(|| format!("fstat lock sentinel {:?}", file_name))?;
    if rustix::fs::FileType::from_raw_mode(st.st_mode) != rustix::fs::FileType::RegularFile {
        return Err(anyhow!(
            "lock sentinel {:?} is not a regular file",
            file_name
        ));
    }
    lock_names_fd
        .sync_all()
        .context("sync .sigil-locks/names")?;
    locks_fd.sync_all().context("sync .sigil-locks")?;
    dir_fd
        .sync_all()
        .with_context(|| format!("sync parent dir {}", canon_parent.display()))?;
    Ok((lock_names_fd, lock_file, i128::from(st.st_dev), st.st_ino))
}

#[cfg(unix)]
pub(crate) fn resolve_dest(target: &std::path::Path, create_parent: bool) -> Result<ResolvedDest> {
    if has_reserved_internal_dir(target) {
        return Err(anyhow!(
            "target path cannot reside inside reserved lock/tx directory: {}",
            target.display()
        ));
    }
    let file_name = target
        .file_name()
        .ok_or_else(|| anyhow!("target must include a file name: {}", target.display()))?
        .to_os_string();
    if is_reserved_dir_name(&file_name.to_string_lossy()) {
        return Err(anyhow!(
            "target filename collides with reserved directory: {}",
            target.display()
        ));
    }
    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => std::path::Path::new("."),
    };
    let (canon_parent, dir_fd) = resolve_or_create_parent_fd(parent, create_parent)?;
    let (lock_names_fd, lock_file, lock_dev, lock_ino) =
        open_lock_sentinel(&dir_fd, &canon_parent, &file_name)?;
    Ok(ResolvedDest {
        canon_parent,
        file_name,
        dest_id: String::new(),
        lock_dev,
        lock_ino,
        dir_fd,
        lock_names_fd,
        lock_file,
    })
}

#[cfg(unix)]
pub(crate) fn entry_matches_dest_lock(dest: &ResolvedDest, name: &std::ffi::OsStr) -> Result<bool> {
    use rustix::fs::{AtFlags, FileType};
    use rustix::io::Errno;

    match rustix::fs::statat(&dest.lock_names_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(FileType::from_raw_mode(st.st_mode) == FileType::RegularFile
            && i128::from(st.st_dev) == dest.lock_dev
            && st.st_ino == dest.lock_ino),
        Err(Errno::NOENT) => Ok(false),
        Err(err) => {
            Err(std::io::Error::from(err)).with_context(|| format!("stat lock name {:?}", name))
        }
    }
}

#[cfg(not(unix))]
pub(crate) fn resolve_dest(
    _target: &std::path::Path,
    _create_parent: bool,
) -> Result<ResolvedDest> {
    Err(anyhow!(
        "descriptor-confined operations require a Unix host"
    ))
}

#[cfg(unix)]
fn write_and_sync_dir_entry(
    dir_fd: &fs::File,
    dir_display: &std::path::Path,
    file_name: &str,
    mut file: fs::File,
    bytes: &[u8],
    private: bool,
) -> Result<String> {
    use rustix::fs::AtFlags;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;

    let res = (|| -> Result<()> {
        file.write_all(bytes)
            .with_context(|| format!("write {}/{file_name}", dir_display.display()))?;
        if private {
            file.set_permissions(fs::Permissions::from_mode(0o600))
                .with_context(|| format!("set 0600 on {}/{file_name}", dir_display.display()))?;
        }
        file.sync_all()
            .with_context(|| format!("sync {}/{file_name}", dir_display.display()))?;
        dir_fd
            .sync_all()
            .with_context(|| format!("sync private dir {}", dir_display.display()))?;
        Ok(())
    })();
    if let Err(err) = res {
        let _ = rustix::fs::unlinkat(dir_fd, file_name, AtFlags::empty());
        return Err(err);
    }
    Ok(file_name.to_string())
}

#[cfg(unix)]
pub(crate) fn stage_file_in_dir_fd(
    dir_fd: &fs::File,
    dir_display: &std::path::Path,
    prefix: &str,
    bytes: &[u8],
    private: bool,
) -> Result<String> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;

    let mode = Mode::from_raw_mode(if private { 0o600 } else { 0o644 });
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    for attempt in 0..32u32 {
        let file_name = format!("{prefix}.{}.{attempt}", std::process::id());
        match rustix::fs::openat(dir_fd, &file_name, flags, mode) {
            Ok(fd) => {
                return write_and_sync_dir_entry(
                    dir_fd,
                    dir_display,
                    &file_name,
                    fs::File::from(fd),
                    bytes,
                    private,
                );
            }
            Err(Errno::EXIST) => continue,
            Err(err) => {
                return Err(std::io::Error::from(err))
                    .with_context(|| format!("create {}/{file_name}", dir_display.display()));
            }
        }
    }
    Err(anyhow!(
        "failed to allocate staging file under {}",
        dir_display.display()
    ))
}

#[cfg(unix)]
pub(crate) fn rename_entry_at(
    from_fd: &fs::File,
    from_name: &std::ffi::OsStr,
    to_fd: &fs::File,
    to_name: &std::ffi::OsStr,
) -> Result<()> {
    rustix::fs::renameat(from_fd, from_name, to_fd, to_name)
        .map_err(std::io::Error::from)
        .with_context(|| format!("rename {:?} -> {:?}", from_name, to_name))
}

#[cfg(unix)]
pub(crate) fn unlink_if_exists_at(dir_fd: &fs::File, name: &std::ffi::OsStr) -> Result<()> {
    use rustix::fs::AtFlags;
    use rustix::io::Errno;
    match rustix::fs::unlinkat(dir_fd, name, AtFlags::empty()) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(std::io::Error::from(err)).with_context(|| format!("unlink {:?}", name)),
    }
}

#[cfg(unix)]
pub(crate) fn open_regular_at(
    dir_fd: &fs::File,
    name: &std::ffi::OsStr,
) -> Result<Option<fs::File>> {
    use rustix::fs::{Mode, OFlags};
    use rustix::io::Errno;
    match rustix::fs::openat(
        dir_fd,
        name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let file = fs::File::from(fd);
            let meta = file
                .metadata()
                .with_context(|| format!("stat existing entry {:?}", name))?;
            if !meta.file_type().is_file() {
                return Err(anyhow!("entry {:?} must be a regular file", name));
            }
            Ok(Some(file))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP) => Err(anyhow!("entry {:?} must not be a symlink", name)),
        Err(err) => {
            Err(std::io::Error::from(err)).with_context(|| format!("open entry {:?}", name))
        }
    }
}

#[cfg(unix)]
pub(crate) fn read_regular_at(
    dir_fd: &fs::File,
    name: &std::ffi::OsStr,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>> {
    use std::io::Read;
    let Some(file) = open_regular_at(dir_fd, name)? else {
        return Ok(None);
    };
    let meta = file
        .metadata()
        .with_context(|| format!("stat entry {:?}", name))?;
    if meta.len() > max_bytes {
        return Err(anyhow!("entry {:?} exceeds {max_bytes} byte cap", name));
    }
    let mut bytes = Vec::new();
    file.take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read entry {:?}", name))?;
    if bytes.len() as u64 > max_bytes {
        return Err(anyhow!("entry {:?} exceeds {max_bytes} byte cap", name));
    }
    Ok(Some(bytes))
}

#[cfg(unix)]
pub(crate) fn is_regular_at(dir_fd: &fs::File, name: &std::ffi::OsStr) -> Result<bool> {
    use rustix::fs::{AtFlags, FileType};
    use rustix::io::Errno;
    match rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(FileType::from_raw_mode(st.st_mode) == FileType::RegularFile),
        Err(Errno::NOENT) => Ok(false),
        Err(err) => Err(std::io::Error::from(err)).with_context(|| format!("stat {:?}", name)),
    }
}

#[cfg(unix)]
pub(crate) fn ensure_regular_if_present_at(
    dir_fd: &fs::File,
    name: &std::ffi::OsStr,
) -> Result<()> {
    use rustix::fs::{AtFlags, FileType};
    use rustix::io::Errno;
    match rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile => {
            Err(anyhow!("entry {:?} must be a regular file", name))
        }
        Ok(_) | Err(Errno::NOENT) => Ok(()),
        Err(err) => Err(std::io::Error::from(err)).with_context(|| format!("stat {:?}", name)),
    }
}

#[cfg(unix)]
pub(crate) fn same_entry_inode_at(a: &ResolvedDest, b: &ResolvedDest) -> bool {
    use rustix::fs::AtFlags;
    let Ok(sa) = rustix::fs::statat(&a.dir_fd, &a.file_name, AtFlags::empty()) else {
        return false;
    };
    let Ok(sb) = rustix::fs::statat(&b.dir_fd, &b.file_name, AtFlags::empty()) else {
        return false;
    };
    sa.st_dev == sb.st_dev && sa.st_ino == sb.st_ino
}

#[cfg(unix)]
pub(crate) fn lock_resolved_dest(dest: &ResolvedDest) -> Result<RegistryLockGuard> {
    let locks_display = dest.canon_parent.join(".sigil-locks").join("names");
    let file = dest
        .lock_file
        .try_clone()
        .with_context(|| format!("clone lock handle for {}", locks_display.display()))?;
    flock_exclusive(file, &locks_display, &dest.file_name.to_string_lossy())
}

#[cfg(unix)]
fn flock_exclusive(
    file: fs::File,
    lock_dir: &std::path::Path,
    file_name: &str,
) -> Result<RegistryLockGuard> {
    for _ in 0..50 {
        match rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(RegistryLockGuard(file)),
            Err(err) if err == rustix::io::Errno::WOULDBLOCK || err == rustix::io::Errno::AGAIN => {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(err) => {
                return Err(std::io::Error::from(err))
                    .with_context(|| format!("acquire lock {}/{file_name}", lock_dir.display()));
            }
        }
    }
    Err(anyhow!(
        "timed out acquiring lock {}/{file_name} for registry update",
        lock_dir.display()
    ))
}

#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn registry_lock_path(target: &std::path::Path) -> Result<std::path::PathBuf> {
    #[cfg(unix)]
    {
        let dest = resolve_dest(target, true)?;
        Ok(dest
            .canon_parent
            .join(".sigil-locks")
            .join("names")
            .join(&dest.file_name))
    }
    #[cfg(not(unix))]
    {
        let _ = target;
        Err(anyhow!(
            "OS-backed crash-safe file locking requires a Unix host"
        ))
    }
}

#[cfg(unix)]
pub(crate) fn list_entry_names_at(dir_fd: &fs::File) -> Result<Vec<std::ffi::OsString>> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::ffi::OsStringExt;

    let dup = rustix::fs::openat(
        dir_fd,
        ".",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(std::io::Error::from)
    .context("reopen verified directory for listing")?;
    let dir = rustix::fs::Dir::new(dup).map_err(std::io::Error::from)?;
    let mut out = Vec::new();
    for entry in dir {
        let entry = entry.map_err(std::io::Error::from)?;
        let bytes = entry.file_name().to_bytes();
        if bytes != b"." && bytes != b".." {
            out.push(std::ffi::OsString::from_vec(bytes.to_vec()));
        }
    }
    Ok(out)
}

#[cfg(unix)]
pub(crate) fn write_entry_atomic_at(
    dir_fd: &fs::File,
    dir_display: &std::path::Path,
    prefix: &str,
    final_name: &str,
    bytes: &[u8],
    private: bool,
) -> Result<()> {
    let tmp_name = stage_file_in_dir_fd(dir_fd, dir_display, prefix, bytes, private)?;
    let tmp_os = std::ffi::OsStr::new(&tmp_name);
    if let Err(err) = rename_entry_at(dir_fd, tmp_os, dir_fd, std::ffi::OsStr::new(final_name)) {
        let _ = unlink_if_exists_at(dir_fd, tmp_os);
        return Err(err).with_context(|| format!("commit {}/{final_name}", dir_display.display()));
    }
    dir_fd
        .sync_all()
        .with_context(|| format!("sync dir {}", dir_display.display()))?;
    Ok(())
}

#[cfg(unix)]
fn lease_revoke_unix(command: &LeaseRevokeCommand) -> Result<sigil_core::RevocationRegistry> {
    use sigil_core::RevocationRegistry;

    let out_path = command.out.as_ref().unwrap_or(&command.registry);
    let dest = resolve_dest(out_path, true)?;
    let _lock = lock_resolved_dest(&dest)?;
    ensure_regular_if_present_at(&dest.dir_fd, &dest.file_name)?;

    let mut registry = if command.out.is_none() {
        match read_regular_at(&dest.dir_fd, &dest.file_name, 16 * 1024 * 1024)? {
            Some(bytes) => serde_json::from_slice(&bytes)
                .context("parse RevocationRegistry JSON from target registry")?,
            None => RevocationRegistry::new(),
        }
    } else if command.registry.exists() {
        load_revocation_registry_from_path(&command.registry)?
    } else {
        RevocationRegistry::new()
    };

    registry.revoke(&command.lease_id);
    if let Some(ref parent) = command.parent_id {
        registry.record_lineage(&command.lease_id, parent);
    }
    if command.advance_epoch {
        registry.advance_epoch();
    }

    let json = serde_json::to_string_pretty(&registry)?;
    let tx_fd = open_verified_subdir(&dest.dir_fd, &dest.canon_parent, ".sigil-tx")?;
    let tx_display = dest.canon_parent.join(".sigil-tx");
    let staged = stage_file_in_dir_fd(&tx_fd, &tx_display, "revocation", json.as_bytes(), false)?;
    dest.dir_fd
        .sync_all()
        .with_context(|| format!("sync parent dir {}", dest.canon_parent.display()))?;
    if let Err(err) = rename_entry_at(
        &tx_fd,
        std::ffi::OsStr::new(&staged),
        &dest.dir_fd,
        &dest.file_name,
    ) {
        let _ = unlink_if_exists_at(&tx_fd, std::ffi::OsStr::new(&staged));
        return Err(err)
            .with_context(|| format!("commit revocation registry {}", out_path.display()));
    }
    dest.dir_fd
        .sync_all()
        .with_context(|| format!("sync parent dir {}", dest.canon_parent.display()))?;
    Ok(registry)
}

/// Revokes a capability lease in a revocation registry and optionally advances epoch.
pub fn lease_revoke_command(
    command: &LeaseRevokeCommand,
) -> Result<sigil_core::RevocationRegistry> {
    #[cfg(unix)]
    {
        lease_revoke_unix(command)
    }
    #[cfg(not(unix))]
    {
        let _ = command;
        Err(anyhow!(
            "OS-backed crash-safe file locking requires a Unix host"
        ))
    }
}
