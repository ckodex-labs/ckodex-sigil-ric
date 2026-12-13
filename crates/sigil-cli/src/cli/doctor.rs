use crate::cli::helpers::{
    MAX_INPUT_BYTES, MAX_POLICY_BYTES, load_p384_signer, load_policy, read_bounded_to_string,
};
use crate::cli::trust::{freshness_str, looks_like_signed_snapshot, unix_now_secs};
use anyhow::{Result, anyhow};
use serde::Serialize;
use sigil_core::policy::Policy;
use sigil_core::signing::ReceiptSigner;
use sigil_core::{EcdsaP384Signer, Vocab};
use sigil_session::{
    Freshness, KeyValidity, RevocationStatus, SignedTrustSnapshot, TrustRootPolicy, TrustSnapshot,
    spki_key_id_for_signer,
};
use std::fs::File;
use std::path::{Path, PathBuf};

#[derive(clap::Args, Debug)]
pub struct DoctorCommand {
    /// Trust snapshot JSON (unsigned or DSSE-signed) to validate.
    #[arg(long)]
    pub trust_snapshot: Option<PathBuf>,
    /// Trust root policy JSON used to verify a DSSE-signed --trust-snapshot.
    #[arg(long)]
    pub trust_root: Option<PathBuf>,
    /// Evaluation timestamp override (Unix seconds) for freshness/key validity checks.
    #[arg(long)]
    pub now_unix: Option<u64>,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorCheck {
    pub name: &'static str,
    pub status: &'static str,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorOutcome {
    pub healthy: bool,
    pub checks: Vec<DoctorCheck>,
}

pub fn run_doctor_checks(
    vocab_name: &str,
    policy_path: Option<&PathBuf>,
    signing_key_path: Option<&PathBuf>,
    passphrase_file: Option<&PathBuf>,
    cmd: &DoctorCommand,
) -> DoctorOutcome {
    let mut checks = Vec::new();
    checks.push(check_vocab_canary(vocab_name));
    checks.push(check_policy(policy_path));
    let (key_check, signer) = check_signing_key(signing_key_path, passphrase_file);
    checks.push(key_check);
    let now_unix = cmd.now_unix.unwrap_or_else(unix_now_secs);
    checks.push(check_trust(cmd, signer.as_ref(), now_unix));
    let healthy = checks.iter().all(|c| c.status != "fail");
    DoctorOutcome { healthy, checks }
}

fn check_vocab_canary(vocab_name: &str) -> DoctorCheck {
    const CANARY: &str = "sigil-doctor-canary: hello world 12345";
    let vocab = Vocab::tiktoken(vocab_name.to_string());
    if let Err(err) = vocab.validate() {
        return fail(
            "vocab_canary",
            format!("vocab `{vocab_name}` invalid: {err:?}"),
        );
    }
    let encoded = match vocab.try_encode(CANARY) {
        Ok(tokens) => tokens,
        Err(err) => return fail("vocab_canary", format!("canary encode failed: {err:?}")),
    };
    let ids: Vec<u32> = encoded.iter().map(|t| t.token_id).collect();
    if ids.is_empty() {
        return fail("vocab_canary", "canary encoded to zero tokens".to_string());
    }
    match vocab.try_decode(&ids) {
        Ok(decoded) if decoded == CANARY => pass(
            "vocab_canary",
            format!("vocab `{vocab_name}` round-trip {} tokens", ids.len()),
        ),
        Ok(_) => fail("vocab_canary", "canary decode mismatch".to_string()),
        Err(err) => fail("vocab_canary", format!("canary decode failed: {err:?}")),
    }
}

fn check_policy(policy_path: Option<&PathBuf>) -> DoctorCheck {
    match policy_path {
        Some(path) => match load_policy(Some(path)) {
            Ok(_) => pass(
                "policy",
                format!("policy {} parsed and validated", path.display()),
            ),
            Err(err) => fail("policy", format!("{err:#}")),
        },
        None => match Policy::default().validate() {
            Ok(()) => pass("policy", "default policy valid".to_string()),
            Err(err) => fail("policy", format!("{err:#}")),
        },
    }
}

fn check_signing_key(
    signing_key_path: Option<&PathBuf>,
    passphrase_file: Option<&PathBuf>,
) -> (DoctorCheck, Option<EcdsaP384Signer>) {
    let Some(path) = signing_key_path else {
        return (
            skip("signing_key", "no --signing-key provided".to_string()),
            None,
        );
    };
    match load_and_check_signing_key(path, passphrase_file) {
        Ok((signer, detail)) => (pass("signing_key", detail), Some(signer)),
        Err(err) => (fail("signing_key", format!("{err:#}")), None),
    }
}

fn load_and_check_signing_key(
    path: &Path,
    passphrase_file: Option<&PathBuf>,
) -> Result<(EcdsaP384Signer, String)> {
    let signer = load_p384_signer(path, passphrase_file)?;
    check_unix_0600(path)?;
    let spki_id = spki_key_id_for_signer(&signer)?;
    Ok((
        signer,
        format!("parsed ECDSA P-384 key (spki_key_id {spki_id}, mode 0600)"),
    ))
}

fn check_unix_0600(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = File::open(path)?.metadata()?;
        let mode = meta.permissions().mode() & 0o777;
        if mode != 0o600 {
            return Err(anyhow!(
                "signing key {} has mode {:04o}; expected 0600",
                path.display(),
                mode
            ));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn check_trust(
    cmd: &DoctorCommand,
    signer: Option<&EcdsaP384Signer>,
    now_unix: u64,
) -> DoctorCheck {
    match (&cmd.trust_snapshot, &cmd.trust_root) {
        (None, None) => skip("trust_snapshot", "no --trust-snapshot provided".to_string()),
        (None, Some(root_path)) => match load_trust_root(root_path) {
            Ok(policy) => pass(
                "trust_snapshot",
                format!(
                    "trust root valid (threshold {}/{})",
                    policy.threshold,
                    policy.root_keys.len()
                ),
            ),
            Err(err) => fail("trust_snapshot", format!("{err:#}")),
        },
        (Some(snap_path), root_opt) => {
            match verify_snapshot_health(snap_path, root_opt.as_deref(), signer, now_unix) {
                Ok(detail) => pass("trust_snapshot", detail),
                Err(err) => fail("trust_snapshot", format!("{err:#}")),
            }
        }
    }
}

fn load_trust_root(path: &Path) -> Result<TrustRootPolicy> {
    let raw = read_bounded_to_string(path, MAX_POLICY_BYTES, "trust root policy")?;
    Ok(TrustRootPolicy::from_json(raw.as_bytes())?)
}

fn verify_snapshot_health(
    snap_path: &Path,
    trust_root: Option<&Path>,
    signer: Option<&EcdsaP384Signer>,
    now_unix: u64,
) -> Result<String> {
    let snap_raw = read_bounded_to_string(snap_path, MAX_INPUT_BYTES, "trust snapshot")?;
    let snapshot = if let Some(root_path) = trust_root {
        let policy = load_trust_root(root_path)?;
        let signed = SignedTrustSnapshot::from_json(snap_raw.as_bytes())?;
        signed.verify(&policy)?
    } else {
        let val: serde_json::Value = serde_json::from_str(&snap_raw)?;
        if looks_like_signed_snapshot(&val) {
            return Err(anyhow!(
                "signed trust snapshot requires --trust-root to verify signatures"
            ));
        }
        TrustSnapshot::from_json(snap_raw.as_bytes())?
    };
    validate_snapshot_state(&snapshot, signer, now_unix)
}

fn validate_snapshot_state(
    snapshot: &TrustSnapshot,
    signer: Option<&EcdsaP384Signer>,
    now_unix: u64,
) -> Result<String> {
    let freshness = snapshot.freshness(now_unix);
    if freshness != Freshness::Current {
        return Err(anyhow!(
            "trust snapshot `{}` v{} is {} at unix {}",
            snapshot.snapshot_id,
            snapshot.version,
            freshness_str(freshness),
            now_unix
        ));
    }
    let active_keys = snapshot
        .keys
        .iter()
        .filter(|k| {
            k.revocation == RevocationStatus::Good && k.validity_at(now_unix) == KeyValidity::Valid
        })
        .count();
    if active_keys == 0 {
        return Err(anyhow!(
            "trust snapshot `{}` v{} has no active valid keys",
            snapshot.snapshot_id,
            snapshot.version
        ));
    }
    check_signer_membership(snapshot, signer, now_unix)?;
    Ok(format!(
        "snapshot `{}` v{} current ({active_keys}/{} active keys)",
        snapshot.snapshot_id,
        snapshot.version,
        snapshot.keys.len()
    ))
}

fn check_signer_membership(
    snapshot: &TrustSnapshot,
    signer: Option<&EcdsaP384Signer>,
    now_unix: u64,
) -> Result<()> {
    let Some(signer) = signer else {
        return Ok(());
    };
    let key_id = signer.key_id();
    let spki_id = spki_key_id_for_signer(signer)?;
    let trusted = snapshot.key(&key_id).ok_or_else(|| {
        anyhow!(
            "signing key `{key_id}` is not a member of snapshot `{}`",
            snapshot.snapshot_id
        )
    })?;
    if trusted.spki_key_id != spki_id {
        return Err(anyhow!("signing key `{key_id}` spki_key_id mismatch"));
    }
    if trusted.revocation != RevocationStatus::Good {
        return Err(anyhow!("signing key `{key_id}` is not Good in snapshot"));
    }
    if trusted.validity_at(now_unix) != KeyValidity::Valid {
        return Err(anyhow!(
            "signing key `{key_id}` is outside validity window at unix {now_unix}"
        ));
    }
    Ok(())
}

fn pass(name: &'static str, detail: String) -> DoctorCheck {
    DoctorCheck {
        name,
        status: "pass",
        detail,
    }
}

fn fail(name: &'static str, detail: String) -> DoctorCheck {
    DoctorCheck {
        name,
        status: "fail",
        detail,
    }
}

fn skip(name: &'static str, detail: String) -> DoctorCheck {
    DoctorCheck {
        name,
        status: "skip",
        detail,
    }
}

pub fn render_doctor(outcome: &DoctorOutcome) -> String {
    let status = if outcome.healthy {
        "HEALTHY"
    } else {
        "UNHEALTHY"
    };
    let mut out = format!("  DOCTOR  {status}\n");
    for check in &outcome.checks {
        out.push_str(&format!(
            "  [{:<4}] {:<15} {}\n",
            check.status, check.name, check.detail
        ));
    }
    out
}
