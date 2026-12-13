use crate::error::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::str::FromStr;

mod scan;
mod validate;

pub use scan::{DlpPolicy, PerplexityPolicy, ScanPolicy, TerminalEscapesPolicy};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Monitor,
    Enforce,
    Strict,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Normalization {
    #[default]
    Nfc,
    Nfkc,
    None,
}

impl std::fmt::Display for Normalization {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Normalization::Nfc => "nfc",
            Normalization::Nfkc => "nfkc",
            Normalization::None => "none",
        })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HomoglyphAction {
    Normalize,
    #[default]
    Flag,
    Deny,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum InvisibleCharPolicy {
    Strip,
    #[default]
    Flag,
    Deny,
    Allow,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TaintPolicy {
    #[default]
    Accumulate,
    Reset,
    Inherit,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EmailAction {
    #[default]
    Flag,
    Deny,
    Redact,
    Off,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EvidenceFormat {
    #[default]
    Json,
    Cbor,
    Protobuf,
}

/// Evidence emission policy. `NonAllow` (the default) preserves the
/// lazy-evidence invariant INV-006: bundles exist for Flag/Deny only.
/// `Always` trades that performance property for always-on attestation —
/// every admission, including clean ones, produces an evidence bundle
/// bound to the receipt (docs/RIC-CONTRACT.md DEV-1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceMode {
    #[default]
    NonAllow,
    Always,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Policy {
    #[serde(default)]
    pub sigil: SigilSection,
    #[serde(default)]
    pub intake: IntakePolicy,
    #[serde(default)]
    pub taint: TaintSection,
    #[serde(default)]
    pub scan: ScanPolicy,
    #[serde(default)]
    pub merge: MergePolicy,
    #[serde(default)]
    pub emit: EmitPolicy,
}

impl Policy {
    /// Parses and validates a policy from TOML text. A policy that parses but
    /// references unresolved external `.toml` pattern files or cannot be
    /// enforced as written (see [`Policy::validate`]) is rejected.
    pub fn from_toml_str(contents: &str) -> Result<Self> {
        Self::from_toml_str_with_patterns(contents, &BTreeMap::new())
    }

    /// Parses and validates a policy from TOML text with caller-supplied custom
    /// DLP pattern file contents keyed by entry path/name (ADR-002).
    pub fn from_toml_str_with_patterns(
        contents: &str,
        pattern_files: &BTreeMap<String, String>,
    ) -> Result<Self> {
        let mut policy: Self = toml::from_str(contents)?;
        policy.scan.dlp.expand_custom_pattern_files(pattern_files)?;
        policy.validate()?;
        Ok(policy)
    }

    /// Checks that every configured control can actually run. Fail closed: a
    /// custom DLP pattern file that is missing or malformed, or a pattern that
    /// does not compile, is a configuration error instead of a silently
    /// disabled detector. Policies built in code should call this before use.
    ///
    /// # Errors
    ///
    /// [`SigilError::Schema`](crate::error::SigilError::Schema) naming the
    /// offending `scan.dlp.custom_patterns` entry.
    pub fn validate(&self) -> Result<()> {
        self.scan.dlp.validate_custom_patterns()
    }
}

impl FromStr for Policy {
    type Err = crate::error::SigilError;

    fn from_str(contents: &str) -> Result<Self> {
        Self::from_toml_str(contents)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SigilSection {
    #[serde(default = "SigilSection::default_version")]
    pub version: String,
    #[serde(default)]
    pub mode: Mode,
}

impl SigilSection {
    fn default_version() -> String {
        "0.3.0".to_string()
    }
}

impl Default for SigilSection {
    fn default() -> Self {
        Self {
            version: Self::default_version(),
            mode: Mode::default(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct IntakePolicy {
    #[serde(default)]
    pub normalization: Normalization,
    #[serde(default)]
    pub homoglyph_action: HomoglyphAction,
    #[serde(default)]
    pub invisible_chars: InvisibleCharPolicy,
    #[serde(default = "IntakePolicy::default_max_input_bytes")]
    pub max_input_bytes: usize,
}

impl IntakePolicy {
    fn default_max_input_bytes() -> usize {
        1_048_576
    }
}

impl Default for IntakePolicy {
    fn default() -> Self {
        Self {
            normalization: Normalization::default(),
            homoglyph_action: HomoglyphAction::default(),
            invisible_chars: InvisibleCharPolicy::default(),
            max_input_bytes: Self::default_max_input_bytes(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TaintSection {
    #[serde(default = "TaintSection::default_require_provenance")]
    pub require_provenance: bool,
    #[serde(default = "TaintSection::default_unknown_trust")]
    pub unknown_trust: String,
}

impl TaintSection {
    fn default_require_provenance() -> bool {
        true
    }

    fn default_unknown_trust() -> String {
        "untrusted".to_string()
    }
}

impl Default for TaintSection {
    fn default() -> Self {
        Self {
            require_provenance: Self::default_require_provenance(),
            unknown_trust: Self::default_unknown_trust(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MergePolicy {
    #[serde(default = "MergePolicy::default_true")]
    pub suppress_cross_boundary: bool,
    #[serde(default)]
    pub boundary_tokens: bool,
    #[serde(default = "MergePolicy::default_true")]
    pub preserve_threat_annotations: bool,
}

impl MergePolicy {
    fn default_true() -> bool {
        true
    }
}

impl Default for MergePolicy {
    fn default() -> Self {
        Self {
            suppress_cross_boundary: true,
            boundary_tokens: false,
            preserve_threat_annotations: true,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EmitPolicy {
    #[serde(default = "EmitPolicy::default_true")]
    pub include_annotations: bool,
    #[serde(default = "EmitPolicy::default_true")]
    pub include_evidence: bool,
    #[serde(default)]
    pub evidence_mode: EvidenceMode,
    #[serde(default)]
    pub evidence_format: EvidenceFormat,
    #[serde(default = "EmitPolicy::default_max_evidence_findings")]
    pub max_evidence_findings: usize,
    #[serde(default = "EmitPolicy::default_max_evidence_summary_chars")]
    pub max_evidence_summary_chars: usize,
}

impl EmitPolicy {
    fn default_true() -> bool {
        true
    }

    fn default_max_evidence_findings() -> usize {
        64
    }

    fn default_max_evidence_summary_chars() -> usize {
        256
    }
}

impl Default for EmitPolicy {
    fn default() -> Self {
        Self {
            include_annotations: true,
            include_evidence: true,
            evidence_mode: EvidenceMode::default(),
            evidence_format: EvidenceFormat::Json,
            max_evidence_findings: Self::default_max_evidence_findings(),
            max_evidence_summary_chars: Self::default_max_evidence_summary_chars(),
        }
    }
}
