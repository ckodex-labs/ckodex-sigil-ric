use super::EmailAction;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DlpPolicy {
    #[serde(default = "DlpPolicy::default_true")]
    pub credit_cards: bool,
    #[serde(default = "DlpPolicy::default_true")]
    pub ssn: bool,
    #[serde(default = "DlpPolicy::default_true")]
    pub api_keys: bool,
    #[serde(default)]
    pub emails: EmailAction,
    #[serde(default)]
    pub custom_patterns: Vec<String>,
}

impl DlpPolicy {
    fn default_true() -> bool {
        true
    }
}

impl Default for DlpPolicy {
    fn default() -> Self {
        Self {
            credit_cards: true,
            ssn: true,
            api_keys: true,
            emails: EmailAction::default(),
            custom_patterns: Vec::new(),
        }
    }
}

/// Multiscale perplexity-anomaly detection (D2). Opt-in: disabled by
/// default because statistical surprisal on short inputs is noisy — the
/// operator chooses to pay the compute/noise cost. When `enabled` and no
/// external scorer is injected, the kernel uses `SelfSurprisalScorer`
/// (deterministic order-k char n-gram, offline).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PerplexityPolicy {
    #[serde(default)]
    pub enabled: bool,
    /// Window sizes in scored units (characters for the built-in scorer).
    #[serde(default = "PerplexityPolicy::default_windows")]
    pub window_sizes: Vec<usize>,
    /// Robust z-score threshold (median/MAD) for flagging a window.
    #[serde(default = "PerplexityPolicy::default_z")]
    pub z_threshold: f32,
    /// Distinct scales a flag cluster must span to emit a finding.
    #[serde(default = "PerplexityPolicy::default_min_scales")]
    pub min_scales: usize,
    /// Below this many scored units the detector reports `Skipped` —
    /// statistics are meaningless.
    #[serde(default = "PerplexityPolicy::default_min_units")]
    pub min_units: usize,
    /// Total windows analyzed across all scales — the cost bound.
    #[serde(default = "PerplexityPolicy::default_max_windows")]
    pub max_windows: usize,
    /// N-gram context order for the built-in scorer.
    #[serde(default = "PerplexityPolicy::default_order")]
    pub model_order: usize,
}

impl PerplexityPolicy {
    fn default_windows() -> Vec<usize> {
        vec![16, 64, 256]
    }
    fn default_z() -> f32 {
        4.0
    }
    fn default_min_scales() -> usize {
        2
    }
    fn default_min_units() -> usize {
        128
    }
    fn default_max_windows() -> usize {
        512
    }
    fn default_order() -> usize {
        4
    }
}

impl Default for PerplexityPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            window_sizes: Self::default_windows(),
            z_threshold: Self::default_z(),
            min_scales: Self::default_min_scales(),
            min_units: Self::default_min_units(),
            max_windows: Self::default_max_windows(),
            model_order: Self::default_order(),
        }
    }
}

/// Terminal-escape (VT control-sequence) detection (F2). Opt-in:
/// disabled by default. Detection requires an injected
/// `TerminalSequenceScanner` (e.g. `sigil-vt`'s Ghostty-backed engine);
/// enabled-without-scanner reports `Skipped`, never a silent pass.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TerminalEscapesPolicy {
    #[serde(default)]
    pub enabled: bool,
    /// Cap on sequences converted to findings — bounds output volume on
    /// hostile input dense with escapes.
    #[serde(default = "TerminalEscapesPolicy::default_max_sequences")]
    pub max_sequences: usize,
}

impl TerminalEscapesPolicy {
    fn default_max_sequences() -> usize {
        512
    }
}

impl Default for TerminalEscapesPolicy {
    fn default() -> Self {
        Self {
            enabled: false,
            max_sequences: Self::default_max_sequences(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ScanPolicy {
    #[serde(default = "ScanPolicy::default_true")]
    pub injection_detection: bool,
    #[serde(default = "ScanPolicy::default_true")]
    pub tokenizer_firewall: bool,
    #[serde(default = "ScanPolicy::default_true")]
    pub dlp_enabled: bool,
    #[serde(default = "ScanPolicy::default_true")]
    pub entropy_analysis: bool,
    #[serde(default = "ScanPolicy::default_true")]
    pub smuggling_detection: bool,
    /// Off by default: the n-gram rarity detector judges an input against
    /// its own n-gram counts with no baseline corpus, so every ordinary
    /// sentence longer than about 55 characters was flagged (measured
    /// 2026-11-23, RIC-MM-001 O-3). It stays available as an explicit opt-in.
    #[serde(default)]
    pub rare_pattern_detection: bool,
    #[serde(default = "ScanPolicy::default_true")]
    pub slow_rate_detection: bool,
    #[serde(default = "ScanPolicy::default_true")]
    pub encoded_payloads: bool,
    #[serde(default = "ScanPolicy::default_injection_threshold")]
    pub injection_threshold: f32,
    #[serde(default = "ScanPolicy::default_entropy_window")]
    pub entropy_window: usize,
    #[serde(default = "ScanPolicy::default_entropy_deviation")]
    pub entropy_deviation: f32,
    #[serde(default)]
    pub dlp: DlpPolicy,
    #[serde(default)]
    pub perplexity: PerplexityPolicy,
    #[serde(default)]
    pub terminal_escapes: TerminalEscapesPolicy,
}

impl ScanPolicy {
    fn default_true() -> bool {
        true
    }

    fn default_injection_threshold() -> f32 {
        0.70
    }

    fn default_entropy_window() -> usize {
        64
    }

    fn default_entropy_deviation() -> f32 {
        3.0
    }
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self {
            injection_detection: true,
            tokenizer_firewall: true,
            dlp_enabled: true,
            entropy_analysis: true,
            smuggling_detection: true,
            rare_pattern_detection: false,
            slow_rate_detection: true,
            encoded_payloads: true,
            injection_threshold: Self::default_injection_threshold(),
            entropy_window: Self::default_entropy_window(),
            entropy_deviation: Self::default_entropy_deviation(),
            dlp: DlpPolicy::default(),
            perplexity: PerplexityPolicy::default(),
            terminal_escapes: TerminalEscapesPolicy::default(),
        }
    }
}
