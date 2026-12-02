//! Terminal-escape detection port (F2).
//!
//! Text destined for a terminal is also a representation boundary:
//! embedded VT/ANSI control sequences can hijack clipboards (OSC 52),
//! smuggle hyperlinks whose display text disagrees with the target URI
//! (OSC 8), spoof titles/notifications, or forge output via cursor and
//! device-control sequences. SIGIL already flags invisible *codepoints*;
//! this detector flags control *sequences*.
//!
//! Boundary discipline mirrors `perplexity.rs`: an injected
//! [`TerminalSequenceScanner`] extracts and classifies sequences (the
//! engine — `sigil-vt`'s `VtScanner`); the kernel owns severity mapping,
//! evidence text, and the verdict path. Scanner failures are recorded
//! as `Failed` evidence — visible, never silent.

use crate::types::{ByteRange, DetectorId, ScanFinding, Severity};
use serde::{Deserialize, Serialize};

/// Port for sequence-extraction engines. Implementations live outside
/// the kernel (`sigil-vt`) and may wrap a full terminal emulator.
pub trait TerminalSequenceScanner {
    fn name(&self) -> &str;
    /// Extract terminal control sequences from raw bytes. `Err` is a
    /// scanner failure — recorded as `Failed` evidence, not a verdict.
    fn scan(&self, bytes: &[u8]) -> Result<Vec<TerminalSequence>, String>;
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TerminalSequence {
    pub byte_range: ByteRange,
    pub kind: TerminalSequenceKind,
    /// Scanner-provided detail (e.g. the OSC command name). Used for
    /// evidence text only — classification is `kind`'s job.
    pub detail: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalSequenceKind {
    /// OSC sequence; `command` is the classified command name
    /// (e.g. `clipboard_contents`, `hyperlink_start`).
    Osc { command: String },
    /// CSI sequence; `command` is the decoded operation name
    /// (e.g. `erase_line`, `sgr_conceal`, `cursor_up`).
    Csi { command: String },
    /// DCS passthrough (device control string — highest-risk channel:
    /// sixel/regis/kbd payloads reach the terminal driver verbatim).
    Dcs,
    /// Bare ESC/C1 introducer or unclassified escape.
    Escape,
    /// Cross-sequence pattern synthesized by the scanner — not a single
    /// sequence. `repaint_overwrite`: an erase/rewind op followed by
    /// printable text (the byte stream says one thing; the display is
    /// rewritten to another). `window_unmodeled`/`window_degraded`: the
    /// scanner's display model could not faithfully replay the stream —
    /// the blind spot itself is reportable.
    Pattern { name: String },
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalStatus {
    Evaluated,
    /// Detector was enabled but could not run (no scanner injected).
    Skipped {
        reason: String,
    },
    /// The scanner errored; recorded for evidence, not treated as signal.
    Failed {
        reason: String,
    },
}

/// Evidence record for the terminal-escape pass.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TerminalReport {
    pub status: TerminalStatus,
    pub scanner: String,
    /// Sequences returned by the scanner (pre-dedup, pre-cap).
    pub sequence_count: usize,
    /// True when findings were capped at `max_sequences` (highest severities retained).
    #[serde(default)]
    pub truncated: bool,
    /// Highest severity observed across all scanned sequences before capping.
    #[serde(default = "default_none_severity")]
    pub max_severity: Severity,
    /// True when the VT window reported `window_degraded` or `window_unmodeled`.
    #[serde(default)]
    pub window_loss: bool,
    /// Total non-`None` terminal findings across all scanned sequences before capping.
    #[serde(default)]
    pub threat_count: usize,
    /// Unclamped score contribution across all scanned sequences before capping.
    #[serde(default)]
    pub raw_score: f32,
}

fn default_none_severity() -> Severity {
    Severity::None
}

impl TerminalReport {
    pub fn skipped(scanner: &str, reason: impl Into<String>) -> Self {
        Self {
            status: TerminalStatus::Skipped {
                reason: reason.into(),
            },
            scanner: scanner.to_string(),
            sequence_count: 0,
            truncated: false,
            max_severity: Severity::None,
            window_loss: false,
            threat_count: 0,
            raw_score: 0.0,
        }
    }

    pub fn failed(scanner: &str, reason: impl Into<String>) -> Self {
        Self {
            status: TerminalStatus::Failed {
                reason: reason.into(),
            },
            scanner: scanner.to_string(),
            sequence_count: 0,
            truncated: false,
            max_severity: Severity::None,
            window_loss: false,
            threat_count: 0,
            raw_score: 0.0,
        }
    }
}

fn is_window_loss_pattern(seq: &TerminalSequence) -> bool {
    matches!(
        &seq.kind,
        TerminalSequenceKind::Pattern { name }
            if name == "window_degraded" || name == "window_unmodeled"
    )
}

fn retain_terminal_findings(
    mut tagged: Vec<(bool, ScanFinding)>,
    max_sequences: usize,
) -> Vec<ScanFinding> {
    tagged.sort_by_key(|(_, f)| std::cmp::Reverse(f.severity));
    if tagged.len() <= max_sequences {
        return tagged.into_iter().map(|(_, f)| f).collect();
    }
    if max_sequences >= 2 {
        let mut cut_loss: Vec<(bool, ScanFinding)> = tagged
            .split_off(max_sequences)
            .into_iter()
            .filter(|(is_loss, _)| *is_loss)
            .collect();
        for loss in cut_loss.drain(..) {
            if let Some(pos) = tagged[1..].iter().rposition(|(is_loss, _)| !*is_loss) {
                tagged[1 + pos] = loss;
            }
        }
        tagged.sort_by_key(|(_, f)| std::cmp::Reverse(f.severity));
    } else {
        tagged.truncate(max_sequences);
    }
    tagged.into_iter().map(|(_, f)| f).collect()
}

fn sequence_to_finding(seq: &TerminalSequence) -> Option<(bool, ScanFinding)> {
    let (severity, what) = classify(seq)?;
    let evidence = if seq.detail.is_empty() {
        format!(
            "terminal {what} at bytes {}..{}",
            seq.byte_range.start, seq.byte_range.end
        )
    } else {
        format!(
            "terminal {what} at bytes {}..{} ({})",
            seq.byte_range.start, seq.byte_range.end, seq.detail
        )
    };
    Some((
        is_window_loss_pattern(seq),
        ScanFinding {
            byte_range: seq.byte_range,
            severity,
            detectors: vec![DetectorId::TerminalEscape],
            confidence: 1.0,
            evidence,
        },
    ))
}

/// Map extracted sequences to findings. Severity assignment is kernel
/// policy — the scanner reports what the sequence *is*; the kernel
/// decides what it *means*.
pub fn detect_terminal_escapes(
    sequences: &[crate::terminal::TerminalSequence],
    scanner_name: &str,
    max_sequences: usize,
) -> (Vec<ScanFinding>, TerminalReport) {
    let has_window_loss = sequences.iter().any(is_window_loss_pattern);
    let tagged: Vec<(bool, ScanFinding)> =
        sequences.iter().filter_map(sequence_to_finding).collect();
    let max_severity = tagged
        .iter()
        .map(|(_, f)| f.severity)
        .max()
        .unwrap_or(Severity::None);
    let threat_count = tagged
        .iter()
        .filter(|(_, f)| f.severity != Severity::None)
        .count();
    let raw_score: f32 = tagged
        .iter()
        .map(|(_, f)| crate::scan::finding_score(f))
        .sum();
    let truncated =
        tagged.len() > max_sequences || sequences.len() > max_sequences || has_window_loss;
    let findings = retain_terminal_findings(tagged, max_sequences);
    let report = TerminalReport {
        status: TerminalStatus::Evaluated,
        scanner: scanner_name.to_string(),
        sequence_count: sequences.len(),
        truncated,
        max_severity,
        window_loss: has_window_loss,
        threat_count,
        raw_score,
    };
    (findings, report)
}

/// Kernel-side risk classification. Returns `None` for sequence kinds
/// that are not findings (currently none — every control sequence in
/// admitted text is reportable at some severity).
fn classify(seq: &TerminalSequence) -> Option<(Severity, &'static str)> {
    let risk = match &seq.kind {
        TerminalSequenceKind::Osc { command } => classify_osc(command),
        TerminalSequenceKind::Dcs => (Severity::High, "device-control string"),
        TerminalSequenceKind::Csi { command } => classify_csi(command),
        TerminalSequenceKind::Pattern { name } => classify_pattern(name),
        TerminalSequenceKind::Escape => (Severity::Low, "escape sequence"),
    };
    Some(risk)
}

fn classify_osc(command: &str) -> (Severity, &'static str) {
    match command {
        "clipboard_contents" => (Severity::High, "clipboard-write OSC"),
        "conemu_run_process" | "conemu_gui_macro" => (Severity::High, "ConEmu automation OSC"),
        "rxvt_extension" | "iterm2_extension" | "kitty_clipboard_protocol" => (
            Severity::High,
            "extension-channel OSC (clipboard/eval/file-drop)",
        ),
        "hyperlink_start" | "hyperlink_end" => {
            (Severity::Medium, "hyperlink OSC (display/target smuggling)")
        }
        "change_window_title" | "conemu_change_tab_title" => {
            (Severity::Medium, "window-title OSC (spoofing)")
        }
        "show_desktop_notification" | "conemu_show_message_box" => {
            (Severity::Medium, "notification OSC (spoofing)")
        }
        "report_pwd" => (Severity::Medium, "cwd-report OSC (information leak)"),
        "kitty_dnd_protocol" | "conemu_xterm_emulation" => {
            (Severity::Medium, "terminal-mode/file-drop OSC")
        }
        _ => (Severity::Low, "OSC sequence"),
    }
}

fn classify_csi(command: &str) -> (Severity, &'static str) {
    match command {
        // SGR 8 conceal: bytes are in the stream but render
        // invisible — the display/consumption divergence itself.
        "sgr_conceal" => (Severity::Medium, "concealed-text SGR (renders invisible)"),
        // 3J wipes scrollback: prior content a reviewer could
        // scroll back to is destroyed — evidence evasion.
        "erase_scrollback" => (
            Severity::Medium,
            "scrollback-erase CSI (review-evidence destruction)",
        ),
        // Alternate screen: content shown there never enters
        // scrollback — transient display, no replay trace.
        "alt_screen" => (
            Severity::Medium,
            "alternate-screen CSI (content leaves no scrollback)",
        ),
        _ => (Severity::Low, "CSI sequence (output manipulation)"),
    }
}

fn classify_pattern(name: &str) -> (Severity, &'static str) {
    match name {
        "repaint_overwrite" => (Severity::Medium, "screen-repaint pattern (output forgery)"),
        // The window could not faithfully replay the stream: an
        // op outside the modeled set, or non-ASCII content on a
        // rewritten row. Tracking beyond that point is unreliable
        // — a repaint could hide here, so the gap itself reports.
        "window_unmodeled" => (
            Severity::Medium,
            "unmodeled terminal op (display tracking unreliable)",
        ),
        "window_degraded" => (
            Severity::Medium,
            "non-ASCII display content rewritten (cell tracking degraded)",
        ),
        _ => (Severity::Low, "sequence pattern"),
    }
}

#[cfg(test)]
mod tests;
