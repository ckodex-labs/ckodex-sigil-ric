use super::*;

fn seq(kind: TerminalSequenceKind, start: usize, end: usize, detail: &str) -> TerminalSequence {
    TerminalSequence {
        byte_range: ByteRange::new(start, end),
        kind,
        detail: detail.to_string(),
    }
}

fn detect(seqs: Vec<TerminalSequence>) -> (Vec<ScanFinding>, TerminalReport) {
    detect_terminal_escapes(&seqs, "fake-scanner", 512)
}

#[test]
fn clipboard_write_is_high() {
    let (findings, report) = detect(vec![seq(
        TerminalSequenceKind::Osc {
            command: "clipboard_contents".to_string(),
        },
        3,
        18,
        "OSC 52",
    )]);
    assert_eq!(report.status, TerminalStatus::Evaluated);
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[0].detectors, vec![DetectorId::TerminalEscape]);
    assert!(findings[0].evidence.contains("clipboard-write"));
}

#[test]
fn hyperlink_osc_is_medium() {
    let (findings, _) = detect(vec![seq(
        TerminalSequenceKind::Osc {
            command: "hyperlink_start".to_string(),
        },
        0,
        30,
        "",
    )]);
    assert_eq!(findings[0].severity, Severity::Medium);
    assert!(findings[0].evidence.contains("hyperlink"));
}

#[test]
fn title_and_notification_spoofing() {
    for command in [
        "change_window_title",
        "show_desktop_notification",
        "report_pwd",
    ] {
        let (findings, _) = detect(vec![seq(
            TerminalSequenceKind::Osc {
                command: command.to_string(),
            },
            0,
            10,
            "",
        )]);
        assert_eq!(
            findings[0].severity,
            Severity::Medium,
            "command {command} should be Medium"
        );
    }
}

fn csi(command: &str) -> TerminalSequenceKind {
    TerminalSequenceKind::Csi {
        command: command.to_string(),
    }
}

#[test]
fn dcs_is_high_csi_is_low() {
    let (findings, _) = detect(vec![
        seq(TerminalSequenceKind::Dcs, 0, 5, ""),
        seq(csi("cursor_up"), 5, 10, ""),
        seq(TerminalSequenceKind::Escape, 10, 12, ""),
    ]);
    assert_eq!(findings[0].severity, Severity::High);
    assert_eq!(findings[1].severity, Severity::Low);
    assert_eq!(findings[2].severity, Severity::Low);
}

#[test]
fn conceal_scrollback_and_altscreen_are_medium() {
    for command in ["sgr_conceal", "erase_scrollback", "alt_screen"] {
        let (findings, _) = detect(vec![seq(csi(command), 0, 10, "")]);
        assert_eq!(
            findings[0].severity,
            Severity::Medium,
            "CSI {command} should be Medium"
        );
    }
}

#[test]
fn repaint_pattern_is_medium_unknown_pattern_low() {
    let (findings, _) = detect(vec![seq(
        TerminalSequenceKind::Pattern {
            name: "repaint_overwrite".to_string(),
        },
        10,
        30,
        "repaint after erase_line",
    )]);
    assert_eq!(findings[0].severity, Severity::Medium);
    assert!(findings[0].evidence.contains("repaint"));

    let (findings, _) = detect(vec![seq(
        TerminalSequenceKind::Pattern {
            name: "future_pattern".to_string(),
        },
        0,
        5,
        "",
    )]);
    assert_eq!(findings[0].severity, Severity::Low);
}

#[test]
fn extension_channels_are_high() {
    for command in [
        "rxvt_extension",
        "iterm2_extension",
        "kitty_clipboard_protocol",
        "conemu_run_process",
        "conemu_gui_macro",
    ] {
        let (findings, _) = detect(vec![seq(
            TerminalSequenceKind::Osc {
                command: command.to_string(),
            },
            0,
            10,
            "",
        )]);
        assert_eq!(
            findings[0].severity,
            Severity::High,
            "command {command} should be High"
        );
    }
}

#[test]
fn mode_and_drop_oscs_are_medium() {
    for command in [
        "kitty_dnd_protocol",
        "conemu_xterm_emulation",
        "conemu_show_message_box",
    ] {
        let (findings, _) = detect(vec![seq(
            TerminalSequenceKind::Osc {
                command: command.to_string(),
            },
            0,
            10,
            "",
        )]);
        assert_eq!(
            findings[0].severity,
            Severity::Medium,
            "command {command} should be Medium"
        );
    }
}

#[test]
fn unclassified_osc_is_low() {
    let (findings, _) = detect(vec![seq(
        TerminalSequenceKind::Osc {
            command: "color_operation".to_string(),
        },
        0,
        10,
        "",
    )]);
    assert_eq!(findings[0].severity, Severity::Low);
}

#[test]
fn max_sequences_caps_findings() {
    let seqs = vec![seq(csi("sgr"), 0, 4, ""); 10];
    let (findings, report) = detect_terminal_escapes(&seqs, "fake", 3);
    assert_eq!(findings.len(), 3);
    assert_eq!(report.sequence_count, 10);
}

#[test]
fn empty_scan_evaluates_clean() {
    let (findings, report) = detect(Vec::new());
    assert!(findings.is_empty());
    assert_eq!(report.status, TerminalStatus::Evaluated);
    assert_eq!(report.sequence_count, 0);
}

#[test]
fn skipped_and_failed_reports_are_visible() {
    let skipped = TerminalReport::skipped("ghostty", "no scanner injected");
    assert!(matches!(skipped.status, TerminalStatus::Skipped { .. }));
    let failed = TerminalReport::failed("ghostty", "parser blew up");
    assert!(matches!(failed.status, TerminalStatus::Failed { .. }));
}

#[test]
fn trailing_high_severity_survives_max_sequences_cap_and_marks_truncated() {
    let mut seqs = vec![seq(csi("sgr"), 0, 4, ""); 5];
    seqs.push(seq(
        TerminalSequenceKind::Osc {
            command: "clipboard_contents".to_string(),
        },
        20,
        40,
        "OSC 52",
    ));
    let (findings, report) = detect_terminal_escapes(&seqs, "fake", 3);
    assert_eq!(findings.len(), 3);
    assert!(report.truncated);
    assert_eq!(findings[0].severity, Severity::High);
    assert!(findings[0].evidence.contains("clipboard-write"));
}

#[test]
fn window_loss_marks_truncated_even_below_max_sequences_and_survives_flood() {
    let single = vec![seq(
        TerminalSequenceKind::Pattern {
            name: "window_degraded".to_string(),
        },
        0,
        5,
        "loss",
    )];
    let (_, report_single) = detect_terminal_escapes(&single, "fake", 16);
    assert!(report_single.truncated);

    let mut flood = vec![
        seq(
            TerminalSequenceKind::Osc {
                command: "clipboard_contents".to_string(),
            },
            0,
            10,
            "OSC 52",
        );
        10
    ];
    flood.push(seq(
        TerminalSequenceKind::Pattern {
            name: "window_unmodeled".to_string(),
        },
        20,
        30,
        "unmodeled",
    ));
    let (findings, report) = detect_terminal_escapes(&flood, "fake", 4);
    assert!(report.truncated);
    assert_eq!(findings[0].severity, Severity::High);
    assert!(
        findings
            .iter()
            .any(|f| f.evidence.contains("unmodeled terminal op"))
    );

    let (empty, report_zero) = detect_terminal_escapes(&flood, "fake", 0);
    assert!(empty.is_empty());
    assert!(report_zero.truncated);
    assert!(report_zero.window_loss);
    assert_eq!(report_zero.max_severity, Severity::High);
}

struct MultiTerminalScanner;

impl crate::terminal::TerminalSequenceScanner for MultiTerminalScanner {
    fn name(&self) -> &str {
        "multi"
    }
    fn scan(&self, _: &[u8]) -> Result<Vec<TerminalSequence>, String> {
        Ok(vec![
            seq(csi("cursor_up"), 0, 1, "low-1"),
            seq(csi("sgr_conceal"), 1, 2, "med-1"),
            seq(
                TerminalSequenceKind::Osc {
                    command: "clipboard_contents".to_string(),
                },
                2,
                3,
                "high-1",
            ),
        ])
    }
}

#[test]
fn terminal_cap_preserves_threat_count_score_severity_and_verdict() {
    use crate::{Policy, Sigil, Vocab};
    let scan_with_cap = |cap: usize| {
        let mut policy = Policy::default();
        policy.scan.terminal_escapes.enabled = true;
        policy.scan.terminal_escapes.max_sequences = cap;
        let engine = Sigil::new(Vocab::tiktoken("cl100k_base"), policy)
            .expect("engine")
            .with_terminal_scanner(std::sync::Arc::new(MultiTerminalScanner));
        engine.scan_text("abc").expect("scan")
    };
    let uncapped = scan_with_cap(64);
    let capped_one = scan_with_cap(1);
    let capped_zero = scan_with_cap(0);
    for other in [&capped_one, &capped_zero] {
        assert_eq!(
            other.assessment.max_severity,
            uncapped.assessment.max_severity
        );
        assert_eq!(
            other.assessment.threat_count,
            uncapped.assessment.threat_count
        );
        assert!(
            (other.assessment.injection_score - uncapped.assessment.injection_score).abs() < 1e-6,
            "score changed across cap: {} vs {}",
            other.assessment.injection_score,
            uncapped.assessment.injection_score
        );
        assert_eq!(other.assessment.verdict, uncapped.assessment.verdict);
    }
    assert_eq!(uncapped.assessment.threat_count, 3);
    assert_eq!(capped_zero.evidence.expect("evidence").findings.len(), 0);
}
