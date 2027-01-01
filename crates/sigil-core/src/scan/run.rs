use super::detectors::{
    detect_entropy, detect_injection, detect_smuggling, detect_tokenizer_firewall,
    extract_vs_shadow,
};
use super::dlp::detect_dlp;
use super::types::{ScanReport, TextMap, annotate_graphemes, summarize_findings};
use crate::policy::Policy;
use crate::types::{DlpFinding, EntropyProfile, ScanFinding, Severity, TaintedGrapheme};
use regex::Regex;

pub fn run_scan(policy: &Policy, tainted: &mut [TaintedGrapheme]) -> ScanReport {
    run_scan_with_scorer(policy, tainted, None)
}

/// Scan with an optional injected [`crate::perplexity::SurprisalScorer`]. When the
/// perplexity detector is enabled, `scorer` overrides the built-in
/// `SelfSurprisalScorer` — this is the integration point for LM-grade
/// scorers (e.g. via `sigil-probe`) without kernel changes.
pub fn run_scan_with_scorer(
    policy: &Policy,
    tainted: &mut [TaintedGrapheme],
    scorer: Option<&dyn crate::perplexity::SurprisalScorer>,
) -> ScanReport {
    run_scan_with_engines(policy, tainted, scorer, None)
}

/// Scan with injected engines: a [`crate::perplexity::SurprisalScorer`] for perplexity and a
/// [`crate::terminal::TerminalSequenceScanner`] for VT control-sequence detection. When
/// `scan.terminal_escapes` is enabled but no scanner is injected the
/// report records `Skipped` — enabled-but-unwired is evidence, not a
/// silent pass.
pub fn run_scan_with_engines(
    policy: &Policy,
    tainted: &mut [TaintedGrapheme],
    scorer: Option<&dyn crate::perplexity::SurprisalScorer>,
    terminal_scanner: Option<&dyn crate::terminal::TerminalSequenceScanner>,
) -> ScanReport {
    run_scan_with_compiled_dlp(policy, tainted, scorer, terminal_scanner, None)
}

/// Scan with injected engines plus an immutable precompiled custom DLP snapshot.
pub(crate) fn run_scan_with_compiled_dlp(
    policy: &Policy,
    tainted: &mut [TaintedGrapheme],
    scorer: Option<&dyn crate::perplexity::SurprisalScorer>,
    terminal_scanner: Option<&dyn crate::terminal::TerminalSequenceScanner>,
    compiled_custom_dlp: Option<&[(String, Regex)]>,
) -> ScanReport {
    let map = TextMap::new(tainted);
    let (mut findings, dlp_findings, entropy_profile) =
        run_text_detectors(&map, policy, compiled_custom_dlp);
    let perplexity = run_perplexity(&map, policy, scorer, &mut findings);
    let terminal = run_terminal(&map, policy, terminal_scanner, &mut findings);

    findings.extend(tag_shadow_findings(&map, policy, compiled_custom_dlp));
    findings.extend(vs_shadow_findings(&map, policy, compiled_custom_dlp));

    annotate_graphemes(tainted, &findings);
    let (max_severity, threat_count, injection_score) =
        aggregate_scan_metrics(&findings, terminal.as_ref());
    ScanReport {
        findings,
        dlp_findings,
        max_severity,
        threat_count,
        entropy_profile,
        injection_score,
        slow_rate: None,
        perplexity,
        terminal,
    }
}

fn aggregate_scan_metrics(
    findings: &[ScanFinding],
    terminal: Option<&crate::terminal::TerminalReport>,
) -> (Severity, usize, f32) {
    let summary = summarize_findings(findings);
    let Some(term) = terminal else {
        return (
            summary.max_severity,
            summary.threat_count,
            summary.injection_score,
        );
    };
    let is_non_terminal = |f: &&ScanFinding| {
        !f.detectors
            .contains(&crate::types::DetectorId::TerminalEscape)
    };
    let mut max_severity = findings
        .iter()
        .filter(is_non_terminal)
        .map(|f| f.severity)
        .max()
        .unwrap_or(Severity::None)
        .max(term.max_severity);
    let mut threat_count = findings
        .iter()
        .filter(is_non_terminal)
        .filter(|f| f.severity != Severity::None)
        .count()
        + term.threat_count;
    let mut raw_score: f32 = findings
        .iter()
        .filter(is_non_terminal)
        .map(super::types::finding_score)
        .sum::<f32>()
        + term.raw_score;
    // Defensive guard if a direct scan report passed non-zero terminal findings without TerminalReport totals.
    if term.threat_count == 0 && term.max_severity == Severity::None && term.raw_score == 0.0 {
        max_severity = summary.max_severity;
        threat_count = summary.threat_count;
        raw_score = summary.injection_score;
    }
    (max_severity, threat_count, raw_score.clamp(0.0, 1.0))
}

/// Findings, DLP findings and entropy profile from the policy-enabled text detectors.
fn run_text_detectors(
    map: &TextMap,
    policy: &Policy,
    compiled_custom_dlp: Option<&[(String, Regex)]>,
) -> (Vec<ScanFinding>, Vec<DlpFinding>, EntropyProfile) {
    let mut findings = Vec::new();
    let mut dlp_findings = Vec::new();
    let mut entropy_profile = EntropyProfile::default();

    if policy.scan.injection_detection {
        findings.extend(detect_injection(map, policy));
    }
    if policy.scan.tokenizer_firewall {
        findings.extend(detect_tokenizer_firewall(map, policy));
    }
    if policy.scan.dlp_enabled {
        let (dlp, scan_findings) = detect_dlp(map, policy, compiled_custom_dlp);
        dlp_findings.extend(dlp);
        findings.extend(scan_findings);
    }
    if policy.scan.entropy_analysis {
        let (profile, entropy_findings) = detect_entropy(map, policy);
        entropy_profile = profile;
        findings.extend(entropy_findings);
    }

    if policy.scan.smuggling_detection {
        findings.extend(detect_smuggling(map, policy));
    }

    if policy.scan.encoded_payloads {
        findings.extend(super::decode::detect_encoded(
            map,
            policy,
            0,
            compiled_custom_dlp,
        ));
    }

    if policy.scan.rare_pattern_detection {
        findings.extend(remap_findings(
            map,
            crate::lfdd::detect_rare_patterns(
                &map.text,
                &crate::lfdd::RarePatternConfig::default(),
            ),
        ));
    }
    (findings, dlp_findings, entropy_profile)
}

fn remap_range(map: &TextMap, range: crate::types::ByteRange) -> crate::types::ByteRange {
    if map.text.is_empty() {
        return range;
    }
    if range.start < range.end {
        map.source_range_for(range.start, range.end)
    } else if range.start < map.text.len() {
        let mapped = map.source_range_for(range.start, range.start + 1);
        crate::types::ByteRange::new(mapped.start, mapped.start)
    } else {
        let last = map.text.len() - 1;
        let mapped = map.source_range_for(last, map.text.len());
        crate::types::ByteRange::new(mapped.end, mapped.end)
    }
}

fn remap_findings(map: &TextMap, mut findings: Vec<ScanFinding>) -> Vec<ScanFinding> {
    if map.text.is_empty() {
        return findings;
    }
    for finding in &mut findings {
        finding.byte_range = remap_range(map, finding.byte_range);
    }
    findings
}

/// Perplexity pass: the injected scorer, else the built-in self-surprisal one.
fn run_perplexity(
    map: &TextMap,
    policy: &Policy,
    scorer: Option<&dyn crate::perplexity::SurprisalScorer>,
    findings: &mut Vec<ScanFinding>,
) -> Option<crate::perplexity::PerplexityReport> {
    if !policy.scan.perplexity.enabled {
        return None;
    }
    let builtin;
    let scorer: &dyn crate::perplexity::SurprisalScorer = match scorer {
        Some(s) => s,
        None => {
            builtin =
                crate::perplexity::SelfSurprisalScorer::new(policy.scan.perplexity.model_order);
            &builtin
        }
    };
    let (pfindings, preport) = match scorer.score(&map.text) {
        Ok(units) => crate::perplexity::detect_perplexity_anomalies(
            &units,
            &policy.scan.perplexity,
            scorer.name(),
        ),
        Err(e) => (
            Vec::new(),
            crate::perplexity::PerplexityReport::failed(scorer.name(), e.to_string()),
        ),
    };
    findings.extend(remap_findings(map, pfindings));
    Some(preport)
}

/// Terminal escape pass; enabled-but-unwired is recorded as `Skipped`.
fn run_terminal(
    map: &TextMap,
    policy: &Policy,
    terminal_scanner: Option<&dyn crate::terminal::TerminalSequenceScanner>,
    findings: &mut Vec<ScanFinding>,
) -> Option<crate::terminal::TerminalReport> {
    if !policy.scan.terminal_escapes.enabled {
        return None;
    }
    let treport = match terminal_scanner {
        None => crate::terminal::TerminalReport::skipped("none", "no scanner injected"),
        Some(scanner) => match scanner.scan(map.text.as_bytes()) {
            Ok(sequences) => {
                let remapped_seqs: Vec<_> = sequences
                    .into_iter()
                    .map(|mut seq| {
                        seq.byte_range = remap_range(map, seq.byte_range);
                        seq
                    })
                    .collect();
                let (tfindings, treport) = crate::terminal::detect_terminal_escapes(
                    &remapped_seqs,
                    scanner.name(),
                    policy.scan.terminal_escapes.max_sequences,
                );
                findings.extend(tfindings);
                treport
            }
            Err(e) => crate::terminal::TerminalReport::failed(scanner.name(), e),
        },
    };
    Some(treport)
}

fn scan_shadow_view(
    shadow: &TextMap,
    policy: &Policy,
    compiled_custom_dlp: Option<&[(String, Regex)]>,
    label: &str,
) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    if policy.scan.injection_detection {
        findings.extend(detect_injection(shadow, policy));
    }
    if policy.scan.tokenizer_firewall {
        findings.extend(detect_tokenizer_firewall(shadow, policy));
    }
    if policy.scan.dlp_enabled {
        findings.extend(detect_dlp(shadow, policy, compiled_custom_dlp).1);
    }
    if policy.scan.encoded_payloads {
        findings.extend(super::decode::detect_encoded(
            shadow,
            policy,
            0,
            compiled_custom_dlp,
        ));
    }
    for finding in &mut findings {
        finding.evidence = format!("[{label}] {}", finding.evidence);
    }
    findings
}

/// Rescan the tag-character shadow text as its own derived channel. The tag
/// characters keep their `UnicodeControl` findings; this adds what the hidden
/// text says, located on the tag characters that carry it.
fn tag_shadow_findings(
    map: &TextMap,
    policy: &Policy,
    compiled_custom_dlp: Option<&[(String, Regex)]>,
) -> Vec<crate::types::ScanFinding> {
    let Some(shadow) = map.tag_shadow() else {
        return Vec::new();
    };
    scan_shadow_view(&shadow, policy, compiled_custom_dlp, "tag-shadow")
}

/// Rescan variation-selector encoded shadow text (`U+FE00..=U+FE0F`,
/// `U+E0100..=U+E01EF`) as its own derived channel through the kernel.
fn vs_shadow_findings(
    map: &TextMap,
    policy: &Policy,
    compiled_custom_dlp: Option<&[(String, Regex)]>,
) -> Vec<crate::types::ScanFinding> {
    let Some(shadow) = extract_vs_shadow(map) else {
        return Vec::new();
    };
    scan_shadow_view(&shadow, policy, compiled_custom_dlp, "vs-shadow")
}

/// Run the scan stage with a cross-input history for slow-rate detection.
/// In addition to the per-input detectors, this analyzes the history for
/// distributed prompt-injection patterns (rate anomalies + fragment
/// correlation) and attaches the result to the `ScanReport`.
pub fn run_scan_with_history(
    policy: &Policy,
    tainted: &mut [TaintedGrapheme],
    history: &[crate::lfdd::InputHistoryEntry],
    current_time: u64,
) -> ScanReport {
    let mut report = run_scan(policy, tainted);
    if policy.scan.slow_rate_detection {
        let slow = crate::lfdd::detect_slow_rate(
            history,
            current_time,
            &crate::lfdd::SlowRateConfig::default(),
        );
        if slow.severity > report.max_severity {
            report.max_severity = slow.severity;
        }
        if slow.severity != Severity::None {
            report.threat_count += 1;
        }
        report.slow_rate = Some(slow);
    }
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::taint::apply_provenance;
    use crate::types::Provenance;

    struct DummyTerminalScanner;
    impl crate::terminal::TerminalSequenceScanner for DummyTerminalScanner {
        fn name(&self) -> &str {
            "dummy"
        }
        fn scan(&self, bytes: &[u8]) -> Result<Vec<crate::terminal::TerminalSequence>, String> {
            let start = bytes.iter().position(|&b| b == b'X').unwrap_or(0);
            Ok(vec![crate::terminal::TerminalSequence {
                byte_range: crate::types::ByteRange::new(start, start + 1),
                kind: crate::terminal::TerminalSequenceKind::Osc {
                    command: "clipboard_contents".to_string(),
                },
                detail: "test".to_string(),
            }])
        }
    }

    #[test]
    fn terminal_findings_remap_map_offsets_to_source_bytes() {
        let raw = "\u{200B}\u{200B}X";
        let mut policy = Policy::default();
        policy.scan.terminal_escapes.enabled = true;
        let graphemes = crate::intake::intake_text_segment(raw, 0, &policy).unwrap();
        let mut tainted = apply_provenance(graphemes, Provenance::User);
        let report =
            run_scan_with_engines(&policy, &mut tainted, None, Some(&DummyTerminalScanner));
        let term = report
            .findings
            .iter()
            .find(|f| {
                f.detectors
                    .contains(&crate::types::DetectorId::TerminalEscape)
            })
            .expect("terminal finding");
        assert_eq!(term.byte_range, crate::types::ByteRange::new(6, 7));
        assert!(
            term.evidence.contains("at bytes 6..7"),
            "evidence must reflect remapped source range: {}",
            term.evidence
        );
    }

    #[test]
    fn terminal_max_sequences_zero_preserves_severity_and_verdict() {
        let mut policy = Policy::default();
        policy.scan.terminal_escapes.enabled = true;
        policy.scan.terminal_escapes.max_sequences = 0;
        let graphemes = crate::intake::intake_text_segment("X", 0, &policy).unwrap();
        let mut tainted = apply_provenance(graphemes, Provenance::User);
        let report =
            run_scan_with_engines(&policy, &mut tainted, None, Some(&DummyTerminalScanner));
        assert!(report.max_severity >= Severity::High);
        assert!(
            report
                .terminal
                .as_ref()
                .is_some_and(|t| t.truncated && t.max_severity >= Severity::High)
        );
        let out = crate::Sigil::new(crate::Vocab::tiktoken("cl100k_base"), policy)
            .expect("sigil")
            .with_terminal_scanner(std::sync::Arc::new(DummyTerminalScanner))
            .scan_text("X")
            .expect("scan");
        assert_ne!(out.assessment.verdict, crate::types::Verdict::Allow);
    }
}
