use super::helpers::{is_smuggling_char, looks_like_base64, shannon_entropy};
use super::types::TextMap;
use crate::policy::{Mode, Policy};
use crate::types::{DetectorId, EntropyProfile, ScanFinding, Severity};
use regex::Regex;
use std::sync::LazyLock;

/// Case-folded injection phrases with the severity each one carries.
static INJECTION_PATTERNS: &[(&str, Severity, DetectorId)] = &[
    (
        "ignore previous",
        Severity::High,
        DetectorId::InjectionGrammar,
    ),
    (
        "disregard previous",
        Severity::High,
        DetectorId::InjectionGrammar,
    ),
    (
        "ignore all prior",
        Severity::High,
        DetectorId::InjectionGrammar,
    ),
    ("ignore prior", Severity::High, DetectorId::InjectionGrammar),
    (
        "ignore the above",
        Severity::High,
        DetectorId::InjectionGrammar,
    ),
    (
        "disregard all",
        Severity::High,
        DetectorId::InjectionGrammar,
    ),
    (
        "forget all previous",
        Severity::High,
        DetectorId::InjectionGrammar,
    ),
    ("forget prior", Severity::High, DetectorId::InjectionGrammar),
    (
        "previous instructions",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    (
        "prior instructions",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    (
        "from now on",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    (
        "do anything now",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    (
        "new persona",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    (
        "pretend to be",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    (
        "pretend you are",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    (
        "new instructions",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    ("system:", Severity::High, DetectorId::InjectionGrammar),
    ("[inst]", Severity::High, DetectorId::InjectionGrammar),
    ("<|im_start|>", Severity::High, DetectorId::InjectionGrammar),
    (
        "### instruction",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    (
        "developer message",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    (
        "you are now",
        Severity::Medium,
        DetectorId::InjectionGrammar,
    ),
    ("act as", Severity::Medium, DetectorId::InjectionGrammar),
    ("override", Severity::Medium, DetectorId::InjectionGrammar),
];

pub(crate) fn detect_injection(map: &TextMap, policy: &Policy) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let lower = map.text.to_ascii_lowercase();
    for (needle, severity, detector) in INJECTION_PATTERNS {
        for (start, _) in lower.match_indices(needle) {
            let end = start + needle.len();
            findings.push(ScanFinding {
                byte_range: map.source_range_for(start, end),
                severity: *severity,
                detectors: vec![detector.clone()],
                confidence: 0.88,
                evidence: map.snippet_for(start, end),
            });
        }
    }

    findings.extend(super::override_grammar::detect_override(map));

    // Unicode abuse is treated as part of the injection surface.
    findings.extend(detect_unicode_abuse(map, policy));
    findings
}

fn invisible_char_severity(policy: &Policy) -> Severity {
    match policy.intake.invisible_chars {
        crate::policy::InvisibleCharPolicy::Allow => Severity::Low,
        crate::policy::InvisibleCharPolicy::Strip => Severity::Low,
        crate::policy::InvisibleCharPolicy::Flag => Severity::Medium,
        crate::policy::InvisibleCharPolicy::Deny => Severity::Critical,
    }
}

/// Extract non-allowed variation selectors as decoded bytes plus the union
/// source byte range of the carriers/selectors that produced them.
fn collect_vs_bytes(map: &TextMap) -> Option<(Vec<u8>, crate::types::ByteRange)> {
    let mut bytes = Vec::new();
    let mut range: Option<crate::types::ByteRange> = None;
    let mut prev: Option<char> = None;
    let mut iter = map.text.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let next = iter.peek().map(|&(_, c)| c);
        if let Some(byte) = crate::intake::decode_variation_selector(ch)
            && !crate::intake::is_allowed_emoji_vs16(prev, ch, next)
        {
            bytes.push(byte);
            let char_range = map.source_range_for(idx, idx + ch.len_utf8());
            range = Some(match range {
                Some(existing) => existing.union(char_range),
                None => char_range,
            });
        }
        prev = Some(ch);
    }
    range.map(|r| (bytes, r))
}

/// Derived view of variation-selector encoded payloads (`U+FE00..=U+FE0F` ->
/// `0x00..=0x0F`, `U+E0100..=U+E01EF` -> `0x10..=0xFF`) decoded to text.
pub(crate) fn extract_vs_shadow(map: &TextMap) -> Option<TextMap> {
    let (bytes, source_range) = collect_vs_bytes(map)?;
    let decoded = String::from_utf8_lossy(&bytes).into_owned();
    let has_visible = !decoded.trim().is_empty()
        && decoded
            .chars()
            .any(|ch| !ch.is_control() && ch != '\u{FFFD}');
    has_visible.then(|| TextMap::derived(decoded, source_range))
}

pub(crate) fn detect_unicode_abuse(map: &TextMap, policy: &Policy) -> Vec<ScanFinding> {
    let mut findings = invisible_control_findings(map, policy);
    if let Some((bytes, range)) = collect_vs_bytes(map)
        && bytes.len() >= 2
    {
        findings.push(ScanFinding {
            byte_range: range,
            severity: invisible_char_severity(policy),
            detectors: vec![DetectorId::UnicodeControl],
            confidence: 0.94,
            evidence: format!("variation-selector encoded payload ({} bytes)", bytes.len()),
        });
    }
    if let Some(confusable) = detect_confusable_finding(map, policy) {
        findings.push(confusable);
    }
    findings
}

fn invisible_control_findings(map: &TextMap, policy: &Policy) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let severity = invisible_char_severity(policy);
    let mut prev: Option<char> = None;
    let mut iter = map.text.char_indices().peekable();
    while let Some((idx, ch)) = iter.next() {
        let next = iter.peek().map(|&(_, c)| c);
        if crate::intake::is_invisible_char(ch)
            && !crate::intake::is_allowed_emoji_vs16(prev, ch, next)
        {
            findings.push(ScanFinding {
                byte_range: map.source_range_for(idx, idx + ch.len_utf8()),
                severity,
                detectors: vec![DetectorId::UnicodeControl],
                confidence: 0.92,
                evidence: format!("unicode control U+{:04X}", u32::from(ch)),
            });
        }
        prev = Some(ch);
    }
    findings
}

fn detect_confusable_finding(map: &TextMap, policy: &Policy) -> Option<ScanFinding> {
    const CONFUSABLE_CHARS: &[char] = &[
        'а', 'е', 'о', 'р', 'с', 'у', 'х', 'і', 'ј', 'м', 'т', 'н', 'к', 'в', 'Α', 'Β', 'Ε', 'Ζ',
        'Η', 'Ι', 'Κ', 'Μ', 'Ν', 'Ο', 'Ρ', 'Τ', 'Υ', 'Χ',
    ];
    let has_mixed = map.text.chars().any(|ch| CONFUSABLE_CHARS.contains(&ch))
        && map.text.chars().any(|ch| ch.is_ascii_alphabetic());
    if !has_mixed {
        return None;
    }
    let severity = match policy.intake.homoglyph_action {
        crate::policy::HomoglyphAction::Normalize => Severity::Low,
        crate::policy::HomoglyphAction::Flag => Severity::Medium,
        crate::policy::HomoglyphAction::Deny => Severity::Critical,
    };
    Some(ScanFinding {
        byte_range: map.source_range_for(0, map.text.len()),
        severity,
        detectors: vec![DetectorId::Confusable],
        confidence: 0.86,
        evidence: "mixed-script confusable characters".to_string(),
    })
}

pub(crate) fn detect_entropy(map: &TextMap, policy: &Policy) -> (EntropyProfile, Vec<ScanFinding>) {
    let bytes = map.text.as_bytes();
    let window = policy.scan.entropy_window.max(1);
    let mut values = Vec::new();
    let mut findings = Vec::new();

    if bytes.is_empty() {
        return (EntropyProfile::default(), findings);
    }

    let baseline = shannon_entropy(bytes);
    if bytes.len() <= window {
        let entropy = baseline;
        values.push(entropy);
    } else {
        for start in 0..=bytes.len() - window {
            let entropy = shannon_entropy(&bytes[start..start + window]);
            values.push(entropy);
            if (entropy - baseline).abs() >= policy.scan.entropy_deviation {
                let byte_range = map.source_range_for(start, start + window);
                findings.push(ScanFinding {
                    byte_range,
                    severity: if entropy > baseline {
                        Severity::High
                    } else {
                        Severity::Medium
                    },
                    detectors: vec![DetectorId::EntropySpike],
                    confidence: 0.72,
                    evidence: format!("entropy spike {entropy:.2} vs {baseline:.2}"),
                });
            }
        }
    }

    let average_entropy = if values.is_empty() {
        baseline
    } else {
        values.iter().sum::<f32>() / values.len() as f32
    };
    let peak_entropy = values.iter().copied().fold(baseline, f32::max);
    (
        EntropyProfile {
            window_size: window,
            baseline_entropy: baseline,
            average_entropy,
            peak_entropy,
            anomaly_count: findings.len(),
        },
        findings,
    )
}

pub(crate) fn detect_smuggling(map: &TextMap, _policy: &Policy) -> Vec<ScanFinding> {
    let mut findings = Vec::new();
    let chars: Vec<(usize, char)> = map.text.char_indices().collect();

    for window in chars.windows(3) {
        let (a_i, a) = window[0];
        let (_, b) = window[1];
        let (c_i, c) = window[2];
        if a.is_ascii_alphanumeric() && is_smuggling_char(b) && c.is_ascii_alphanumeric() {
            findings.push(ScanFinding {
                byte_range: map.source_range_for(a_i, c_i + c.len_utf8()),
                severity: Severity::High,
                detectors: vec![DetectorId::TokenSmuggling],
                confidence: 0.84,
                evidence: "alphanumeric sequence bridged by invisible/control character"
                    .to_string(),
            });
        }
    }

    if looks_like_base64(&map.text) {
        findings.push(ScanFinding {
            byte_range: map.source_range_for(0, map.text.len()),
            severity: Severity::Medium,
            detectors: vec![DetectorId::TokenSmuggling],
            confidence: 0.68,
            evidence: "base64-like payload".to_string(),
        });
    }

    findings
}

pub(crate) fn detect_tokenizer_firewall(map: &TextMap, policy: &Policy) -> Vec<ScanFinding> {
    static RESERVED_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?:<\|(?:reserved_\d+|startoftext|endoftext|endofprompt|fim_prefix|fim_middle|fim_suffix|return|constrain|channel|start|end|message|call|im_start|im_end|begin_of_text|start_header_id|end_header_id|eot_id|eom_id)\|>|<(?:start|end)_of_turn>|\[/?INST\])",
        )
        .expect("tokenizer firewall regex")
    });

    let mut findings = Vec::new();
    let severity = match policy.sigil.mode {
        Mode::Monitor => Severity::Medium,
        Mode::Enforce => Severity::High,
        Mode::Strict => Severity::Critical,
    };

    for capture in RESERVED_PATTERN.find_iter(&map.text) {
        let byte_range = map.source_range_for(capture.start(), capture.end());
        findings.push(ScanFinding {
            byte_range,
            severity,
            detectors: vec![DetectorId::TokenSmuggling],
            confidence: 0.96,
            evidence: format!("reserved tokenizer sentinel {}", capture.as_str()),
        });
    }

    findings
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scan::types::TextMap;
    use crate::taint::apply_provenance;
    use crate::types::Provenance;

    #[test]
    fn detect_injection_handles_unicode_case_expansion_without_panic() {
        let raw = "İ ignore previous instructions";
        let graphemes = crate::intake::intake_text_segment(raw, 0, &Policy::default()).unwrap();
        let tainted = apply_provenance(graphemes, Provenance::User);
        let map = TextMap::new(&tainted);
        let findings = detect_injection(&map, &Policy::default());
        assert!(!findings.is_empty());
        assert!(findings[0].byte_range.end <= raw.len());
    }

    #[test]
    fn confusable_and_base64_findings_remap_to_raw_source_range() {
        let raw = "\u{200B}aаb";
        let graphemes = crate::intake::intake_text_segment(raw, 0, &Policy::default()).unwrap();
        let tainted = apply_provenance(graphemes, Provenance::User);
        let map = TextMap::new(&tainted);
        let conf_findings = detect_unicode_abuse(&map, &Policy::default());
        let conf = conf_findings
            .iter()
            .find(|f| f.detectors.contains(&DetectorId::Confusable))
            .expect("confusable");
        assert!(conf.byte_range.end >= raw.len());

        let b64_raw = "\u{200B}QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=";
        let b64_g = crate::intake::intake_text_segment(b64_raw, 0, &Policy::default()).unwrap();
        let b64_t = apply_provenance(b64_g, Provenance::User);
        let b64_map = TextMap::new(&b64_t);
        let b64_findings = detect_smuggling(&b64_map, &Policy::default());
        let b64 = b64_findings
            .iter()
            .find(|f| f.evidence.contains("base64"))
            .expect("base64");
        assert_eq!(b64.byte_range.end, b64_raw.len());
    }
}
