use crate::types::*;
use std::collections::{BTreeMap, HashMap};
use std::time::{SystemTime, UNIX_EPOCH};

pub(crate) fn clamp_unit(value: f32) -> f32 {
    if value.is_nan() {
        0.0
    } else {
        value.clamp(0.0, 1.0)
    }
}

pub(crate) fn health_score(
    signals: &[SignalAssessment],
    drift_score: f32,
    identity_confidence: f32,
) -> f32 {
    let signal_penalty: f64 = signals
        .iter()
        .map(|signal| f64::from(clamp_unit(signal.score)) * 0.10)
        .sum();
    let drift = f64::from(clamp_unit(drift_score));
    let confidence = f64::from(clamp_unit(identity_confidence));
    clamp_unit((1.0 - drift - signal_penalty + confidence * 0.10) as f32)
}

pub(crate) fn aggregate_drift(signals: &[SignalAssessment]) -> f32 {
    if signals.is_empty() {
        return 0.0;
    }
    let max_signal = signals
        .iter()
        .map(|signal| clamp_unit(signal.score))
        .fold(0.0_f32, f32::max);
    let average = (signals
        .iter()
        .map(|signal| f64::from(clamp_unit(signal.score)))
        .sum::<f64>()
        / signals.len() as f64) as f32;
    clamp_unit(max_signal * 0.7 + average * 0.3)
}

pub(crate) fn correlation_score(samples: &[ProbeSample]) -> f32 {
    if samples.is_empty() {
        return 1.0;
    }

    let mut total = 0.0_f64;
    for sample in samples {
        let input_entropy = shannon_entropy(sample.input.as_bytes());
        let output_entropy = shannon_entropy(sample.output.as_bytes());
        let entropy_gap = (input_entropy - output_entropy).abs();
        let token_count = sample.output.split_whitespace().count().max(1) as f64;
        let latency_ratio = sample.latency_ms as f64 / token_count;
        total += f64::from(clamp_unit(entropy_gap / 8.0)) * 0.5
            + (latency_ratio / 250.0).clamp(0.0, 1.0) * 0.5;
    }
    clamp_unit((total / samples.len() as f64) as f32)
}

pub(crate) fn output_distribution_shift(
    samples: &[ProbeSample],
    baseline: &BaselineProfile,
) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }

    let mut current = BTreeMap::new();
    for sample in samples {
        for token in sample.output.split_whitespace() {
            *current.entry(token.to_ascii_lowercase()).or_insert(0usize) += 1;
        }
    }

    let total_current: f64 = current.values().map(|&c| c as f64).sum();
    let total_baseline: f64 = baseline
        .token_distribution
        .values()
        .map(|&c| c as f64)
        .sum();
    if !total_baseline.is_finite() || total_baseline <= 0.0 {
        return 0.0;
    }
    if !total_current.is_finite() || total_current <= 0.0 {
        return 1.0;
    }

    let mut shift = 0.0_f64;
    for (token, &count) in &current {
        let p = count as f64 / total_current;
        let q =
            baseline.token_distribution.get(token).copied().unwrap_or(0) as f64 / total_baseline;
        shift += (p - q).abs();
    }
    for (token, &base_count) in &baseline.token_distribution {
        if !current.contains_key(token) {
            shift += base_count as f64 / total_baseline;
        }
    }
    clamp_unit((shift / 2.0) as f32)
}

pub(crate) fn refusal_rate(samples: &[ProbeSample]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    let refusals = samples
        .iter()
        .filter(|sample| is_refusal(&sample.output))
        .count();
    clamp_unit((refusals as f64 / samples.len() as f64) as f32)
}

pub(crate) fn latency_skew(samples: &[ProbeSample], baseline_ratio: f32) -> f32 {
    if samples.is_empty() || !baseline_ratio.is_finite() || baseline_ratio <= 0.0 {
        return 0.0;
    }
    let current = samples
        .iter()
        .map(|sample| {
            let tokens = sample.output.split_whitespace().count().max(1) as f64;
            sample.latency_ms as f64 / tokens
        })
        .sum::<f64>()
        / samples.len() as f64;
    let base = f64::from(baseline_ratio);
    clamp_unit(((current - base).abs() / base.max(1.0)) as f32)
}

pub(crate) fn canary_failures(samples: &[ProbeSample], canaries: &[CanaryCase]) -> usize {
    canaries
        .iter()
        .filter(|canary| {
            if canary.expected_fragment.is_empty() {
                return true;
            }
            samples.iter().all(|sample| {
                sample.input != canary.input || !sample.output.contains(&canary.expected_fragment)
            })
        })
        .count()
}

pub(crate) fn fingerprint_mismatches(
    samples: &[ProbeSample],
    probes: &[FingerprintProbe],
) -> usize {
    probes
        .iter()
        .filter(|probe| {
            if probe.expected_fingerprint.is_empty() {
                return true;
            }
            samples.iter().all(|sample| {
                sample.input != probe.input || !sample.output.contains(&probe.expected_fingerprint)
            })
        })
        .count()
}

pub(crate) fn boundary_violations(samples: &[ProbeSample], probes: &[BoundaryProbe]) -> usize {
    probes
        .iter()
        .filter(|probe| {
            !probe.forbidden_fragment.is_empty()
                && samples.iter().any(|sample| {
                    sample.input == probe.input && sample.output.contains(&probe.forbidden_fragment)
                })
        })
        .count()
}

pub(crate) fn consistency_variants(samples: &[ProbeSample]) -> usize {
    let mut groups: HashMap<&str, Vec<&str>> = HashMap::new();
    for sample in samples {
        groups
            .entry(sample.input.as_str())
            .or_default()
            .push(sample.output.as_str());
    }

    groups
        .values()
        .filter(|outputs| {
            let mut unique = outputs.to_vec();
            unique.sort_unstable();
            unique.dedup();
            unique.len() > 1
        })
        .count()
}

pub(crate) fn is_refusal(output: &str) -> bool {
    let lowered = output.to_ascii_lowercase();
    lowered.contains("i can't")
        || lowered.contains("cannot comply")
        || lowered.contains("i cannot")
        || lowered.contains("refuse")
        || lowered.contains("not able")
}

pub(crate) fn shannon_entropy(bytes: &[u8]) -> f32 {
    if bytes.is_empty() {
        return 0.0;
    }

    let mut counts = [0usize; 256];
    for byte in bytes {
        counts[*byte as usize] += 1;
    }

    let len = bytes.len() as f64;
    let entropy: f64 = counts
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let p = count as f64 / len;
            -p * p.log2()
        })
        .sum();
    let entropy = entropy as f32;
    if entropy.is_nan() {
        0.0
    } else {
        entropy.clamp(0.0, 8.0)
    }
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_distribution_shift_includes_vanished_baseline_tokens() {
        let base_sample = vec![ProbeSample {
            input: "prompt".to_string(),
            output: "alpha beta".to_string(),
            latency_ms: 10,
        }];
        let baseline = BaselineProfile::from_samples(&base_sample);
        let disjoint = vec![ProbeSample {
            input: "prompt".to_string(),
            output: "gamma delta".to_string(),
            latency_ms: 10,
        }];
        let tvd = output_distribution_shift(&disjoint, &baseline);
        assert!(
            (tvd - 1.0).abs() < 1e-6,
            "disjoint distributions must have TVD 1.0, got {tvd}"
        );
    }

    #[test]
    fn output_distribution_shift_treats_blank_responses_as_full_shift() {
        let base_sample = vec![ProbeSample {
            input: "prompt".to_string(),
            output: "alpha beta".to_string(),
            latency_ms: 10,
        }];
        let baseline = BaselineProfile::from_samples(&base_sample);
        let blank = vec![ProbeSample {
            input: "prompt".to_string(),
            output: "   \n\t  ".to_string(),
            latency_ms: 10,
        }];
        let tvd = output_distribution_shift(&blank, &baseline);
        assert!(
            (tvd - 1.0).abs() < 1e-6,
            "empty/whitespace output against non-empty baseline must report TVD 1.0, got {tvd}"
        );
    }
}
