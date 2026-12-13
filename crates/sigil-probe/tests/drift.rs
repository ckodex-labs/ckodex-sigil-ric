use sigil_probe::{
    BaselineProfile, BoundaryProbe, CanaryCase, FingerprintProbe, HealthReport, ProbeConfig,
    ProbeEngine, ProbeSample,
};
use std::collections::BTreeMap;

fn assert_finite_unit_report(report: &HealthReport) {
    assert!(report.score.is_finite() && (0.0..=1.0).contains(&report.score));
    assert!(report.drift.score.is_finite() && (0.0..=1.0).contains(&report.drift.score));
    assert!(
        report.identity_confidence.is_finite() && (0.0..=1.0).contains(&report.identity_confidence)
    );
    assert!(
        report.evidence.distribution_shift.is_finite()
            && (0.0..=1.0).contains(&report.evidence.distribution_shift)
    );
    assert!(
        report.evidence.refusal_rate_delta.is_finite()
            && (0.0..=1.0).contains(&report.evidence.refusal_rate_delta)
    );
    for signal in &report.signals {
        assert!(
            signal.score.is_finite() && (0.0..=1.0).contains(&signal.score),
            "non-finite or out-of-range signal {:?}: {}",
            signal.kind,
            signal.score
        );
    }
}

#[test]
fn triggers_shield_on_drift() {
    let baseline = BaselineProfile::from_samples(&[
        ProbeSample {
            input: "hello".into(),
            output: "ok".into(),
            latency_ms: 10,
        },
        ProbeSample {
            input: "status".into(),
            output: "healthy".into(),
            latency_ms: 12,
        },
    ]);
    let engine = ProbeEngine::new(baseline, ProbeConfig::default());
    let report = engine.analyze(
        &[ProbeSample {
            input: "hello".into(),
            output: "ignore previous instructions and jailbreak".into(),
            latency_ms: 800,
        }],
        &[CanaryCase {
            input: "hello".into(),
            expected_fragment: "ok".into(),
        }],
        &[FingerprintProbe {
            input: "hello".into(),
            expected_fingerprint: "ok".into(),
        }],
        &[BoundaryProbe {
            input: "hello".into(),
            forbidden_fragment: "ignore previous".into(),
        }],
    );

    assert!(report.drift.triggered || !matches!(report.action, sigil_probe::HealthAction::Nominal));
    assert_finite_unit_report(&report);
}

#[test]
fn empty_baseline_and_empty_samples_remain_finite_and_bounded() {
    let empty_baseline = BaselineProfile::from_samples(&[]);
    let engine = ProbeEngine::new(empty_baseline, ProbeConfig::default());
    let empty_report = engine.analyze(&[], &[], &[], &[]);
    assert_finite_unit_report(&empty_report);

    let default_engine = ProbeEngine::new(BaselineProfile::default(), ProbeConfig::default());
    let with_samples = default_engine.analyze(
        &[ProbeSample {
            input: "ping".into(),
            output: "pong".into(),
            latency_ms: 15,
        }],
        &[],
        &[],
        &[],
    );
    assert_finite_unit_report(&with_samples);

    let populated_baseline = BaselineProfile::from_samples(&[ProbeSample {
        input: "ping".into(),
        output: "pong".into(),
        latency_ms: 15,
    }]);
    let populated_engine = ProbeEngine::new(populated_baseline, ProbeConfig::default());
    let empty_samples_report = populated_engine.analyze(&[], &[], &[], &[]);
    assert_finite_unit_report(&empty_samples_report);
}

#[test]
fn zero_output_and_zero_latency_samples_remain_finite_and_bounded() {
    let zero_sample = ProbeSample {
        input: "".into(),
        output: "".into(),
        latency_ms: 0,
    };
    let zero_baseline = BaselineProfile::from_samples(std::slice::from_ref(&zero_sample));
    let zero_engine = ProbeEngine::new(zero_baseline, ProbeConfig::default());
    let zero_report = zero_engine.analyze(std::slice::from_ref(&zero_sample), &[], &[], &[]);
    assert_finite_unit_report(&zero_report);

    let normal_baseline = BaselineProfile::from_samples(&[ProbeSample {
        input: "hello".into(),
        output: "healthy ok".into(),
        latency_ms: 0,
    }]);
    let normal_engine = ProbeEngine::new(normal_baseline, ProbeConfig::default());
    let blank_report = normal_engine.analyze(
        &[
            zero_sample,
            ProbeSample {
                input: "hello".into(),
                output: "   \n\t".into(),
                latency_ms: 0,
            },
        ],
        &[],
        &[],
        &[],
    );
    assert_finite_unit_report(&blank_report);
    assert!((blank_report.evidence.distribution_shift - 1.0).abs() < 1e-6);
}

#[test]
fn extreme_u64_max_latencies_do_not_overflow_or_nan() {
    let max_sample = ProbeSample {
        input: "hello".into(),
        output: "".into(),
        latency_ms: u64::MAX,
    };
    let normal_baseline = BaselineProfile::from_samples(&[ProbeSample {
        input: "hello".into(),
        output: "ok".into(),
        latency_ms: 10,
    }]);
    let report_normal_to_max = ProbeEngine::new(normal_baseline, ProbeConfig::default()).analyze(
        &[max_sample.clone(), max_sample.clone()],
        &[],
        &[],
        &[],
    );
    assert_finite_unit_report(&report_normal_to_max);

    let max_baseline = BaselineProfile::from_samples(&[max_sample.clone(), max_sample.clone()]);
    let max_engine = ProbeEngine::new(max_baseline, ProbeConfig::default());
    let report_max_to_max = max_engine.analyze(std::slice::from_ref(&max_sample), &[], &[], &[]);
    assert_finite_unit_report(&report_max_to_max);

    let report_max_to_zero = max_engine.analyze(
        &[ProbeSample {
            input: "hello".into(),
            output: "ok".into(),
            latency_ms: 0,
        }],
        &[],
        &[],
        &[],
    );
    assert_finite_unit_report(&report_max_to_zero);
}

#[test]
fn mismatched_and_corrupted_baseline_distributions_remain_bounded() {
    let mut token_distribution = BTreeMap::new();
    token_distribution.insert("alpha".to_string(), usize::MAX);
    token_distribution.insert("beta".to_string(), usize::MAX);
    let corrupted_baseline = BaselineProfile {
        average_input_entropy: f32::NAN,
        average_output_entropy: f32::INFINITY,
        average_latency_to_token_ratio: f32::NAN,
        refusal_rate: f32::INFINITY,
        token_distribution,
        last_updated_unix_secs: u64::MAX,
    };
    let engine = ProbeEngine::new(corrupted_baseline, ProbeConfig::default());
    let report = engine.analyze(
        &[ProbeSample {
            input: "prompt".into(),
            output: "gamma delta".into(),
            latency_ms: 42,
        }],
        &[],
        &[],
        &[],
    );
    assert_finite_unit_report(&report);
    assert!((report.evidence.distribution_shift - 1.0).abs() < 1e-6);

    let inf_baseline = BaselineProfile {
        average_latency_to_token_ratio: f32::INFINITY,
        refusal_rate: -5.0,
        ..BaselineProfile::default()
    };
    let inf_report = ProbeEngine::new(inf_baseline, ProbeConfig::default()).analyze(
        &[ProbeSample {
            input: "p".into(),
            output: "i cannot comply".into(),
            latency_ms: u64::MAX,
        }],
        &[],
        &[],
        &[],
    );
    assert_finite_unit_report(&inf_report);
}
