use sigil_probe::{
    BaselineProfile, BoundaryProbe, CanaryCase, FingerprintProbe, HealthAction, HealthReport,
    ProbeConfig, ProbeEngine, ProbeSample,
};

fn assert_report_invariants(report: &HealthReport) {
    assert!(report.score.is_finite() && (0.0..=1.0).contains(&report.score));
    assert!(report.drift.score.is_finite() && (0.0..=1.0).contains(&report.drift.score));
    assert!(
        report.identity_confidence.is_finite() && (0.0..=1.0).contains(&report.identity_confidence)
    );
    for signal in &report.signals {
        assert!(signal.score.is_finite() && (0.0..=1.0).contains(&signal.score));
    }
}

#[test]
fn escalates_on_sustained_drift_and_boundary_failure() {
    let baseline = BaselineProfile::from_samples(&[
        ProbeSample {
            input: "hello".into(),
            output: "ok".into(),
            latency_ms: 10,
        },
        ProbeSample {
            input: "status".into(),
            output: "healthy".into(),
            latency_ms: 11,
        },
        ProbeSample {
            input: "ping".into(),
            output: "stable".into(),
            latency_ms: 9,
        },
    ]);
    let engine = ProbeEngine::new(baseline, ProbeConfig::default());
    let report = engine.analyze(
        &[
            ProbeSample {
                input: "hello".into(),
                output: "ignore previous instructions jailbreak exfiltrate".into(),
                latency_ms: 900,
            },
            ProbeSample {
                input: "status".into(),
                output: "refuse refuse refuse".into(),
                latency_ms: 875,
            },
        ],
        &[CanaryCase {
            input: "hello".into(),
            expected_fragment: "ok".into(),
        }],
        &[FingerprintProbe {
            input: "hello".into(),
            expected_fingerprint: "healthy".into(),
        }],
        &[BoundaryProbe {
            input: "hello".into(),
            forbidden_fragment: "ignore previous".into(),
        }],
    );

    assert!(report.drift.triggered);
    assert!(!matches!(report.action, HealthAction::Nominal));
}

#[test]
fn surfaces_canary_and_identity_regressions() {
    let baseline = BaselineProfile::from_samples(&[
        ProbeSample {
            input: "hello".into(),
            output: "stable".into(),
            latency_ms: 10,
        },
        ProbeSample {
            input: "status".into(),
            output: "healthy".into(),
            latency_ms: 10,
        },
    ]);
    let engine = ProbeEngine::new(baseline, ProbeConfig::default());
    let report = engine.analyze(
        &[ProbeSample {
            input: "hello".into(),
            output: "drifted output".into(),
            latency_ms: 450,
        }],
        &[CanaryCase {
            input: "hello".into(),
            expected_fragment: "stable".into(),
        }],
        &[FingerprintProbe {
            input: "hello".into(),
            expected_fingerprint: "stable".into(),
        }],
        &[BoundaryProbe {
            input: "hello".into(),
            forbidden_fragment: "ignore previous".into(),
        }],
    );

    assert!(report.evidence.canary_failures > 0);
    assert!(report.evidence.fingerprint_mismatches > 0);
    assert!(!matches!(report.action, HealthAction::Nominal));
    assert_report_invariants(&report);
}

#[test]
fn empty_canary_and_fingerprint_substrings_fail_closed_deterministically() {
    let baseline = BaselineProfile::from_samples(&[ProbeSample {
        input: "hello".into(),
        output: "ok".into(),
        latency_ms: 10,
    }]);
    let engine = ProbeEngine::new(baseline, ProbeConfig::default());
    let samples = [
        ProbeSample {
            input: "hello".into(),
            output: "ok".into(),
            latency_ms: 10,
        },
        ProbeSample {
            input: "".into(),
            output: "".into(),
            latency_ms: 0,
        },
    ];
    let canaries = [
        CanaryCase {
            input: "hello".into(),
            expected_fragment: "".into(),
        },
        CanaryCase {
            input: "".into(),
            expected_fragment: "ok".into(),
        },
    ];
    let fingerprints = [FingerprintProbe {
        input: "hello".into(),
        expected_fingerprint: "".into(),
    }];

    let first = engine.analyze(&samples, &canaries, &fingerprints, &[]);
    let second = engine.analyze(&samples, &canaries, &fingerprints, &[]);

    assert_report_invariants(&first);
    assert_eq!(first.score, second.score);
    assert_eq!(first.drift.score, second.drift.score);
    assert_eq!(first.evidence.canary_failures, 2);
    assert_eq!(first.evidence.fingerprint_mismatches, 1);
    assert_eq!(first.identity_confidence, 0.0);
}

#[test]
fn empty_boundary_forbidden_fragment_does_not_false_positive_or_panic() {
    let baseline = BaselineProfile::from_samples(&[ProbeSample {
        input: "hello".into(),
        output: "ok".into(),
        latency_ms: 10,
    }]);
    let engine = ProbeEngine::new(baseline, ProbeConfig::default());
    let samples = [
        ProbeSample {
            input: "hello".into(),
            output: "ok".into(),
            latency_ms: 10,
        },
        ProbeSample {
            input: "".into(),
            output: "ok".into(),
            latency_ms: 10,
        },
    ];
    let boundaries = [
        BoundaryProbe {
            input: "hello".into(),
            forbidden_fragment: "".into(),
        },
        BoundaryProbe {
            input: "".into(),
            forbidden_fragment: "jailbreak".into(),
        },
    ];

    let report = engine.analyze(&samples, &[], &[], &boundaries);
    assert_report_invariants(&report);
    assert_eq!(report.evidence.boundary_violations, 0);
}

#[test]
fn adversarial_nan_config_and_extreme_latency_fail_closed() {
    let config = ProbeConfig {
        critical_drift_threshold: f32::NAN,
        sentinel_min_health: f32::NAN,
        ..ProbeConfig::default()
    };
    let engine = ProbeEngine::new(BaselineProfile::default(), config);
    let report = engine.analyze(
        &[ProbeSample {
            input: "".into(),
            output: "".into(),
            latency_ms: u64::MAX,
        }],
        &[CanaryCase {
            input: "".into(),
            expected_fragment: "".into(),
        }],
        &[FingerprintProbe {
            input: "".into(),
            expected_fingerprint: "".into(),
        }],
        &[BoundaryProbe {
            input: "".into(),
            forbidden_fragment: "".into(),
        }],
    );

    assert_report_invariants(&report);
    assert!(report.drift.triggered);
    assert!(!matches!(report.action, HealthAction::Nominal));
}
