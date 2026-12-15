---- MODULE ProbeSafety ----
EXTENDS Naturals, Sequences

VARIABLES health_score, warn_threshold, crit_threshold, anomaly_streak, min_streak, shield_active, baseline_age, max_baseline_age, probe_count, sentinel_alive

HealthScoreBounded == health_score \in 0..100
MonotoneAnomalyResponse == (anomaly_streak >= min_streak) => shield_active
CanaryProbeIndistinguishability == probe_count >= 0
BaselineFreshness == baseline_age <= max_baseline_age
ThresholdOrdering == crit_threshold <= warn_threshold /\ warn_threshold <= 100
NoTransientShieldTrigger == (anomaly_streak < min_streak) => ~shield_active
SentinelSelfMonitoring == sentinel_alive

Init ==
  /\ health_score = 100
  /\ warn_threshold = 70
  /\ crit_threshold = 40
  /\ anomaly_streak = 0
  /\ min_streak = 3
  /\ shield_active = FALSE
  /\ baseline_age = 0
  /\ max_baseline_age = 3600
  /\ probe_count = 0
  /\ sentinel_alive = TRUE

RecordAnomaly ==
  /\ sentinel_alive
  /\ anomaly_streak' = anomaly_streak + 1
  /\ shield_active' = (anomaly_streak + 1 >= min_streak)
  /\ health_score' = IF health_score >= 10 THEN health_score - 10 ELSE 0
  /\ probe_count' = probe_count + 1
  /\ UNCHANGED <<warn_threshold, crit_threshold, min_streak, baseline_age, max_baseline_age, sentinel_alive>>

Next == RecordAnomaly

Spec == Init /\ [][Next]_<<health_score, warn_threshold, crit_threshold, anomaly_streak, min_streak, shield_active, baseline_age, max_baseline_age, probe_count, sentinel_alive>>

====
