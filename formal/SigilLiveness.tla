---- MODULE SigilLiveness ----
EXTENDS Naturals, Sequences

VARIABLES stage, verdict_emitted, threatened, evidence_persisted, probe_failures, probe_healthy, drift_detected, shield_triggered, mcp_pending, mcp_flushed

vars == <<stage, verdict_emitted, threatened, evidence_persisted, probe_failures, probe_healthy, drift_detected, shield_triggered, mcp_pending, mcp_flushed>>

PipelineCompletion == <>(stage = "Complete")
VerdictEmission == [](stage = "Emit" => <>(verdict_emitted))
EvidenceOnThreat == [](threatened => <>(evidence_persisted))
ProbeHealthConvergence == []((~probe_healthy /\ probe_failures = 0) => <>(probe_healthy))
ShieldTriggerOnDrift == [](drift_detected => <>(shield_triggered))
McpEvidencePersistence == [](mcp_pending => <>(mcp_flushed))

Init ==
  /\ stage = "Init"
  /\ verdict_emitted = FALSE
  /\ threatened = FALSE
  /\ evidence_persisted = FALSE
  /\ probe_failures = 0
  /\ probe_healthy = TRUE
  /\ drift_detected = FALSE
  /\ shield_triggered = FALSE
  /\ mcp_pending = FALSE
  /\ mcp_flushed = FALSE

Advance ==
  /\ stage /= "Complete"
  /\ stage' = IF stage = "Init" THEN "Emit" ELSE "Complete"
  /\ verdict_emitted' = (stage' \in {"Emit", "Complete"})
  /\ evidence_persisted' = threatened \/ evidence_persisted
  /\ shield_triggered' = drift_detected \/ shield_triggered
  /\ mcp_flushed' = mcp_pending \/ mcp_flushed
  /\ probe_healthy' = IF probe_failures = 0 THEN TRUE ELSE probe_healthy
  /\ UNCHANGED <<threatened, probe_failures, drift_detected, mcp_pending>>

Spec == Init /\ [][Advance]_vars /\ WF_vars(Advance)

====
