---- MODULE MutantCriticalBypass ----
EXTENDS SigilSafety

\* Adversarial mutant: Critical taint incorrectly produces Allow.
\* Intentionally violates CriticalEnforcement to verify the formal spec is non-vacuous.
CriticalBypassStep ==
  /\ stage = "Merge"
  /\ tainted = "Critical"
  /\ stage' = "Emit"
  /\ verdict' = "Allow"
  /\ UNCHANGED <<tainted, scanned, evidence_emitted, provenance_preserved, ranges_bound>>

MutantNext == Next \/ CriticalBypassStep

MutantSpec == Init /\ [][MutantNext]_<<stage, tainted, scanned, verdict, evidence_emitted, provenance_preserved, ranges_bound>>

====
