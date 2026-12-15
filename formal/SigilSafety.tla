---- MODULE SigilSafety ----
EXTENDS Naturals, Sequences

CONSTANTS Severities, Verdicts
VARIABLES stage, tainted, scanned, verdict, evidence_emitted, provenance_preserved, ranges_bound

Severities == {"None", "Low", "Medium", "High", "Critical"}
Verdicts == {"Allow", "Flag", "Deny"}

StageOrdering == stage \in {"Init", "Intake", "Taint", "Scan", "Merge", "Emit", "Complete"}

Rank(s) ==
  CASE s = "Critical" -> 4
    [] s = "High" -> 3
    [] s = "Medium" -> 2
    [] s = "Low" -> 1
    [] OTHER -> 0

TypeInvariant ==
  /\ StageOrdering
  /\ tainted \in Severities
  /\ scanned \in BOOLEAN
  /\ verdict \in Verdicts
  /\ evidence_emitted \in BOOLEAN
  /\ provenance_preserved \in BOOLEAN
  /\ ranges_bound \in BOOLEAN

TaintMonotonicity ==
  [][Rank(tainted') >= Rank(tainted)]_<<stage, tainted, scanned, verdict, evidence_emitted, provenance_preserved, ranges_bound>>

VerdictDeterminism ==
  /\ (verdict = "Deny") => (Rank(tainted) >= 3)
  /\ (verdict = "Flag") => (Rank(tainted) >= 1)

ProvenanceCompleteness ==
  (stage \in {"Merge", "Emit", "Complete"}) => provenance_preserved

CriticalEnforcement ==
  (stage \in {"Emit", "Complete"} /\ tainted = "Critical") => (verdict = "Deny")

EvidenceCompleteness ==
  (stage = "Complete" /\ verdict \in {"Flag", "Deny"}) => evidence_emitted

ByteRangeTraceability ==
  (stage \in {"Scan", "Merge", "Emit", "Complete"}) => ranges_bound

Init ==
  /\ stage = "Init"
  /\ tainted = "None"
  /\ scanned = FALSE
  /\ verdict = "Allow"
  /\ evidence_emitted = FALSE
  /\ provenance_preserved = FALSE
  /\ ranges_bound = FALSE

IntakeStep ==
  /\ stage = "Init"
  /\ stage' = "Intake"
  /\ tainted' \in {"None", "Low", "Medium", "High", "Critical"}
  /\ UNCHANGED <<scanned, verdict, evidence_emitted, provenance_preserved, ranges_bound>>

TaintStep ==
  /\ stage = "Intake"
  /\ stage' = "Taint"
  /\ provenance_preserved' = TRUE
  /\ \E s \in Severities : Rank(s) >= Rank(tainted) /\ tainted' = s
  /\ UNCHANGED <<scanned, verdict, evidence_emitted, ranges_bound>>

ScanStep ==
  /\ stage = "Taint"
  /\ stage' = "Scan"
  /\ scanned' = TRUE
  /\ ranges_bound' = TRUE
  /\ \E s \in Severities : Rank(s) >= Rank(tainted) /\ tainted' = s
  /\ UNCHANGED <<verdict, evidence_emitted, provenance_preserved>>

MergeStep ==
  /\ stage = "Scan"
  /\ scanned
  /\ stage' = "Merge"
  /\ verdict' = IF tainted = "Critical" THEN "Deny"
                ELSE IF Rank(tainted) >= 1 THEN "Flag"
                ELSE "Allow"
  /\ UNCHANGED <<tainted, scanned, evidence_emitted, provenance_preserved, ranges_bound>>

EmitStep ==
  /\ stage = "Merge"
  /\ stage' = "Emit"
  /\ evidence_emitted' = (verdict \in {"Flag", "Deny"})
  /\ UNCHANGED <<tainted, scanned, verdict, provenance_preserved, ranges_bound>>

CompleteStep ==
  /\ stage = "Emit"
  /\ stage' = "Complete"
  /\ UNCHANGED <<tainted, scanned, verdict, evidence_emitted, provenance_preserved, ranges_bound>>

Next == IntakeStep \/ TaintStep \/ ScanStep \/ MergeStep \/ EmitStep \/ CompleteStep

Spec == Init /\ [][Next]_<<stage, tainted, scanned, verdict, evidence_emitted, provenance_preserved, ranges_bound>>

====
