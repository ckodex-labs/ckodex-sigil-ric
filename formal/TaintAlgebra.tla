---- MODULE TaintAlgebra ----
EXTENDS Naturals, Sequences

Severities == {"None", "Low", "Medium", "High", "Critical"}

Rank(s) ==
  CASE s = "Critical" -> 4
    [] s = "High" -> 3
    [] s = "Medium" -> 2
    [] s = "Low" -> 1
    [] OTHER -> 0

TaintJoin(a, b) ==
  IF a = "Critical" \/ b = "Critical" THEN "Critical"
  ELSE IF a = "High" \/ b = "High" THEN "High"
  ELSE IF a = "Medium" \/ b = "Medium" THEN "Medium"
  ELSE IF a = "Low" \/ b = "Low" THEN "Low"
  ELSE "None"

AntiDilutionTheorem ==
  \A a, b \in Severities : Rank(TaintJoin(a, b)) >= Rank(a) /\ Rank(TaintJoin(a, b)) >= Rank(b)

MergeTaintPropagation ==
  \A a, b \in Severities : TaintJoin(a, b) = TaintJoin(b, a) /\ TaintJoin(a, a) = a

CrossBoundaryMergeSuppression ==
  \A a, b, c \in Severities : TaintJoin(TaintJoin(a, b), c) = TaintJoin(a, TaintJoin(b, c))

CrossModalTaintPropagation ==
  \A text_t, media_t \in Severities :
    (media_t = "Critical") => (TaintJoin(text_t, media_t) = "Critical")

ProvenanceDowngradeProhibition ==
  \A base, derived \in Severities :
    derived = TaintJoin(base, derived) => Rank(derived) >= Rank(base)

====
