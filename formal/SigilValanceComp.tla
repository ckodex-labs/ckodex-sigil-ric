---- MODULE SigilValanceComp ----
EXTENDS Naturals, Sequences

VARIABLES sigil_verdict, sigil_taint, radical_trust, provenance_bound, chain_head_valid, sentinel_escalated, sealed

TaintToRadicalBridge == (sigil_taint = "Critical") => (radical_trust = "Untrusted")
ProvenanceAwareBinding == provenance_bound => (radical_trust \in {"Untrusted", "Bounded", "Trusted"})
EvidenceChainContinuity == chain_head_valid
SigilDenyIsTerminal == [][(sigil_verdict = "Deny") => (sigil_verdict' = "Deny")]_<<sigil_verdict, sigil_taint, radical_trust, provenance_bound, chain_head_valid, sentinel_escalated, sealed>>
SentinelValanceComposition == (sentinel_escalated /\ sigil_verdict = "Deny") => sealed

Init ==
  /\ sigil_verdict = "Allow"
  /\ sigil_taint = "None"
  /\ radical_trust = "Bounded"
  /\ provenance_bound = TRUE
  /\ chain_head_valid = TRUE
  /\ sentinel_escalated = FALSE
  /\ sealed = FALSE

EscalateDeny ==
  /\ sigil_taint' = "Critical"
  /\ radical_trust' = "Untrusted"
  /\ sigil_verdict' = "Deny"
  /\ sentinel_escalated' = TRUE
  /\ sealed' = TRUE
  /\ UNCHANGED <<provenance_bound, chain_head_valid>>

Next == EscalateDeny

Spec == Init /\ [][Next]_<<sigil_verdict, sigil_taint, radical_trust, provenance_bound, chain_head_valid, sentinel_escalated, sealed>>

====
