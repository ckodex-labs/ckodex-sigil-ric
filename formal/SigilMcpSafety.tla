---- MODULE SigilMcpSafety ----
EXTENDS Naturals, Sequences

CONSTANTS McpServers, MaxTokenBudget
VARIABLES server_trust, accumulated_taint, mcp_evidence, scanned, tokens_used, schema_valid, responded

TrustLevels == {"Untrusted", "Attested", "Verified"}
TaintRanks == {"None", "Low", "Medium", "High", "Critical"}

MaxRank(a, b) ==
  IF a = "Critical" \/ b = "Critical" THEN "Critical"
  ELSE IF a = "High" \/ b = "High" THEN "High"
  ELSE IF a = "Medium" \/ b = "Medium" THEN "Medium"
  ELSE IF a = "Low" \/ b = "Low" THEN "Low"
  ELSE "None"

TaintVal(t) ==
  CASE t = "Critical" -> 4 [] t = "High" -> 3 [] t = "Medium" -> 2 [] t = "Low" -> 1 [] OTHER -> 0

NoUnscannedMcpContent == responded => scanned
McpTrustMonotonicity == \A s \in McpServers : server_trust[s] \in TrustLevels
CrossToolTaintAccumulation == [][TaintVal(accumulated_taint') >= TaintVal(accumulated_taint)]_<<server_trust, accumulated_taint, mcp_evidence, scanned, tokens_used, schema_valid, responded>>
McpTokenBudgetEnforcement == tokens_used <= MaxTokenBudget
McpSchemaConformance == responded => schema_valid
McpEvidenceCompleteness == (responded /\ TaintVal(accumulated_taint) >= 1) => (Len(mcp_evidence) >= 1)

Init ==
  /\ server_trust = [s \in McpServers |-> "Untrusted"]
  /\ accumulated_taint = "None"
  /\ mcp_evidence = <<>>
  /\ scanned = FALSE
  /\ tokens_used = 0
  /\ schema_valid = FALSE
  /\ responded = FALSE

ProcessCall(cost, observed_taint, valid_schema) ==
  /\ ~responded
  /\ tokens_used + cost <= MaxTokenBudget
  /\ tokens_used' = tokens_used + cost
  /\ scanned' = TRUE
  /\ schema_valid' = valid_schema
  /\ accumulated_taint' = MaxRank(accumulated_taint, observed_taint)
  /\ mcp_evidence' = IF TaintVal(MaxRank(accumulated_taint, observed_taint)) >= 1
                     THEN Append(mcp_evidence, observed_taint)
                     ELSE mcp_evidence
  /\ responded' = valid_schema
  /\ UNCHANGED <<server_trust>>

Next == \E cost \in 1..MaxTokenBudget, t \in TaintRanks, v \in BOOLEAN : ProcessCall(cost, t, v)

Spec == Init /\ [][Next]_<<server_trust, accumulated_taint, mcp_evidence, scanned, tokens_used, schema_valid, responded>>

====
