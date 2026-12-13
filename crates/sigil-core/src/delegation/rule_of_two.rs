//! Rule-of-Two lethal triad assessment for capability leases (Wave 3.3).

use crate::delegation::types::{AuthorityCeiling, Capability, CapabilityLease};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// Individual risk leg in the Rule-of-Two lethal triad:
/// untrusted input + sensitive data access + state-change/exfiltration capability.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleOfTwoLeg {
    /// Execution processes untrusted external input.
    UntrustedInput,
    /// Execution has access to sensitive data (explicit flag or broad read).
    SensitiveData,
    /// Lease grants state-mutating, execution, network, or tool capabilities.
    StateChangeOrExfil,
}

/// Outcome of evaluating a [`CapabilityLease`] under the Rule-of-Two check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleOfTwoAssessment {
    /// True when all three legs are active and ceiling exceeds `Escalate`.
    pub triggered: bool,
    /// Active legs observed for this lease and context.
    pub active_legs: BTreeSet<RuleOfTwoLeg>,
    /// True when a human escalation obligation must be enforced before execution.
    pub requires_human_obligation: bool,
    /// Recommended authority ceiling (`Escalate` when triggered, otherwise the lease ceiling).
    pub recommended_ceiling: AuthorityCeiling,
}

fn is_broad_read(path: &str) -> bool {
    let trimmed = path.trim();
    trimmed.is_empty()
        || matches!(
            trimmed,
            "*" | "**" | "/" | "." | "~" | "/*" | "/**" | "**/*" | "~/*" | "~/**" | "./*"
        )
        || trimmed.contains("..")
}

fn has_state_change_or_exfil(lease: &CapabilityLease) -> bool {
    lease.capabilities.iter().any(|cap| {
        matches!(
            cap,
            Capability::Write { .. }
                | Capability::Execute { .. }
                | Capability::Network { .. }
                | Capability::Tool { .. }
        )
    })
}

fn has_sensitive_read(lease: &CapabilityLease, has_sensitive_data: bool) -> bool {
    has_sensitive_data
        || lease
            .capabilities
            .iter()
            .any(|cap| matches!(cap, Capability::Read { path } if is_broad_read(path)))
}

/// Evaluates whether `lease` combines all three Rule-of-Two legs:
/// `UntrustedInput`, `SensitiveData` (via `has_sensitive_data` or broad `Read`),
/// and `StateChangeOrExfil` (`Write`, `Execute`, `Network`, or `Tool`).
///
/// When all three legs are active and `lease.authority_ceiling > AuthorityCeiling::Escalate`,
/// returns `triggered = true`, `requires_human_obligation = true`, and
/// `recommended_ceiling = AuthorityCeiling::Escalate`.
pub fn evaluate_rule_of_two(
    lease: &CapabilityLease,
    has_untrusted_input: bool,
    has_sensitive_data: bool,
) -> RuleOfTwoAssessment {
    let mut active_legs = BTreeSet::new();
    if has_untrusted_input {
        active_legs.insert(RuleOfTwoLeg::UntrustedInput);
    }
    if has_sensitive_read(lease, has_sensitive_data) {
        active_legs.insert(RuleOfTwoLeg::SensitiveData);
    }
    if has_state_change_or_exfil(lease) {
        active_legs.insert(RuleOfTwoLeg::StateChangeOrExfil);
    }

    let all_three = active_legs.len() == 3;
    let triggered = all_three && lease.authority_ceiling > AuthorityCeiling::Escalate;
    let recommended_ceiling = if triggered {
        AuthorityCeiling::Escalate
    } else {
        lease.authority_ceiling
    };

    RuleOfTwoAssessment {
        triggered,
        active_legs,
        requires_human_obligation: triggered,
        recommended_ceiling,
    }
}
