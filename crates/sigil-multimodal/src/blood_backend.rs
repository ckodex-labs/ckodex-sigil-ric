//! Safe Rust wrapper over the Blood `multimodal` staticlib (`blood/multimodal/`).
//! Struct layouts match the emitted `blood_multimodal.h` static assertions.
#![allow(
    unsafe_code,
    reason = "FFI boundary to the Blood multimodal staticlib; each unsafe block documents its invariant"
)]

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BloodFusionRecord {
    pub trust: u8,
    pub provenance: u8,
    pub derived: bool,
    pub instruction_signal: bool,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BloodFusionSummary {
    pub event_mask: u8,
    pub event_count: u32,
    pub max_severity: u8,
    pub derived_escalation_count: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BloodTrustQuery {
    pub provenance: u8,
    pub is_derived: bool,
    pub has_retrieval: bool,
    pub retrieval_trust: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BloodClampQuery {
    pub base_ceiling: u8,
    pub unresolved: bool,
    pub truncated: bool,
    pub has_retrieval_cap: bool,
    pub retrieval_ceiling: u8,
}

const _: () = assert!(std::mem::size_of::<BloodFusionRecord>() == 4);
const _: () = assert!(std::mem::align_of::<BloodFusionRecord>() == 1);
const _: () = assert!(std::mem::size_of::<BloodFusionSummary>() == 16);
const _: () = assert!(std::mem::align_of::<BloodFusionSummary>() == 4);
const _: () = assert!(std::mem::size_of::<BloodTrustQuery>() == 4);
const _: () = assert!(std::mem::size_of::<BloodClampQuery>() == 5);

#[link(name = "blood_multimodal", kind = "static")]
unsafe extern "C" {
    fn blood_mm_audit_fusion(
        records_ptr: *const BloodFusionRecord,
        records_len: usize,
        out: *mut BloodFusionSummary,
    ) -> i32;
    fn blood_mm_authority_ceiling(verdict_kind: u8, fusion_event_count: u32) -> u8;
    fn blood_mm_input_trust(q: *const BloodTrustQuery) -> u8;
    fn blood_mm_interpreter_unresolved(modality: u8, resolves_interpreter: bool) -> bool;
    fn blood_mm_clamp_ceiling(q: *const BloodClampQuery) -> u8;
    fn blood_multimodal_rt_last_trap_code() -> i32;
}

pub fn audit_fusion(records: &[BloodFusionRecord]) -> Result<BloodFusionSummary, i32> {
    let mut out = BloodFusionSummary::default();
    // SAFETY: `records` is valid for `records.len()` elements and `out` is a live out-pointer.
    let rc = unsafe { blood_mm_audit_fusion(records.as_ptr(), records.len(), &mut out) };
    // SAFETY: reads this thread's Blood trap status immediately after the call.
    if rc != 0 || unsafe { blood_multimodal_rt_last_trap_code() } != 0 {
        return Err(rc);
    }
    Ok(out)
}

pub fn authority_ceiling(verdict_kind: u8, fusion_event_count: u32) -> u8 {
    // SAFETY: pure scalar FFI call with no pointers.
    unsafe { blood_mm_authority_ceiling(verdict_kind, fusion_event_count) }
}

pub fn input_trust(q: &BloodTrustQuery) -> u8 {
    // SAFETY: `q` is a live immutable reference for the duration of the call.
    unsafe { blood_mm_input_trust(q) }
}

pub fn interpreter_unresolved(modality: u8, resolves_interpreter: bool) -> bool {
    // SAFETY: pure scalar FFI call with no pointers.
    unsafe { blood_mm_interpreter_unresolved(modality, resolves_interpreter) }
}

pub fn clamp_ceiling(q: &BloodClampQuery) -> u8 {
    // SAFETY: `q` is a live immutable reference for the duration of the call.
    unsafe { blood_mm_clamp_ceiling(q) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::FusionRecord;
    use crate::fusion;
    use crate::types::{AuthorityCeiling, FusionRiskKind};
    use crate::verdict;
    use sigil_core::TrustLevel;
    use sigil_core::types::{Provenance, Severity, Verdict};

    fn prov_code(p: Provenance) -> u8 {
        match p {
            Provenance::System => 0,
            Provenance::User => 1,
            Provenance::Tool => 2,
            Provenance::Retrieval => 3,
            Provenance::Generated => 4,
            Provenance::McpTool => 5,
            Provenance::McpContext => 6,
            Provenance::Unknown => 7,
        }
    }

    #[test]
    fn blood_audit_fusion_matches_rust() {
        let rust_records = vec![
            FusionRecord {
                source: "sys".into(),
                trust: TrustLevel::Privileged,
                provenance: Provenance::System,
                derived: false,
                instruction_signal: false,
            },
            FusionRecord {
                source: "ocr".into(),
                trust: TrustLevel::Untrusted,
                provenance: Provenance::User,
                derived: true,
                instruction_signal: true,
            },
        ];
        let blood_records: Vec<BloodFusionRecord> = rust_records
            .iter()
            .map(|r| BloodFusionRecord {
                trust: r.trust as u8,
                provenance: prov_code(r.provenance),
                derived: r.derived,
                instruction_signal: r.instruction_signal,
            })
            .collect();
        let rust_res = fusion::audit_fusion(&rust_records);
        let blood_res = audit_fusion(&blood_records).expect("blood audit_fusion");
        let mut rust_mask = 0u8;
        for ev in &rust_res.events {
            rust_mask |= match ev.kind {
                FusionRiskKind::CrossTrustFusion => 1,
                FusionRiskKind::CrossRoleFusion => 2,
                FusionRiskKind::CrossSourceInstructionFormation => 4,
                FusionRiskKind::DerivedAuthorityEscalation => 8,
            };
        }
        assert_eq!(blood_res.event_mask, rust_mask);
        assert_eq!(blood_res.event_count as usize, rust_res.events.len());
        assert_eq!(blood_res.max_severity, rust_res.max_severity as u8);
        assert_eq!(
            authority_ceiling(0, blood_res.event_count),
            match verdict::authority_ceiling(&Verdict::Allow, &rust_res) {
                AuthorityCeiling::Escalate => 0,
                AuthorityCeiling::Observe => 1,
                AuthorityCeiling::Draft => 2,
                AuthorityCeiling::Act => 3,
            }
        );
        assert_eq!(Severity::Critical as u8, 4);
    }

    #[test]
    fn blood_trust_and_ceiling_helpers() {
        assert_eq!(
            input_trust(&BloodTrustQuery {
                provenance: 0,
                is_derived: true,
                has_retrieval: false,
                retrieval_trust: 0,
            }),
            0
        );
        assert!(interpreter_unresolved(1, false));
        assert!(!interpreter_unresolved(0, false));
        assert_eq!(
            clamp_ceiling(&BloodClampQuery {
                base_ceiling: 3,
                unresolved: true,
                truncated: false,
                has_retrieval_cap: false,
                retrieval_ceiling: 3,
            }),
            1
        );
    }
}
