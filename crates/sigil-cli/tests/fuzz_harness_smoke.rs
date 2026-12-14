//! Offline smoke suite exercising the exact API surfaces used by all 6
//! standalone `fuzz/fuzz_targets/*.rs` harnesses against hostile seed bytes.

use sigil_core::delegation::{
    AgentEnvelope, CapabilityLease, RevocationRegistry, RootLeaseParams, create_root_lease,
    validate_envelope, validate_lease,
};
use sigil_core::policy::{IntakePolicy, Mode, Policy};
use sigil_core::terminal::{TerminalSequenceScanner, detect_terminal_escapes};
use sigil_core::types::{ByteSegment, Provenance, TextSegment};
use sigil_core::{Sigil, Vocab};
use sigil_multimodal::{ArtifactRef, PerceptionAdapter};
use sigil_perception::ImageAdapter;
use sigil_perception::audio::AudioAdapter;
use sigil_perception::document::DocumentAdapter;
use sigil_session::{
    SignedSessionReceipt, SignedTrustSnapshot, TrustRootPolicy, TrustSnapshot, canonicalize,
    signing_message, validate_body,
};
use sigil_vt::VtScanner;

fn hostile_seeds() -> Vec<Vec<u8>> {
    let mut seeds = vec![
        Vec::new(),
        b"\xff\xfe\xfd\x80\x00".to_vec(),
        b"{".repeat(80),
        b"%PDF-1.7\n1 0 obj\n".to_vec(),
        b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec(),
        b"RIFF\xff\xff\xff\xffWAVEfmt ".to_vec(),
        b"\x1b]52;c;SGVsbG8=\x07\x1b[2J\x1b[3J".to_vec(),
        br#"{"receipt_version":2,"extra":true}"#.to_vec(),
        br#"{"threshold":99,"root_keys":[]}"#.to_vec(),
        br#"{"current_epoch":5,"revoked_lease_ids":[],"parent_map":{"c":"p"}}"#.to_vec(),
    ];
    let mut deep_pdf = b"%PDF-1.4\n".to_vec();
    deep_pdf.extend(std::iter::repeat_n(b'[', 80));
    deep_pdf.extend(std::iter::repeat_n(b']', 80));
    seeds.push(deep_pdf);
    seeds
}

#[test]
fn fuzz_core_scan_and_vt_targets_survive_hostile_seeds() {
    let mut monitor_policy = Policy::default();
    monitor_policy.sigil.mode = Mode::Monitor;
    monitor_policy.intake = IntakePolicy::default();
    let monitor = Sigil::new(Vocab::tiktoken("cl100k_base"), monitor_policy).expect("monitor");

    let mut strict_policy = Policy::default();
    strict_policy.sigil.mode = Mode::Strict;
    strict_policy.intake = IntakePolicy::default();
    let strict = Sigil::new(Vocab::tiktoken("cl100k_base"), strict_policy).expect("strict");

    let vt = VtScanner::new();
    for data in hostile_seeds() {
        let segs = [ByteSegment {
            bytes: &data,
            provenance: Provenance::User,
        }];
        let _ = monitor.process_bytes_segments(&segs);
        let _ = strict.process_bytes_segments(&segs);
        if let Ok(text) = std::str::from_utf8(&data) {
            let _ = monitor.scan_text(text);
            let _ = strict.scan_text(text);
            let _ = strict.process_text_segments(&[TextSegment {
                text,
                provenance: Provenance::McpTool,
            }]);
        }
        if let Ok(seqs) = vt.scan(&data) {
            let _ = detect_terminal_escapes(&seqs, vt.name(), 512);
        }
    }
}

#[test]
fn fuzz_perception_document_image_audio_targets_survive_hostile_seeds() {
    let doc = DocumentAdapter::default();
    let image = ImageAdapter {
        ocr: None,
        profile: None,
        interpreter: None,
        ocr_min_confidence: None,
    };
    let audio = AudioAdapter {
        transcript: None,
        profile: None,
        resampler: None,
    };
    for data in hostile_seeds() {
        let _ = doc.perceive(&ArtifactRef {
            source_id: "fuzz-doc-raw".into(),
            bytes: &data,
            media_type: None,
        });
        let _ = doc.perceive(&ArtifactRef {
            source_id: "fuzz-doc-pdf".into(),
            bytes: &data,
            media_type: Some("application/pdf".into()),
        });
        let _ = image.perceive(&ArtifactRef {
            source_id: "fuzz-image".into(),
            bytes: &data,
            media_type: None,
        });
        let _ = audio.perceive(&ArtifactRef {
            source_id: "fuzz-audio".into(),
            bytes: &data,
            media_type: Some("audio/wav".into()),
        });
    }
}

#[test]
fn fuzz_session_and_delegation_jcs_targets_survive_hostile_seeds() {
    for data in hostile_seeds() {
        if let Ok(value) = serde_json::from_slice::<serde_json::Value>(&data) {
            let _ = canonicalize(&value);
        }
        if let Ok(receipt) = SignedSessionReceipt::from_json(&data) {
            let _ = validate_body(&receipt.body);
            let _ = signing_message(&receipt.body);
            let _ = receipt.digest();
        }
        let _ = SignedTrustSnapshot::from_json(&data);
        let _ = TrustSnapshot::from_json(&data);
        let _ = TrustRootPolicy::from_json(&data);

        if let Ok(lease) = serde_json::from_slice::<CapabilityLease>(&data) {
            let _ = lease.canonical_message();
            let _ = lease.canonical_message_v2();
            let _ = validate_lease(&lease, lease.issued_at, None, None);
            let _ = validate_lease(&lease, u64::MAX, Some(&RevocationRegistry::new()), None);
        }
        if let Ok(envelope) = serde_json::from_slice::<AgentEnvelope>(&data) {
            let _ = envelope.canonical_message();
            let _ = envelope.canonical_message_v2();
            let _ = validate_envelope(&envelope, envelope.lease.issued_at, None, None);
        }
        if let Ok(registry) = serde_json::from_slice::<RevocationRegistry>(&data) {
            let mut probe =
                create_root_lease(RootLeaseParams::new("root", "agent", "digest"), None);
            if let Some(first_parent) = registry.parent_map.keys().next() {
                probe.parent_lease_id = Some(first_parent.clone());
            }
            let _ = registry.is_revoked(&probe);
        }
    }
}
