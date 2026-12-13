use super::*;
use sigil_multimodal::ArtifactRef;
use sigil_multimodal::perception::channels_to_modal_inputs;

fn encode_png(width: u32, height: u32, rgba: [u8; 4]) -> Vec<u8> {
    let img = image::RgbaImage::from_pixel(width, height, image::Rgba(rgba));
    let mut out = Cursor::new(Vec::new());
    img.write_to(&mut out, image::ImageFormat::Png)
        .expect("png");
    out.into_inner()
}

#[test]
fn image_adapter_decodes_and_reports_structure() {
    let bytes = encode_png(4, 3, [10, 20, 30, 255]);
    let adapter = ImageAdapter {
        interpreter: None,
        ocr: None,
        profile: None,
        ocr_min_confidence: None,
    };
    let report = adapter
        .perceive(&ArtifactRef {
            source_id: "img-1".to_string(),
            bytes: &bytes,
            media_type: Some("image/png".to_string()),
        })
        .expect("perceive");

    assert_eq!(report.source_id, "img-1");
    assert_eq!(report.artifact_digest.len(), 96, "SHA-384 hex");
    assert!(
        report
            .properties
            .iter()
            .any(|(k, v)| k.ends_with(".width") && v == "4")
    );
    assert!(
        report
            .properties
            .iter()
            .any(|(k, v)| k.ends_with(".height") && v == "3")
    );
    // No OCR configured: only the metadata channel, no fabricated content.
    assert!(
        report
            .channels
            .iter()
            .all(|channel| channel.channel_kind == ChannelKind::Metadata)
    );
}

#[test]
fn undecodable_artifact_fails_closed() {
    let adapter = ImageAdapter {
        interpreter: None,
        ocr: None,
        profile: None,
        ocr_min_confidence: None,
    };
    let err = adapter
        .perceive(&ArtifactRef {
            source_id: "bad-1".to_string(),
            bytes: b"not an image",
            media_type: Some("image/png".to_string()),
        })
        .expect_err("decode must fail");
    assert_eq!(err, PerceptionError::DecodeFailed);
}

/// Fake OCR binary: a shell script that consumes stdin and emits
/// deterministic text, a stand-in for a real OCR engine's output contract.
#[cfg(unix)]
fn pinned_fake_ocr() -> ExternalOcr {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join("sigil-perception-ocr-test");
    std::fs::create_dir_all(&dir).expect("mkdir");
    let fake_ocr = dir.join("fake-ocr.sh");
    // Consumes stdin (no EPIPE) and emits deterministic text.
    std::fs::write(
        &fake_ocr,
        "#!/bin/sh\ncat > /dev/null\necho extracted-text\n",
    )
    .expect("write");
    std::fs::set_permissions(&fake_ocr, std::fs::Permissions::from_mode(0o755)).expect("chmod");
    ExternalOcr::pin(fake_ocr, vec![], "fake-1.0".to_string()).expect("pin")
}

#[test]
fn ocr_channel_flows_through_kernel_mapping_as_derived() {
    // Proves the external-command path end-to-end without a real OCR engine.
    #[cfg(unix)]
    {
        let adapter = ImageAdapter {
            interpreter: None,
            ocr: Some(pinned_fake_ocr()),
            profile: None,
            ocr_min_confidence: None,
        };

        let png = encode_png(1, 1, [255, 0, 0, 255]);
        let report = adapter
            .perceive(&ArtifactRef {
                source_id: "img-9".to_string(),
                bytes: &png,
                media_type: Some("image/png".to_string()),
            })
            .expect("perceive");

        let ocr_channel = report
            .channels
            .iter()
            .find(|channel| channel.channel_kind == ChannelKind::OcrText)
            .expect("ocr channel present");
        assert_eq!(ocr_channel.extractor.name, "external-ocr");
        assert_eq!(ocr_channel.extractor.version, "fake-1.0");
        assert!(!ocr_channel.extractor.config_digest.is_empty());

        // Kernel mapping: derived provenance, lineage to the artifact.
        let inputs = channels_to_modal_inputs(&report, adapter.modality());
        let mapped = inputs
            .iter()
            .find(|input| input.source_id.as_deref() == Some("img-9:ocr_text"))
            .expect("mapped ocr channel");
        assert_ne!(
            mapped.provenance,
            sigil_core::types::Provenance::User,
            "OCR channel must be derived-untrusted"
        );
        assert_ne!(
            mapped.provenance,
            sigil_core::types::Provenance::System,
            "OCR channel must never claim system authority"
        );
        assert_eq!(mapped.derived_from.as_deref(), Some("img-9"));
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[test]
fn oversize_image_rejected_before_decode_even_without_profile() {
    // Patch a valid 1x1 PNG IHDR to claim 20_000 x 20_000 (exceeds MAX_SOURCE_PIXELS).
    let mut png = encode_png(1, 1, [0, 0, 0, 255]);
    png[16..20].copy_from_slice(&20_000u32.to_be_bytes());
    png[20..24].copy_from_slice(&20_000u32.to_be_bytes());
    let crc = crc32(&png[12..29]);
    png[29..33].copy_from_slice(&crc.to_be_bytes());

    let adapter = ImageAdapter {
        ocr: None,
        profile: None,
        interpreter: None,
        ocr_min_confidence: None,
    };
    let err = adapter
        .perceive(&ArtifactRef {
            source_id: "img-huge".to_string(),
            bytes: &png,
            media_type: Some("image/png".to_string()),
        })
        .expect_err("oversize image dimensions must fail before full decode");
    assert!(matches!(err, PerceptionError::ExtractorFailed(_)));
}
