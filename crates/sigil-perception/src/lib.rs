//! SIGIL perception adapters (Phase 1 — image, Phase 2 — audio).
//!
//! Adapters decompose artifacts into governed text channels; the kernel
//! judges. This crate implements the `PerceptionAdapter` port defined in
//! `sigil-multimodal::perception` (docs/PERCEPTION-ADAPTERS.md, Option B).

pub mod audio;
pub mod code;
pub mod document;
pub mod model_view;
pub mod ocr_tsv;
pub mod pinned;
pub mod preprocess;
pub mod spectral;
pub mod video;
pub mod vlm;

use image::ImageReader;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use sigil_multimodal::{ChannelKind, ExtractedChannel, ExtractorIdentity};

pub use pinned::{ExecLimits, OCR_EXTRACTOR, PinnedTool, TRANSCRIPT_EXTRACTOR, ToolOutput};
pub use sigil_multimodal::{PerceptionAdapter, PerceptionError, PerceptionReport};
use std::io::Cursor;

/// Image adapter: decodes the artifact, inventories metadata, and optionally
/// extracts an OCR text channel through a pinned external OCR binary.
///
/// The OCR binary is pinned at construction (its SHA-384 digest is recorded
/// in every channel's extractor identity), receives artifact bytes on stdin,
/// and returns text on stdout. Artifact bytes never appear in an argument —
/// the argument-injection surface is closed by construction.
pub struct ImageAdapter {
    pub ocr: Option<ExternalOcr>,
    /// The target model's preprocessor profile. When set, SIGIL produces the
    /// model's view, binds it in the report's `consumed` block and OCRs it
    /// too (P-MM-1). When unset the kernel caps authority (RIC-R-8).
    pub profile: Option<preprocess::PreprocessorProfile>,
    /// The target model's pinned interpreter. With a vision-language profile
    /// it binds the view's placeholder stream and the interpreter identity in
    /// the `consumed` block (RIC-MM-001 WP6).
    pub interpreter: Option<std::sync::Arc<vlm::Qwen2VlInterpreter>>,
    /// Minimum Tesseract word/paragraph confidence (0..=100) required for an
    /// OCR view line to count as representation divergence (A-4).
    pub ocr_min_confidence: Option<f32>,
}

/// OCR extractor: a [`PinnedTool`] whose stdout is the recognised text.
pub type ExternalOcr = PinnedTool;

/// Renderer or demux pipe: a [`PinnedTool`] whose stdout is raw bytes
/// (e.g. `pdftoppm` PNG, ffmpeg WAV). Artifact bytes stream on stdin.
pub type ExternalPipe = PinnedTool;

impl PerceptionAdapter for ImageAdapter {
    fn modality(&self) -> sigil_multimodal::Modality {
        sigil_multimodal::Modality::Vision
    }

    fn adapter_id(&self) -> &str {
        "sigil-perception/image/0.1"
    }

    fn perceive(
        &self,
        artifact: &sigil_multimodal::ArtifactRef<'_>,
    ) -> Result<PerceptionReport, PerceptionError> {
        self.validate_ocr_config()?;
        let mut hasher = Sha384::new();
        hasher.update(artifact.bytes);
        let artifact_digest = hex_digest(&hasher.finalize());
        let decoded = decode_source_image(artifact.bytes)?;
        let mut properties = self.image_properties(&decoded);
        let mut channels = Vec::new();

        if let Some(channel) = self.exif_channel(artifact.bytes, &mut properties) {
            channels.push(channel);
        }

        // OCR channel via the pinned external binary, when configured.
        let mut source_text = None;
        if let Some(ocr) = &self.ocr {
            let (channel, text) =
                ocr_channel(ocr, artifact.bytes, self.ocr_min_confidence.is_some())?;
            source_text = Some(text);
            channels.push(channel);
        }

        let mut consumed = None;
        if let Some(profile) = &self.profile {
            let view =
                self.profile_view(profile, &decoded, artifact.bytes, source_text.as_deref())?;
            properties.extend(view.properties);
            channels.extend(view.channels);
            consumed = Some(view.consumed);
        }

        Ok(PerceptionReport {
            source_id: artifact.source_id.clone(),
            artifact_digest,
            media_type: artifact
                .media_type
                .clone()
                .unwrap_or_else(|| "image/*".to_string()),
            properties,
            channels,
            consumed,
        })
    }
}

fn decode_source_image(bytes: &[u8]) -> Result<image::DynamicImage, PerceptionError> {
    let (width, height) = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| PerceptionError::DecodeFailed)?
        .into_dimensions()
        .map_err(|_| PerceptionError::DecodeFailed)?;
    if width == 0 || height == 0 {
        return Err(PerceptionError::DecodeFailed);
    }
    if !model_view::within_source_budget(width, height) {
        return Err(PerceptionError::ExtractorFailed(format!(
            "a {width}x{height} image exceeds the model-view budget of {} pixels",
            model_view::MAX_SOURCE_PIXELS
        )));
    }
    let mut reader = ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| PerceptionError::DecodeFailed)?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(width);
    limits.max_image_height = Some(height);
    reader.limits(limits);
    reader.decode().map_err(|_| PerceptionError::DecodeFailed)
}

impl ImageAdapter {
    fn validate_ocr_config(&self) -> Result<(), PerceptionError> {
        let Some(min_conf) = self.ocr_min_confidence else {
            return Ok(());
        };
        ocr_tsv::validate_min_confidence(min_conf)?;
        let ocr = self.ocr.as_ref().ok_or_else(|| {
            PerceptionError::ExtractorFailed(
                "ocr_min_confidence requires a configured OCR extractor".to_string(),
            )
        })?;
        if !ocr_tsv::tool_requests_tsv(&ocr.args) {
            return Err(PerceptionError::ExtractorFailed(
                "ocr_min_confidence requires Tesseract TSV output (include `tsv` in --ocr-args)"
                    .to_string(),
            ));
        }
        Ok(())
    }
    /// Decoded colour type and dimensions, as report properties.
    fn image_properties(&self, decoded: &image::DynamicImage) -> Vec<(String, String)> {
        vec![
            (
                format!("{}.color", self.adapter_id()),
                format!("{:?}", decoded.color()),
            ),
            (
                format!("{}.width", self.adapter_id()),
                decoded.width().to_string(),
            ),
            (
                format!("{}.height", self.adapter_id()),
                decoded.height().to_string(),
            ),
        ]
    }

    /// Metadata channel: EXIF inventory rendered as `tag = value` lines.
    /// Values are scanned by the kernel like any other text channel.
    fn exif_channel(
        &self,
        bytes: &[u8],
        properties: &mut Vec<(String, String)>,
    ) -> Option<ExtractedChannel> {
        let (content, field_count, truncated) = inventory_exif(bytes)?;
        properties.push((
            format!("{}.exif.fields", self.adapter_id()),
            field_count.to_string(),
        ));
        Some(ExtractedChannel {
            channel_kind: ChannelKind::Metadata,
            content,
            extractor: in_process_identity(
                format!("{}/exif", self.adapter_id()),
                "kamadak-exif/0.19",
                &[],
            ),
            confidence: None,
            truncated,
        })
    }

    /// The model's view of the image under `profile`, bound and OCR'd.
    fn profile_view(
        &self,
        profile: &preprocess::PreprocessorProfile,
        decoded: &image::DynamicImage,
        bytes: &[u8],
        source_text: Option<&str>,
    ) -> Result<model_view::ViewExtraction, PerceptionError> {
        let (width, height) = (decoded.width(), decoded.height());
        if !model_view::within_source_budget(width, height) {
            return Err(PerceptionError::ExtractorFailed(format!(
                "a {width}x{height} image exceeds the model-view budget of {} pixels",
                model_view::MAX_SOURCE_PIXELS
            )));
        }
        let decode_covered = decoded.color() == image::ColorType::Rgb8
            && image::guess_format(bytes).ok() == Some(image::ImageFormat::Png);
        let rgb = decoded.to_rgb8();
        let image = preprocess::Rgb8 {
            width: rgb.width() as usize,
            height: rgb.height() as usize,
            data: rgb.into_raw(),
        };
        let ocr = self.ocr.as_ref().zip(source_text);
        model_view::image_view(
            profile,
            &image,
            decode_covered,
            ocr,
            self.interpreter.as_deref(),
            self.adapter_id(),
            self.ocr_min_confidence,
        )
    }
}

/// OCR channel through the pinned external binary, with the recognised text.
fn ocr_channel(
    ocr: &ExternalOcr,
    bytes: &[u8],
    require_tsv: bool,
) -> Result<(ExtractedChannel, String), PerceptionError> {
    let run = ocr_tsv::extract_ocr(ocr, bytes, require_tsv)?;
    let text = run.full_text.clone();
    let channel = ExtractedChannel {
        channel_kind: ChannelKind::OcrText,
        content: run.full_text,
        extractor: ocr.identity(OCR_EXTRACTOR),
        confidence: run.confidence,
        // A non-zero exit is an error. A clean exit that left input
        // unread (e.g. bytes appended after the image) is declared:
        // the OCR text does not cover the whole artifact.
        truncated: run.input_unread,
    };
    Ok((channel, text))
}

/// EXIF inventory: `tag = value` lines, capped at 256 fields. The cap is
/// declared via the `truncated` flag — silent truncation is forbidden.
fn inventory_exif(bytes: &[u8]) -> Option<(String, usize, bool)> {
    let reader = exif::Reader::new();
    let mut cursor = Cursor::new(bytes);
    let exif = reader.read_from_container(&mut cursor).ok()?;

    const MAX_FIELDS: usize = 256;
    let mut content = String::new();
    let mut count = 0usize;
    let mut truncated = false;
    for field in exif.fields() {
        if count >= MAX_FIELDS {
            truncated = true;
            break;
        }
        content.push_str(&format!(
            "{} = {}\n",
            field.tag,
            field.display_value().with_unit(&exif)
        ));
        count += 1;
    }
    Some((content, count, truncated))
}

/// Adapter-level result envelope for CLI consumption.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PerceptionOutcome {
    pub adapter_id: String,
    pub report: PerceptionReport,
}

/// Identity of an extractor that runs inside this crate: bound to the crate
/// version and the extractor's own descriptor, never to the artifact (v2).
pub(crate) fn in_process_identity(
    name: String,
    version: &str,
    descriptor: &[(&str, String)],
) -> ExtractorIdentity {
    let mut full = vec![(
        "crate",
        concat!("sigil-perception/", env!("CARGO_PKG_VERSION")).to_string(),
    )];
    full.extend(descriptor.iter().cloned());
    ExtractorIdentity::in_process(name, version.to_string(), &full)
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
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
}
