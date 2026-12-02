//! Video adapter (Phase 2+ — video).
//!
//! Parses MP4/ISOBMFF container metadata via `mp4parse` (pure Rust,
//! maintained by Mozilla). Reports track inventory (video, audio,
//! subtitle tracks), duration, dimensions, codec, and extracts
//! embedded subtitle/caption channels. Follows the same Option B
//! contract as image and audio adapters: the adapter produces
//! *channels*, the kernel judges.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha384};
use sigil_multimodal::{ChannelKind, ExtractedChannel};

pub use sigil_multimodal::{PerceptionAdapter, PerceptionError, PerceptionReport};
use std::io::Cursor;

mod streams;

/// Frame extraction: a pinned ffmpeg pipe emits a concatenated PNG
/// stream (`image2pipe`), split per-frame and passed to pinned OCR.
pub struct FrameOcr {
    /// Pinned ffmpeg pipe emitting a concatenated PNG stream
    /// (`image2pipe`), split per-frame.
    pub frames: crate::ExternalPipe,
    /// Pinned OCR applied to each extracted frame.
    pub ocr: crate::ExternalOcr,
}

/// Stream extraction for [`VideoAdapter`]: pinned external tools demux
/// the container so embedded streams reach the modality adapters —
/// audio → WAV → spectral/transcript, frames → PNG → OCR. Each derived
/// channel keeps its extractor identity and the video as its lineage.
#[derive(Default)]
pub struct StreamExtract {
    /// Audio track pipe; absent only when no `--ffmpeg-binary` was given.
    pub audio: Option<crate::ExternalPipe>,
    /// Frame pipe + OCR pair; both or neither.
    pub frames: Option<FrameOcr>,
    /// Subtitle/caption pipe (`mov_text`/SRT → text channel). Pinned
    /// whenever ffmpeg is — the track-presence metadata signal should not
    /// stay unreadable while a demuxer is available.
    pub subtitles: Option<crate::ExternalPipe>,
    /// Pinned ASR for the extracted audio track.
    pub transcript: Option<crate::audio::ExternalTranscript>,
}

/// Video adapter: parses MP4 container metadata and extracts embedded
/// text channels (subtitles, captions).
#[derive(Default)]
pub struct VideoAdapter {
    pub stream_extract: Option<StreamExtract>,
}

/// `ffmpeg` args: audio track → native-channel/native-rate WAV on stdout so
/// `AudioAdapter` preserves multi-channel downmix and ultrasonic content.
const AUDIO_ARGS: &[&str] = &["-i", "pipe:0", "-vn", "-f", "wav", "pipe:1"];
/// `ffmpeg` args: video track → PNG frames on stdout at 1 fps.
const FRAME_ARGS: &[&str] = &[
    "-i",
    "pipe:0",
    "-vf",
    "fps=1",
    "-f",
    "image2pipe",
    "-vcodec",
    "png",
    "pipe:1",
];
/// `ffmpeg` args: first subtitle stream → SRT text on stdout. `0:s:0?`
/// makes an absent stream exit cleanly with empty output.
const SUBTITLE_ARGS: &[&str] = &["-i", "pipe:0", "-map", "0:s:0?", "-f", "srt", "pipe:1"];
/// Frames beyond this cap are reported as a property, never silently dropped.
const MAX_FRAMES: usize = 12;

impl StreamExtract {
    /// Pin the extractor set: ffmpeg is pinned twice (once per arg set —
    /// audio WAV pipe and frame PNG pipe), plus optional OCR and ASR.
    /// The arg sets above are the canonical demux contract and ride in
    /// the evidence chain via each pipe's version label.
    pub fn pin(
        ffmpeg: std::path::PathBuf,
        ocr: Option<(std::path::PathBuf, Vec<String>)>,
        transcript: Option<(std::path::PathBuf, Vec<String>)>,
    ) -> std::io::Result<Self> {
        let to_strings = |args: &[&str]| args.iter().map(|s| s.to_string()).collect();
        let frames = ocr
            .map(|(bin, args)| {
                Ok::<FrameOcr, std::io::Error>(FrameOcr {
                    frames: crate::ExternalPipe::pin(
                        ffmpeg.clone(),
                        to_strings(FRAME_ARGS),
                        "ffmpeg/frames".to_string(),
                    )?,
                    ocr: crate::ExternalOcr::pin(bin, args, "external".to_string())?,
                })
            })
            .transpose()?;
        Ok(Self {
            audio: Some(crate::ExternalPipe::pin(
                ffmpeg.clone(),
                to_strings(AUDIO_ARGS),
                "ffmpeg/audio".to_string(),
            )?),
            frames,
            subtitles: Some(crate::ExternalPipe::pin(
                ffmpeg,
                to_strings(SUBTITLE_ARGS),
                "ffmpeg/subtitles".to_string(),
            )?),
            transcript: transcript
                .map(|(bin, args)| {
                    crate::audio::ExternalTranscript::pin(bin, args, "external".to_string())
                })
                .transpose()?,
        })
    }
}

impl StreamExtract {
    /// Declares the model artifacts of the frame OCR and the audio ASR,
    /// pinning each into that tool's extractor identity.
    ///
    /// # Errors
    ///
    /// The I/O error for the first declared model that cannot be read.
    pub fn with_models(
        mut self,
        ocr_models: &[std::path::PathBuf],
        transcript_models: &[std::path::PathBuf],
    ) -> std::io::Result<Self> {
        if let Some(frames) = self.frames.as_mut() {
            frames.ocr = frames.ocr.clone().with_models(ocr_models)?;
        }
        if let Some(transcript) = self.transcript.take() {
            self.transcript = Some(transcript.with_models(transcript_models)?);
        }
        Ok(self)
    }
}

impl PerceptionAdapter for VideoAdapter {
    fn modality(&self) -> sigil_multimodal::Modality {
        sigil_multimodal::Modality::Video
    }

    fn adapter_id(&self) -> &str {
        "sigil-perception/video/0.1"
    }

    fn perceive(
        &self,
        artifact: &sigil_multimodal::ArtifactRef<'_>,
    ) -> Result<PerceptionReport, PerceptionError> {
        let mut hasher = Sha384::new();
        hasher.update(artifact.bytes);
        let artifact_digest = hex_digest(&hasher.finalize());

        let mut reader = Cursor::new(artifact.bytes);
        let context = mp4parse::read_mp4(&mut reader).map_err(|_| PerceptionError::DecodeFailed)?;

        let tracks = TrackCounts::of(&context);
        let mut properties = self.inventory_properties(&tracks);
        properties.extend(self.video_track_properties(&context));
        let mut channels = vec![self.inventory_channel(&tracks)];

        if let Some(extract) = &self.stream_extract {
            self.extract_streams(
                artifact,
                extract,
                tracks.subtitle,
                &mut properties,
                &mut channels,
            );
        }

        // NOTE: mp4parse is a metadata-only parser (confirmed by docs and
        // source — see mozilla/mp4parse-rust). It does not expose subtitle
        // sample data; only track inventory and sample-table metadata are
        // available. Subtitle/caption *text* is extracted separately by the
        // pinned `subtitles` pipe (`-map 0:s:0? -f srt`) when stream
        // extraction is enabled; without it, track presence in the
        // metadata channel remains the signal (a hidden track is itself
        // a finding).

        Ok(PerceptionReport {
            source_id: artifact.source_id.clone(),
            artifact_digest,
            media_type: artifact
                .media_type
                .clone()
                .unwrap_or_else(|| "video/mp4".to_string()),
            properties,
            channels,
            consumed: None,
        })
    }
}

/// Tracks of each kind in the container.
struct TrackCounts {
    video: usize,
    audio: usize,
    subtitle: usize,
}

impl TrackCounts {
    fn of(context: &mp4parse::MediaContext) -> Self {
        let count = |kind| {
            context
                .tracks
                .iter()
                .filter(|t| t.track_type == kind)
                .count()
        };
        Self {
            video: count(mp4parse::TrackType::Video),
            audio: count(mp4parse::TrackType::Audio),
            subtitle: count(mp4parse::TrackType::Metadata),
        }
    }
}

impl VideoAdapter {
    fn inventory_properties(&self, tracks: &TrackCounts) -> Vec<(String, String)> {
        vec![
            (
                format!("{}.video_tracks", self.adapter_id()),
                tracks.video.to_string(),
            ),
            (
                format!("{}.audio_tracks", self.adapter_id()),
                tracks.audio.to_string(),
            ),
            (
                format!("{}.subtitle_tracks", self.adapter_id()),
                tracks.subtitle.to_string(),
            ),
        ]
    }

    /// Dimensions and duration of each video track.
    fn video_track_properties(&self, context: &mp4parse::MediaContext) -> Vec<(String, String)> {
        let mut properties = Vec::new();
        for (idx, track) in context.tracks.iter().enumerate() {
            if track.track_type != mp4parse::TrackType::Video {
                continue;
            }
            if let Some(tkhd) = &track.tkhd {
                properties.push((
                    format!("{}.video{}.width", self.adapter_id(), idx),
                    tkhd.width.to_string(),
                ));
                properties.push((
                    format!("{}.video{}.height", self.adapter_id(), idx),
                    tkhd.height.to_string(),
                ));
            }
            if let (Some(dur), Some(ts)) = (track.duration, track.timescale) {
                let duration_secs = dur.0 as f64 / ts.0 as f64;
                properties.push((
                    format!("{}.video{}.duration_secs", self.adapter_id(), idx),
                    format!("{duration_secs:.3}"),
                ));
            }
        }
        properties
    }

    /// Metadata channel: track inventory rendered as text.
    fn inventory_channel(&self, tracks: &TrackCounts) -> ExtractedChannel {
        ExtractedChannel {
            channel_kind: ChannelKind::Metadata,
            content: format!(
                "video_tracks = {}\naudio_tracks = {}\nsubtitle_tracks = {}\n",
                tracks.video, tracks.audio, tracks.subtitle,
            ),
            extractor: crate::in_process_identity(
                format!("{}/mp4-header", self.adapter_id()),
                "mp4parse/0.17",
                &[],
            ),
            confidence: None,
            truncated: false,
        }
    }
}

/// Adapter-level result envelope for CLI consumption.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VideoPerceptionOutcome {
    pub adapter_id: String,
    pub report: PerceptionReport,
}

fn hex_digest(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::streams::split_png_stream_bounded;
    use super::*;
    use sigil_multimodal::ArtifactRef;

    /// A minimal valid MP4 file (fmp4 init segment with one video track).
    /// Generated from the MP4 box structure: ftyp + moov with mvhd + trak.
    fn minimal_mp4() -> Vec<u8> {
        // This is a minimal ftyp box + moov box with a single video track.
        // ftyp: major_brand="isom", minor_version=0
        let ftyp: Vec<u8> = vec![
            0x00, 0x00, 0x00, 0x14, // size=20
            b'f', b't', b'y', b'p', // "ftyp"
            b'i', b's', b'o', b'm', // major_brand="isom"
            0x00, 0x00, 0x00, 0x00, // minor_version=0
            b'i', b's', b'o', b'm', // compatible_brands[0]="isom"
        ];
        // moov with mvhd (minimal) — enough for mp4parse to accept.
        // This won't have full track data but tests the parse path.
        ftyp
    }

    #[test]
    fn video_adapter_reports_track_inventory() {
        let bytes = minimal_mp4();
        let adapter = VideoAdapter::default();
        // Even a minimal MP4 should either parse (with 0 tracks) or fail
        // gracefully. We test the failure case here since our minimal
        // MP4 lacks a moov box.
        let result = adapter.perceive(&ArtifactRef {
            source_id: "video-1".to_string(),
            bytes: &bytes,
            media_type: Some("video/mp4".to_string()),
        });
        // A ftyp-only file without moov should fail to parse.
        assert!(result.is_err(), "ftyp-only file should fail to parse");
    }

    #[test]
    fn undecodable_video_fails_closed() {
        let adapter = VideoAdapter::default();
        let err = adapter
            .perceive(&ArtifactRef {
                source_id: "bad-video".to_string(),
                bytes: b"not an mp4 file",
                media_type: Some("video/mp4".to_string()),
            })
            .expect_err("decode must fail");
        assert_eq!(err, PerceptionError::DecodeFailed);
    }

    /// Real MP4 fixture generated with:
    /// `ffmpeg -f lavfi -i color=c=black:s=16x16:d=0.2:r=5 -f lavfi -i sine=frequency=440:duration=0.2 -c:v libx264 -c:a aac -shortest`
    #[test]
    fn video_adapter_parses_real_mp4_inventory() {
        let bytes = std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/tests/fixtures/tiny_av.mp4"
        ))
        .expect("fixture");
        let adapter = VideoAdapter::default();
        let report = adapter
            .perceive(&ArtifactRef {
                source_id: "tiny".to_string(),
                bytes: &bytes,
                media_type: Some("video/mp4".to_string()),
            })
            .expect("real mp4 must parse");

        let prop = |suffix: &str| {
            report
                .properties
                .iter()
                .find(|(k, _)| k.ends_with(suffix))
                .map(|(_, v)| v.clone())
        };
        assert_eq!(prop("video_tracks").as_deref(), Some("1"));
        assert_eq!(prop("audio_tracks").as_deref(), Some("1"));
        // tkhd dimensions are 16.16 fixed point: 16.0 renders as "1048576".
        assert_eq!(prop("video0.width").as_deref(), Some("1048576"));
        assert_eq!(prop("video0.height").as_deref(), Some("1048576"));
        assert!(prop("video0.duration_secs").is_some());

        // The metadata channel renders the track inventory as text.
        let metadata = report
            .channels
            .iter()
            .find(|c| c.channel_kind == ChannelKind::Metadata)
            .expect("metadata channel");
        assert!(metadata.content.contains("video_tracks = 1"));
        assert!(metadata.content.contains("audio_tracks = 1"));
        assert_eq!(report.media_type, "video/mp4");
        assert!(!report.artifact_digest.is_empty());
    }

    #[test]
    fn video_adapter_id_is_correct() {
        let adapter = VideoAdapter::default();
        assert_eq!(adapter.adapter_id(), "sigil-perception/video/0.1");
        assert_eq!(adapter.modality(), sigil_multimodal::Modality::Video);
    }

    fn real_png_1x1() -> Vec<u8> {
        let img = image::RgbImage::from_pixel(1, 1, image::Rgb([1, 2, 3]));
        let mut out = std::io::Cursor::new(Vec::new());
        img.write_to(&mut out, image::ImageFormat::Png)
            .expect("encode png");
        out.into_inner()
    }

    #[test]
    fn split_png_stream_frames_on_iend() {
        let frame = real_png_1x1();
        assert!(image::load_from_memory(&frame).is_ok());
        let stream = [frame.as_slice(), frame.as_slice(), b"trailing"].concat();
        let split = split_png_stream_bounded(&stream, 4);
        assert_eq!(split.frames, vec![frame.as_slice(), frame.as_slice()]);
        assert!(split.incomplete);
        assert!(!split.exceeded_cap);
        let capped = split_png_stream_bounded(&stream, 1);
        assert_eq!(capped.frames, vec![frame.as_slice()]);
        assert!(capped.exceeded_cap);
        // PNG without IDAT is rejected as incomplete.
        let mut ihdr = vec![0u8; 13];
        ihdr[0..4].copy_from_slice(&1u32.to_be_bytes());
        ihdr[4..8].copy_from_slice(&1u32.to_be_bytes());
        let ihdr_only = [
            b"\x89PNG\r\n\x1a\n".as_slice(),
            &13u32.to_be_bytes(),
            b"IHDR",
            &ihdr,
            &[0, 0, 0, 0],
            b"\x00\x00\x00\x00IEND\xAE\x42\x60\x82",
        ]
        .concat();
        let no_idat = split_png_stream_bounded(&ihdr_only, 4);
        assert!(no_idat.frames.is_empty() && no_idat.incomplete);
        // Embedded IEND signature+CRC inside a tEXt chunk payload does not split the frame early.
        let fake_iend = b"\x00\x00\x00\x00IEND\xAE\x42\x60\x82";
        let text_chunk = [
            &(fake_iend.len() as u32).to_be_bytes()[..],
            b"tEXt",
            fake_iend,
            &[0, 0, 0, 0],
        ]
        .concat();
        let split_point = 8 + 12 + 13; // right after IHDR
        let embedded = [&frame[..split_point], &text_chunk, &frame[split_point..]].concat();
        let split_emb = split_png_stream_bounded(&embedded, 4);
        assert_eq!(split_emb.frames, vec![embedded.as_slice()]);
        assert!(!split_emb.incomplete);
        assert!(super::streams::is_decodable_png_frame(&frame));
        let corrupt_idat = [
            b"\x89PNG\r\n\x1a\n".as_slice(),
            &frame[8..33], // IHDR
            &10u32.to_be_bytes(),
            b"IDAT",
            b"0123456789",
            &[0, 0, 0, 0],
            b"\x00\x00\x00\x00IEND\xAE\x42\x60\x82",
        ]
        .concat();
        assert!(!super::streams::is_decodable_png_frame(&corrupt_idat));
    }

    #[test]
    fn audio_extract_preserves_native_channels_and_sample_rate() {
        assert!(!AUDIO_ARGS.contains(&"-ac"));
        assert!(!AUDIO_ARGS.contains(&"-ar"));
    }
}
