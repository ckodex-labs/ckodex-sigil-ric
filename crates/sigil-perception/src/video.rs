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

mod frames;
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
mod tests;
