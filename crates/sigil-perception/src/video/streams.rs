//! Stream extraction for `VideoAdapter` — pinned external demux pipes.
//! See `../video.rs` for the adapter contract and `StreamExtract` pinning.

use super::*;

impl VideoAdapter {
    /// Demux the container through the pinned pipes; each stream becomes
    /// channels via the owning modality adapter. Pipe failures degrade to
    /// a named property — never a panic, never a silent skip.
    pub(super) fn extract_streams(
        &self,
        artifact: &sigil_multimodal::ArtifactRef<'_>,
        extract: &StreamExtract,
        subtitle_tracks: usize,
        properties: &mut Vec<(String, String)>,
        channels: &mut Vec<ExtractedChannel>,
    ) {
        let id = self.adapter_id();
        let mut audio_out = (Vec::new(), Vec::new());
        let mut frames_out = (Vec::new(), Vec::new());
        let mut subtitles_out = (Vec::new(), Vec::new());

        std::thread::scope(|scope| {
            if let Some(pipe) = &extract.audio {
                let out = &mut audio_out;
                scope.spawn(move || {
                    self.extract_audio(artifact, pipe, extract, id, &mut out.0, &mut out.1);
                });
            }
            if let Some(frame_ocr) = &extract.frames {
                let out = &mut frames_out;
                scope.spawn(move || {
                    self.extract_frames(artifact, frame_ocr, id, &mut out.0, &mut out.1);
                });
            }
            if let Some(pipe) = &extract.subtitles {
                let out = &mut subtitles_out;
                scope.spawn(move || {
                    self.extract_subtitles(
                        artifact,
                        pipe,
                        subtitle_tracks,
                        id,
                        &mut out.0,
                        &mut out.1,
                    );
                });
            }
        });

        for (props, chans) in [audio_out, frames_out, subtitles_out] {
            properties.extend(props);
            channels.extend(chans);
        }
    }

    fn extract_subtitles(
        &self,
        artifact: &sigil_multimodal::ArtifactRef<'_>,
        pipe: &crate::ExternalPipe,
        subtitle_tracks: usize,
        id: &str,
        properties: &mut Vec<(String, String)>,
        channels: &mut Vec<ExtractedChannel>,
    ) {
        match pipe.run(artifact.bytes) {
            Ok(run) if !run.output.is_empty() => {
                let truncated = run.input_unread;
                match String::from_utf8(run.output) {
                    Ok(text) => {
                        channels.push(ExtractedChannel {
                            channel_kind: ChannelKind::Caption,
                            content: text,
                            extractor: pipe.identity(&format!("{id}/subtitles")),
                            confidence: None,
                            truncated,
                        });
                        if subtitle_tracks == 0 {
                            properties.push((
                                format!("{id}.stream.subtitle_beyond_inventory"),
                                "yes".to_string(),
                            ));
                        }
                    }
                    Err(_) => {
                        properties.push((format!("{id}.stream.subtitles"), "non-utf8".to_string()));
                        channels.push(truncated_meta(
                            pipe.identity(&format!("{id}/subtitles")),
                            "subtitles_decode = non-utf8\n".to_string(),
                        ));
                    }
                }
            }
            Ok(_) => properties.push((format!("{id}.stream.subtitles"), "absent".to_string())),
            Err(err) => {
                properties.push((format!("{id}.stream.subtitles"), format!("failed: {err}")));
                channels.push(truncated_meta(
                    pipe.identity(&format!("{id}/subtitles")),
                    format!("subtitles_extract_failed = {err}\n"),
                ));
            }
        }
    }

    fn extract_audio(
        &self,
        artifact: &sigil_multimodal::ArtifactRef<'_>,
        pipe: &crate::ExternalPipe,
        extract: &StreamExtract,
        id: &str,
        properties: &mut Vec<(String, String)>,
        channels: &mut Vec<ExtractedChannel>,
    ) {
        let run = match pipe.run(artifact.bytes) {
            Ok(run) => run,
            Err(err) => {
                properties.push((format!("{id}.stream.audio"), format!("failed: {err}")));
                channels.push(truncated_meta(
                    pipe.identity(&format!("{id}/audio")),
                    format!("audio_extract_failed = {err}\n"),
                ));
                return;
            }
        };
        if run.output.is_empty() {
            properties.push((format!("{id}.stream.audio"), "absent".to_string()));
            return;
        }
        let partial_input = run.input_unread;
        if partial_input {
            properties.push((format!("{id}.stream.audio.input"), "partial".to_string()));
        }
        let wav = wav_patch_streamed_sizes(run.output);
        self.decode_audio_wav(
            artifact,
            pipe,
            extract,
            id,
            &wav,
            partial_input,
            properties,
            channels,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_audio_wav(
        &self,
        artifact: &sigil_multimodal::ArtifactRef<'_>,
        pipe: &crate::ExternalPipe,
        extract: &StreamExtract,
        id: &str,
        wav: &[u8],
        partial_input: bool,
        properties: &mut Vec<(String, String)>,
        channels: &mut Vec<ExtractedChannel>,
    ) {
        let adapter = crate::audio::AudioAdapter {
            resampler: None,
            transcript: extract.transcript.clone(),
            profile: None,
        };
        let sub = sigil_multimodal::ArtifactRef {
            source_id: format!("{}:audio", artifact.source_id),
            bytes: wav,
            media_type: Some("audio/wav".to_string()),
        };
        match adapter.perceive(&sub) {
            Ok(mut report) => {
                properties.push((
                    format!("{id}.stream.audio.channels"),
                    report.channels.len().to_string(),
                ));
                if partial_input {
                    report.channels.iter_mut().for_each(|c| c.truncated = true);
                }
                channels.extend(report.channels);
            }
            Err(err) => {
                properties.push((format!("{id}.stream.audio"), format!("decode: {err}")));
                channels.push(truncated_meta(
                    pipe.identity(&format!("{id}/audio")),
                    format!("audio_decode_failed = {err}\n"),
                ));
            }
        }
    }
}

pub(super) fn truncated_meta(
    extractor: sigil_multimodal::ExtractorIdentity,
    content: String,
) -> ExtractedChannel {
    ExtractedChannel {
        channel_kind: ChannelKind::Metadata,
        content,
        extractor,
        confidence: None,
        truncated: true,
    }
}

/// ffmpeg's streamed WAV leaves the RIFF and `data` chunk sizes at
/// `0xFFFFFFFF` (unknown until close), which hound rejects. Walk the
/// chunk table and patch both to the real byte counts.
fn wav_patch_streamed_sizes(mut wav: Vec<u8>) -> Vec<u8> {
    if wav.len() < 12 || &wav[0..4] != b"RIFF" {
        return wav;
    }
    if wav[4..8] == [0xff; 4] {
        let size = (wav.len() - 8) as u32;
        wav[4..8].copy_from_slice(&size.to_le_bytes());
    }
    let mut pos = 12;
    while pos + 8 <= wav.len() {
        let tag = &wav[pos..pos + 4];
        let size = u32::from_le_bytes(wav[pos + 4..pos + 8].try_into().unwrap_or_default());
        if tag == b"data" && size == u32::MAX {
            let real = (wav.len() - pos - 8) as u32;
            wav[pos + 4..pos + 8].copy_from_slice(&real.to_le_bytes());
            break;
        }
        // Chunks are word-aligned; a streamed size means "to EOF".
        let advance = if size == u32::MAX {
            break;
        } else {
            8 + size as usize + (size as usize & 1)
        };
        pos += advance;
    }
    wav
}
