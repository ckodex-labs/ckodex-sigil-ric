//! Bounded PNG frame splitting, decode validation, and parallel OCR for `VideoAdapter`.

use super::streams::truncated_meta;
use super::*;

impl VideoAdapter {
    pub(super) fn extract_frames(
        &self,
        artifact: &sigil_multimodal::ArtifactRef<'_>,
        frame_ocr: &FrameOcr,
        id: &str,
        properties: &mut Vec<(String, String)>,
        channels: &mut Vec<ExtractedChannel>,
    ) {
        let run = match frame_ocr.frames.run(artifact.bytes) {
            Ok(run) => run,
            Err(err) => {
                properties.push((format!("{id}.stream.frames"), format!("failed: {err}")));
                channels.push(truncated_meta(
                    frame_ocr.frames.identity(&format!("{id}/frames")),
                    format!("frame_extract_failed = {err}\n"),
                ));
                return;
            }
        };
        let mut partial = run.input_unread;
        if partial {
            properties.push((format!("{id}.stream.frames.input"), "partial".to_string()));
        }
        let split = split_png_stream_bounded(&run.output, MAX_FRAMES);
        let (valid_frames, frame_partial) =
            self.process_split_frames(frame_ocr, id, &split.frames, properties, channels);
        partial |= frame_partial || valid_frames == 0 || split.incomplete || split.exceeded_cap;
        if partial {
            properties.push((
                format!("{id}.stream.frames.incomplete"),
                format!("frames={valid_frames} incomplete={partial}"),
            ));
        }
        properties.push((format!("{id}.stream.frames"), valid_frames.to_string()));
        if split.exceeded_cap {
            properties.push((format!("{id}.stream.frames_capped"), MAX_FRAMES.to_string()));
        }
        if partial {
            channels.push(truncated_meta(
                frame_ocr.frames.identity(&format!("{id}/frames-coverage")),
                format!(
                    "frames_processed = {valid_frames}\nframes_capped = {MAX_FRAMES}\nexceeded_cap = {}\n",
                    split.exceeded_cap
                ),
            ));
        }
    }

    fn process_split_frames(
        &self,
        frame_ocr: &FrameOcr,
        id: &str,
        frames: &[&[u8]],
        properties: &mut Vec<(String, String)>,
        channels: &mut Vec<ExtractedChannel>,
    ) -> (usize, bool) {
        if frames.is_empty() {
            return (0, false);
        }
        let workers = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1)
            .clamp(1, 4)
            .min(frames.len());
        let outcomes = if workers <= 1 {
            frames
                .iter()
                .enumerate()
                .map(|(i, png)| self.process_one_frame(frame_ocr, id, i, png))
                .collect()
        } else {
            self.process_frames_parallel(frame_ocr, id, frames, workers)
        };
        fold_frame_outcomes(outcomes, properties, channels)
    }

    fn process_frames_parallel(
        &self,
        frame_ocr: &FrameOcr,
        id: &str,
        frames: &[&[u8]],
        workers: usize,
    ) -> Vec<FrameOutcome> {
        let slots: Vec<std::sync::Mutex<Option<FrameOutcome>>> = (0..frames.len())
            .map(|_| std::sync::Mutex::new(None))
            .collect();
        let next = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                let next = &next;
                let slots = &slots;
                scope.spawn(move || {
                    loop {
                        let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        let Some(png) = frames.get(i) else {
                            break;
                        };
                        let outcome = self.process_one_frame(frame_ocr, id, i, png);
                        if let Ok(mut guard) = slots[i].lock() {
                            *guard = Some(outcome);
                        }
                    }
                });
            }
        });
        slots
            .into_iter()
            .filter_map(|slot| {
                slot.into_inner()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
            })
            .collect()
    }

    fn process_one_frame(
        &self,
        frame_ocr: &FrameOcr,
        id: &str,
        i: usize,
        png: &[u8],
    ) -> FrameOutcome {
        if !is_decodable_png_frame(png) {
            return FrameOutcome {
                valid: false,
                partial: true,
                properties: vec![(
                    format!("{id}.stream.frame_decode[{i}]"),
                    "invalid PNG frame".to_string(),
                )],
                channels: Vec::new(),
            };
        }
        let mut properties = Vec::new();
        let mut channels = Vec::new();
        let partial = self.ocr_one_frame(frame_ocr, id, i, png, &mut properties, &mut channels);
        FrameOutcome {
            valid: true,
            partial,
            properties,
            channels,
        }
    }

    fn ocr_one_frame(
        &self,
        frame_ocr: &FrameOcr,
        id: &str,
        i: usize,
        png: &[u8],
        properties: &mut Vec<(String, String)>,
        channels: &mut Vec<ExtractedChannel>,
    ) -> bool {
        match crate::ocr_tsv::extract_ocr(&frame_ocr.ocr, png, false) {
            Ok(ocr_run) => {
                if !ocr_run.full_text.trim().is_empty() {
                    channels.push(ExtractedChannel {
                        channel_kind: ChannelKind::OcrText,
                        content: ocr_run.full_text,
                        extractor: frame_ocr.ocr.identity(&format!("{id}/frame-ocr[{i}]")),
                        confidence: ocr_run.confidence,
                        truncated: ocr_run.input_unread,
                    });
                }
                ocr_run.input_unread
            }
            Err(err) => {
                properties.push((
                    format!("{id}.stream.frame_ocr[{i}]"),
                    format!("failed: {err}"),
                ));
                true
            }
        }
    }
}

struct FrameOutcome {
    valid: bool,
    partial: bool,
    properties: Vec<(String, String)>,
    channels: Vec<ExtractedChannel>,
}

fn fold_frame_outcomes(
    outcomes: Vec<FrameOutcome>,
    properties: &mut Vec<(String, String)>,
    channels: &mut Vec<ExtractedChannel>,
) -> (usize, bool) {
    let mut valid_frames = 0usize;
    let mut partial = false;
    for outcome in outcomes {
        if outcome.valid {
            valid_frames += 1;
        }
        partial |= outcome.partial;
        properties.extend(outcome.properties);
        channels.extend(outcome.channels);
    }
    (valid_frames, partial)
}

pub(super) struct PngStreamSplit<'a> {
    pub frames: Vec<&'a [u8]>,
    pub incomplete: bool,
    pub exceeded_cap: bool,
}

fn parse_one_png_frame(bytes: &[u8]) -> Option<usize> {
    const PNG_SIG: &[u8; 8] = b"\x89PNG\r\n\x1a\n";
    const IEND_CRC: [u8; 4] = [0xAE, 0x42, 0x60, 0x82];
    if !bytes.starts_with(PNG_SIG) {
        return None;
    }
    let mut pos = PNG_SIG.len();
    let (mut first, mut saw_idat, mut ended_idat) = (true, false, false);
    while pos + 12 <= bytes.len() {
        let raw_len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().ok()?);
        if raw_len > 0x7FFF_FFFF {
            return None;
        }
        let len = raw_len as usize;
        let ctype = &bytes[pos + 4..pos + 8];
        if !ctype.iter().all(u8::is_ascii_alphabetic) {
            return None;
        }
        let next = pos.checked_add(12)?.checked_add(len)?;
        if next > bytes.len() {
            return None;
        }
        if first {
            let data = &bytes[pos + 8..pos + 8 + len];
            if ctype != b"IHDR"
                || len != 13
                || u32::from_be_bytes(data[0..4].try_into().ok()?) == 0
                || u32::from_be_bytes(data[4..8].try_into().ok()?) == 0
            {
                return None;
            }
            first = false;
        } else if ctype == b"IHDR" {
            return None;
        } else if ctype == b"IDAT" {
            if ended_idat {
                return None;
            }
            saw_idat = true;
        } else {
            ended_idat |= saw_idat;
            if ctype == b"IEND" {
                return (saw_idat && len == 0 && bytes[pos + 8..next] == IEND_CRC).then_some(next);
            }
        }
        pos = next;
    }
    None
}

pub(super) fn is_decodable_png_frame(png: &[u8]) -> bool {
    let mut limits = image::Limits::no_limits();
    limits.max_image_width = Some(16_384);
    limits.max_image_height = Some(16_384);
    limits.max_alloc = Some(64 * 1024 * 1024);

    let mut dim_reader =
        image::ImageReader::with_format(std::io::Cursor::new(png), image::ImageFormat::Png);
    dim_reader.limits(limits.clone());
    let Ok((w, h)) = dim_reader.into_dimensions() else {
        return false;
    };
    if w == 0
        || h == 0
        || u64::from(w) * u64::from(h) > crate::preprocess::MAX_RESAMPLE_PIXELS as u64
    {
        return false;
    }
    let mut img_reader =
        image::ImageReader::with_format(std::io::Cursor::new(png), image::ImageFormat::Png);
    img_reader.limits(limits);
    img_reader.decode().is_ok()
}

/// Split a concatenated PNG stream (ffmpeg `image2pipe`) into frames by
/// validating PNG signature and chunk-length TLV framing up to `max_frames`.
pub(super) fn split_png_stream_bounded(bytes: &[u8], max_frames: usize) -> PngStreamSplit<'_> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    let mut incomplete = false;
    let mut exceeded_cap = false;
    while pos < bytes.len() {
        if frames.len() >= max_frames {
            exceeded_cap = true;
            break;
        }
        let Some(frame_len) = parse_one_png_frame(&bytes[pos..]) else {
            incomplete = true;
            break;
        };
        frames.push(&bytes[pos..pos + frame_len]);
        pos += frame_len;
    }
    PngStreamSplit {
        frames,
        incomplete,
        exceeded_cap,
    }
}
