//! Stream-extraction tests for `VideoAdapter`: fake pinned binaries
//! exercise the real spawn path — no real ffmpeg/tesseract needed. The
//! fake "ffmpeg" branches on the canonical arg sets; the fake "ocr"
//! emits fixed text for every frame it receives.

use sigil_multimodal::{ArtifactRef, ChannelKind};
use sigil_perception::video::{PerceptionAdapter, StreamExtract, VideoAdapter};

/// 16 kHz mono WAV, 100 silent samples (base64).
const WAV_B64: &str = "UklGRuwAAABXQVZFZm10IBAAAAABAAEAgD4AAAB9AAACABAAZGF0YcgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==";
/// Two decodable 1x1 RGB PNG frames (`IHDR` + `IDAT` + `IEND`, base64).
const PNG_B64: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCCiVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGNgYGAAAAAEAAH2FzhVAAAAAElFTkSuQmCC";

fn temp_binary(name: &str, body: &str) -> std::path::PathBuf {
    let path = std::env::temp_dir().join(format!("sigil-video-{name}-{}", std::process::id()));
    std::fs::write(&path, body).expect("write");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = std::fs::metadata(&path).expect("meta").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).expect("chmod");
    }
    path
}

fn fixture() -> Vec<u8> {
    std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/tiny_av.mp4"
    ))
    .expect("fixture")
}

fn artifact(bytes: &[u8]) -> ArtifactRef<'_> {
    ArtifactRef {
        source_id: "vid".to_string(),
        bytes,
        media_type: Some("video/mp4".to_string()),
    }
}

#[test]
fn stream_extract_pipes_audio_and_frames() {
    let ffmpeg = temp_binary(
        "ffmpeg-ok",
        &format!(
            "#!/bin/sh\ncat >/dev/null\ncase \"$*\" in\n  *wav*) echo '{WAV_B64}' | base64 -d ;;\n  *image2pipe*) echo '{PNG_B64}' | base64 -d ;;\n  *srt*) echo '1\n00:00:00,000 --> 00:00:00,800\nsubtitle text\n' ;;\nesac\n"
        ),
    );
    let ocr = temp_binary("ocr-ok", "#!/bin/sh\ncat >/dev/null\necho 'frame text'\n");
    let extract =
        StreamExtract::pin(ffmpeg.clone(), Some((ocr.clone(), Vec::new())), None).expect("pin");
    let adapter = VideoAdapter {
        stream_extract: Some(extract),
    };
    let bytes = fixture();
    let report = adapter.perceive(&artifact(&bytes)).expect("perceive");

    let frames: Vec<_> = report
        .channels
        .iter()
        .filter(|c| c.extractor.name.contains("frame-ocr"))
        .collect();
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].channel_kind, ChannelKind::OcrText);
    assert_eq!(frames[0].content.trim(), "frame text");
    assert!(
        report
            .channels
            .iter()
            .any(|c| c.extractor.name.contains("sigil-perception/audio"))
    );
    let captions: Vec<_> = report
        .channels
        .iter()
        .filter(|c| c.channel_kind == ChannelKind::Caption)
        .collect();
    assert_eq!(captions.len(), 1);
    assert!(captions[0].content.contains("subtitle text"));
    assert!(captions[0].extractor.name.ends_with("/subtitles"));
    assert!(
        report
            .properties
            .iter()
            .any(|(k, v)| k.ends_with("stream.frames") && v == "2")
    );
    assert!(
        report
            .properties
            .iter()
            .any(|(k, _)| k.ends_with("stream.audio.channels"))
    );
    let _ = std::fs::remove_file(ffmpeg);
    let _ = std::fs::remove_file(ocr);
}

#[test]
fn stream_extract_failures_degrade_to_properties() {
    let ffmpeg = temp_binary("ffmpeg-fail", "#!/bin/sh\nexit 1\n");
    let ocr = temp_binary("ocr-fail", "#!/bin/sh\nexit 1\n");
    let extract =
        StreamExtract::pin(ffmpeg.clone(), Some((ocr.clone(), Vec::new())), None).expect("pin");
    let adapter = VideoAdapter {
        stream_extract: Some(extract),
    };
    let bytes = fixture();
    let report = adapter.perceive(&artifact(&bytes)).expect("perceive");

    assert!(
        report
            .properties
            .iter()
            .any(|(k, v)| k.ends_with("stream.audio") && v.starts_with("failed:"))
    );
    assert!(
        report
            .properties
            .iter()
            .any(|(k, v)| k.ends_with("stream.frames") && v.starts_with("failed:"))
    );
    assert!(
        report
            .properties
            .iter()
            .any(|(k, v)| k.ends_with("stream.subtitles") && v.starts_with("failed:"))
    );
    // Extraction failure never loses the container report itself.
    assert!(
        report
            .channels
            .iter()
            .any(|c| c.channel_kind == ChannelKind::Metadata)
    );
    let _ = std::fs::remove_file(ffmpeg);
    let _ = std::fs::remove_file(ocr);
}

#[test]
fn empty_or_trailing_png_stream_marks_frames_truncated() {
    let ffmpeg = temp_binary(
        "ffmpeg-empty-frames",
        &format!(
            "#!/bin/sh\ncat >/dev/null\ncase \"$*\" in\n  *wav*) echo '{WAV_B64}' | base64 -d ;;\n  *image2pipe*) printf 'partial-png-bytes' ;;\n  *srt*) ;;\nesac\n"
        ),
    );
    let ocr = temp_binary("ocr-empty-frames", "#!/bin/sh\ncat >/dev/null\n");
    let extract =
        StreamExtract::pin(ffmpeg.clone(), Some((ocr.clone(), Vec::new())), None).expect("pin");
    let adapter = VideoAdapter {
        stream_extract: Some(extract),
    };
    let bytes = fixture();
    let report = adapter.perceive(&artifact(&bytes)).expect("perceive");
    assert!(
        report
            .properties
            .iter()
            .any(|(k, _)| k.ends_with("stream.frames.incomplete"))
    );
    assert!(
        report
            .channels
            .iter()
            .any(|c| c.truncated && c.extractor.name.ends_with("/frames-coverage"))
    );
    let _ = std::fs::remove_file(ffmpeg);
    let _ = std::fs::remove_file(ocr);
}

#[test]
fn corrupt_idat_png_frame_fails_decode_before_ocr_and_marks_incomplete() {
    // Real 1x1 PNG with valid IHDR CRC, corrupted deflate payload + valid IDAT CRC, and valid IEND.
    let corrupt_b64 =
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAACElEQVR4nP///////0mOh0kAAAAASUVORK5CYII=";
    let ffmpeg = temp_binary(
        "ffmpeg-corrupt-frame",
        &format!(
            "#!/bin/sh\ncat >/dev/null\ncase \"$*\" in\n  *wav*) echo '{WAV_B64}' | base64 -d ;;\n  *image2pipe*) echo '{corrupt_b64}' | base64 -d ;;\n  *srt*) ;;\nesac\n"
        ),
    );
    let ocr = temp_binary(
        "ocr-corrupt-frame",
        "#!/bin/sh\ncat >/dev/null\necho 'should not run'\n",
    );
    let extract =
        StreamExtract::pin(ffmpeg.clone(), Some((ocr.clone(), Vec::new())), None).expect("pin");
    let adapter = VideoAdapter {
        stream_extract: Some(extract),
    };
    let bytes = fixture();
    let report = adapter.perceive(&artifact(&bytes)).expect("perceive");
    assert!(
        report
            .properties
            .iter()
            .any(|(k, v)| k.ends_with("stream.frames") && v == "0")
    );
    assert!(
        report
            .properties
            .iter()
            .any(|(k, v)| k.ends_with("stream.frame_decode[0]") && v.contains("invalid"))
    );
    assert!(
        !report
            .channels
            .iter()
            .any(|c| c.extractor.name.contains("frame-ocr"))
    );
    assert!(
        report
            .channels
            .iter()
            .any(|c| c.truncated && c.extractor.name.ends_with("/frames-coverage"))
    );
    let _ = std::fs::remove_file(ffmpeg);
    let _ = std::fs::remove_file(ocr);
}

fn png_crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn tagged_png_frame(tag: &str) -> Vec<u8> {
    // 1x1 RGB PNG (IHDR + IDAT + IEND) with an added tEXt chunk before IDAT.
    const ONE_BY_ONE: &[u8] = &[
        0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x0C, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0x63, 0x60,
        0x60, 0x60, 0x00, 0x00, 0x00, 0x04, 0x00, 0x01, 0xF6, 0x17, 0x38, 0x55, 0x00, 0x00, 0x00,
        0x00, 0x49, 0x45, 0x4E, 0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let split_at = 8 + 25; // PNG signature + IHDR chunk
    let data = format!("Comment\0{tag}");
    let mut chunk = Vec::with_capacity(4 + 4 + data.len() + 4);
    chunk.extend_from_slice(&(data.len() as u32).to_be_bytes());
    chunk.extend_from_slice(b"tEXt");
    chunk.extend_from_slice(data.as_bytes());
    let crc = png_crc32(&chunk[4..]);
    chunk.extend_from_slice(&crc.to_be_bytes());

    let mut out = Vec::with_capacity(ONE_BY_ONE.len() + chunk.len());
    out.extend_from_slice(&ONE_BY_ONE[..split_at]);
    out.extend_from_slice(&chunk);
    out.extend_from_slice(&ONE_BY_ONE[split_at..]);
    out
}

fn b64_encode(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn concurrent_stream_extraction_preserves_canonical_order_under_skewed_latencies() {
    // Subtitles return immediately, frames sleep 0.06s, audio sleeps 0.15s:
    // completion order is reversed, yet merged output must remain audio -> frames -> subtitles.
    let ffmpeg = temp_binary(
        "ffmpeg-skewed",
        &format!(
            "#!/bin/sh\ncat >/dev/null\ncase \"$*\" in\n  *wav*) sleep 0.15; echo '{WAV_B64}' | base64 -d ;;\n  *image2pipe*) sleep 0.06; echo '{PNG_B64}' | base64 -d ;;\n  *srt*) echo '1\n00:00:00,000 --> 00:00:00,800\nsubtitle text\n' ;;\nesac\n"
        ),
    );
    let ocr = temp_binary(
        "ocr-skewed",
        "#!/bin/sh\ncat >/dev/null\necho 'frame text'\n",
    );
    let extract =
        StreamExtract::pin(ffmpeg.clone(), Some((ocr.clone(), Vec::new())), None).expect("pin");
    let adapter = VideoAdapter {
        stream_extract: Some(extract),
    };
    let bytes = fixture();
    let baseline = adapter.perceive(&artifact(&bytes)).expect("baseline");
    let repeat = adapter.perceive(&artifact(&bytes)).expect("repeat");
    assert_eq!(baseline, repeat);

    let prop_pos = |suffix: &str| {
        baseline
            .properties
            .iter()
            .position(|(k, _)| k.ends_with(suffix))
            .expect(suffix)
    };
    assert!(prop_pos("stream.audio.channels") < prop_pos("stream.frames"));
    assert!(prop_pos("stream.frames") < prop_pos("stream.subtitle_beyond_inventory"));

    let chan_pos = |needle: &str| {
        baseline
            .channels
            .iter()
            .position(|c| c.extractor.name.contains(needle))
            .expect(needle)
    };
    assert!(chan_pos("sigil-perception/audio") < chan_pos("frame-ocr[0]"));
    assert!(chan_pos("frame-ocr[0]") < chan_pos("frame-ocr[1]"));
    assert!(chan_pos("frame-ocr[1]") < chan_pos("/subtitles"));

    let _ = std::fs::remove_file(ffmpeg);
    let _ = std::fs::remove_file(ocr);
}

fn multiframe_stream_b64() -> String {
    let corrupt = [
        0x89u8, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A, 0x00, 0x00, 0x00, 0x0D, 0x49, 0x48, 0x44,
        0x52, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x02, 0x00, 0x00, 0x00, 0x90,
        0x77, 0x53, 0xDE, 0x00, 0x00, 0x00, 0x08, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9C, 0xFF, 0xFF,
        0xFF, 0xFF, 0xFF, 0xFF, 0x49, 0x8E, 0x87, 0x49, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4E,
        0x44, 0xAE, 0x42, 0x60, 0x82,
    ];
    let mut stream = Vec::new();
    for i in 0..8usize {
        if i == 3 {
            stream.extend_from_slice(&corrupt);
        } else {
            stream.extend_from_slice(&tagged_png_frame(&format!("SIGILFRAME{i}")));
        }
    }
    b64_encode(&stream)
}

fn assert_multiframe_report(baseline: &sigil_perception::video::PerceptionReport) {
    let ocr_channels: Vec<_> = baseline
        .channels
        .iter()
        .filter(|c| c.extractor.name.contains("frame-ocr["))
        .collect();
    let expected_indices = [0usize, 1, 2, 4, 6, 7];
    assert_eq!(ocr_channels.len(), expected_indices.len());
    for (chan, idx) in ocr_channels.iter().zip(expected_indices) {
        assert!(chan.extractor.name.ends_with(&format!("frame-ocr[{idx}]")));
        assert_eq!(chan.content.trim(), format!("SIGILFRAME{idx}"));
    }
    let decode_pos = baseline
        .properties
        .iter()
        .position(|(k, _)| k.ends_with("stream.frame_decode[3]"))
        .expect("decode[3]");
    let ocr_err_pos = baseline
        .properties
        .iter()
        .position(|(k, _)| k.ends_with("stream.frame_ocr[5]"))
        .expect("ocr[5]");
    assert!(decode_pos < ocr_err_pos);
    assert!(
        baseline
            .properties
            .iter()
            .any(|(k, v)| k.ends_with("stream.frames") && v == "7")
    );
    assert!(
        baseline
            .properties
            .iter()
            .any(|(k, _)| k.ends_with("stream.frames.incomplete"))
    );
}

#[test]
fn parallel_multi_frame_ocr_preserves_ascending_frame_order_and_flags() {
    let stream_b64 = multiframe_stream_b64();
    let ffmpeg = temp_binary(
        "ffmpeg-multiframe",
        &format!(
            "#!/bin/sh\ncat >/dev/null\ncase \"$*\" in\n  *wav*) echo '{WAV_B64}' | base64 -d ;;\n  *image2pipe*) echo '{stream_b64}' | base64 -d ;;\n  *srt*) ;;\nesac\n"
        ),
    );
    let ocr = temp_binary(
        "ocr-multiframe",
        "#!/bin/sh\ntag=$(LC_ALL=C tr -cd '[:alnum:]' | grep -o 'SIGILFRAME[0-9]*' | head -n 1)\nif [ \"$tag\" = \"SIGILFRAME5\" ]; then exit 1; fi\necho \"$tag\"\n",
    );
    let extract =
        StreamExtract::pin(ffmpeg.clone(), Some((ocr.clone(), Vec::new())), None).expect("pin");
    let adapter = VideoAdapter {
        stream_extract: Some(extract),
    };
    let bytes = fixture();
    let baseline = adapter.perceive(&artifact(&bytes)).expect("baseline");
    for _ in 0..3 {
        assert_eq!(
            baseline,
            adapter.perceive(&artifact(&bytes)).expect("repeat")
        );
    }
    assert_multiframe_report(&baseline);
    let _ = std::fs::remove_file(ffmpeg);
    let _ = std::fs::remove_file(ocr);
}
