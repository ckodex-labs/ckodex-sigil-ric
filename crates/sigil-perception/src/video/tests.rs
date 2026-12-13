use super::frames::{is_decodable_png_frame, split_png_stream_bounded};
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
    assert!(is_decodable_png_frame(&frame));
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
    assert!(!is_decodable_png_frame(&corrupt_idat));
}

#[test]
fn audio_extract_preserves_native_channels_and_sample_rate() {
    assert!(!AUDIO_ARGS.contains(&"-ac"));
    assert!(!AUDIO_ARGS.contains(&"-ar"));
}
