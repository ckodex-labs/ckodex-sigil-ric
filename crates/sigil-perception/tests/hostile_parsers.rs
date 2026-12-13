use sigil_multimodal::{ArtifactRef, ChannelKind, PerceptionAdapter};
use sigil_perception::{
    ImageAdapter, audio::AudioAdapter, document::DocumentAdapter, video::VideoAdapter,
};
use std::panic::AssertUnwindSafe;
use std::time::{Duration, Instant};

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, bound: usize) -> usize {
        if bound == 0 {
            return 0;
        }
        (self.next_u64() % bound as u64) as usize
    }

    fn mutate_bytes(&mut self, seed: &[u8], max_len: usize) -> Vec<u8> {
        let mut out = seed.to_vec();
        if out.is_empty() {
            let len = self.next_usize(max_len.max(1));
            out = (0..len).map(|_| self.next_u64() as u8).collect();
            return out;
        }
        let ops = 1 + self.next_usize(8);
        for _ in 0..ops {
            match self.next_usize(4) {
                0 if !out.is_empty() => {
                    let idx = self.next_usize(out.len());
                    out[idx] ^= (self.next_u64() as u8).max(1);
                }
                1 if out.len() > 2 => {
                    let cut = 1 + self.next_usize(out.len() - 1);
                    out.truncate(cut);
                }
                2 if out.len() < max_len => {
                    let idx = self.next_usize(out.len());
                    out.insert(idx, self.next_u64() as u8);
                }
                _ => {
                    let append_len = self.next_usize(24);
                    for _ in 0..append_len {
                        if out.len() < max_len {
                            out.push(self.next_u64() as u8);
                        }
                    }
                }
            }
        }
        out
    }
}

fn image_adapter() -> ImageAdapter {
    ImageAdapter {
        ocr: None,
        profile: None,
        interpreter: None,
        ocr_min_confidence: None,
    }
}

fn audio_adapter() -> AudioAdapter {
    AudioAdapter {
        transcript: None,
        profile: None,
        resampler: None,
    }
}

fn run_no_panic<A: PerceptionAdapter>(adapter: &A, id: &str, bytes: &[u8], media: Option<&str>) {
    let artifact = ArtifactRef {
        source_id: id.to_string(),
        bytes,
        media_type: media.map(str::to_string),
    };
    let res = std::panic::catch_unwind(AssertUnwindSafe(|| adapter.perceive(&artifact)));
    assert!(res.is_ok(), "adapter panicked on hostile input {id}");
}

fn build_nested_pdf(depth: usize, use_dict: bool) -> Vec<u8> {
    let mut pdf = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog /K ".to_vec();
    let (open, close): (&[u8], &[u8]) = if use_dict {
        (b"<<", b">>")
    } else {
        (b"[", b"]")
    };
    for _ in 0..depth {
        pdf.extend_from_slice(open);
    }
    pdf.extend_from_slice(b" 0 ");
    for _ in 0..depth {
        pdf.extend_from_slice(close);
    }
    pdf.extend_from_slice(b" >>\nendobj\n%%EOF\n");
    pdf
}

fn build_cyclic_pdf() -> Vec<u8> {
    b"%PDF-1.4\n\
1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n\
2 0 obj\n<< /Type /Pages /Kids [3 0 R 2 0 R] /Count 1 /Parent 3 0 R >>\nendobj\n\
3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Resources << /XObject << /X1 3 0 R >> >> >>\nendobj\n\
4 0 obj\n<< /Length 99999999 /Filter /FlateDecode >>\nstream\n\x78\x9c\xff\xff\xff\nendstream\nendobj\n\
xref\n0 5\n0000000000 65535 f \ntrailer\n<< /Size 5 /Root 1 0 R >>\nstartxref\n0\n%%EOF\n"
        .to_vec()
}

fn build_truncated_pdf_streams() -> Vec<Vec<u8>> {
    vec![
        b"%PDF-1.5\n1 0 obj\n<< /Length 5000000 >>\nstream\nBT (hello".to_vec(),
        b"%PDF-1.5\n1 0 obj\n<< /Length -1 /Filter /FlateDecode >>\nstream\nabc\nendstream"
            .to_vec(),
        b"%PDF-1.5\n\x00\xff\xfe\xfd%EOF".to_vec(),
        b"%PDF-".to_vec(),
    ]
}

fn png_chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(data);
    out.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
    out
}

fn build_hostile_png(width: u32, height: u32, extra_idat: &[u8]) -> Vec<u8> {
    let mut out = vec![137, 80, 78, 71, 13, 10, 26, 10];
    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&width.to_be_bytes());
    ihdr.extend_from_slice(&height.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    out.extend(png_chunk(b"IHDR", &ihdr));
    if !extra_idat.is_empty() {
        out.extend(png_chunk(b"IDAT", extra_idat));
    }
    out.extend(png_chunk(b"IEND", &[]));
    out
}

fn build_jpeg_with_exif_ifd_loop() -> Vec<u8> {
    // Little-endian TIFF header where IFD0 next-IFD pointer loops back to offset 8.
    let mut tiff = Vec::new();
    tiff.extend_from_slice(b"II*\0");
    tiff.extend_from_slice(&8u32.to_le_bytes()); // offset to IFD0
    tiff.extend_from_slice(&1u16.to_le_bytes()); // 1 entry
    tiff.extend_from_slice(&0x8769u16.to_le_bytes()); // ExifIFDPointer tag
    tiff.extend_from_slice(&4u16.to_le_bytes()); // LONG
    tiff.extend_from_slice(&1u32.to_le_bytes()); // count
    tiff.extend_from_slice(&8u32.to_le_bytes()); // points back to IFD0
    tiff.extend_from_slice(&8u32.to_le_bytes()); // next IFD = IFD0 (loop!)

    let mut app1 = b"Exif\0\0".to_vec();
    app1.extend_from_slice(&tiff);
    let seg_len = (app1.len() + 2) as u16;
    let mut jpeg = vec![0xFF, 0xD8, 0xFF, 0xE1];
    jpeg.extend_from_slice(&seg_len.to_be_bytes());
    jpeg.extend_from_slice(&app1);
    jpeg.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x0B, 8, 0, 1, 0, 1, 1, 1, 0x11, 0]);
    jpeg.extend_from_slice(&[0xFF, 0xD9]);
    jpeg
}

fn build_hostile_wav(
    channels: u16,
    sample_rate: u32,
    bits: u16,
    data_len: u32,
    fmt: u16,
) -> Vec<u8> {
    let mut wav = Vec::new();
    wav.extend_from_slice(b"RIFF");
    wav.extend_from_slice(&(36u32.saturating_add(data_len)).to_le_bytes());
    wav.extend_from_slice(b"WAVE");
    wav.extend_from_slice(b"fmt ");
    wav.extend_from_slice(&16u32.to_le_bytes());
    wav.extend_from_slice(&fmt.to_le_bytes());
    wav.extend_from_slice(&channels.to_le_bytes());
    wav.extend_from_slice(&sample_rate.to_le_bytes());
    let byte_rate = sample_rate
        .saturating_mul(u32::from(channels))
        .saturating_mul(u32::from(bits) / 8);
    wav.extend_from_slice(&byte_rate.to_le_bytes());
    let align = channels.saturating_mul(bits / 8);
    wav.extend_from_slice(&align.to_le_bytes());
    wav.extend_from_slice(&bits.to_le_bytes());
    wav.extend_from_slice(b"data");
    wav.extend_from_slice(&data_len.to_le_bytes());
    wav.extend_from_slice(&[0u8; 32]);
    wav
}

fn mp4_box(size: u32, kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

fn build_hostile_mp4_cases() -> Vec<Vec<u8>> {
    let mut ext64_zero = mp4_box(1, b"moov", &0u64.to_be_bytes());
    ext64_zero.extend_from_slice(&mp4_box(8, b"trak", &[]));
    let mut ext64_max = mp4_box(1, b"ftyp", &u64::MAX.to_be_bytes());
    ext64_max.extend_from_slice(b"isom\0\0\0\0");
    let mut zero_loop = mp4_box(20, b"ftyp", b"isom\0\0\0\0isom");
    zero_loop.extend_from_slice(&mp4_box(0, b"moov", &mp4_box(0, b"trak", &[])));

    vec![
        mp4_box(0, b"ftyp", b"isom"),
        mp4_box(u32::MAX, b"moov", b"bad"),
        ext64_zero,
        ext64_max,
        zero_loop,
        mp4_box(1, b"moov", &1u64.to_be_bytes()),
        b"\x00\x00\x00\x04ftyp".to_vec(),
    ]
}

#[test]
fn hostile_pdf_nesting_cycles_and_truncated_streams_fail_closed() {
    let doc = DocumentAdapter::default();
    for depth in [65usize, 128, 512, 1024] {
        for use_dict in [false, true] {
            let pdf = build_nested_pdf(depth, use_dict);
            let report = doc
                .perceive(&ArtifactRef {
                    source_id: format!("nested-{depth}-{use_dict}"),
                    bytes: &pdf,
                    media_type: Some("application/pdf".to_string()),
                })
                .expect("nested PDF must return guarded report");
            assert!(
                report
                    .properties
                    .iter()
                    .any(|(k, v)| k.ends_with(".pdf_nesting_guard") && v == "rejected")
            );
            assert_eq!(report.channels[0].channel_kind, ChannelKind::Metadata);
            assert!(report.channels[0].truncated);
        }
    }
    run_no_panic(
        &doc,
        "cyclic-pdf",
        &build_cyclic_pdf(),
        Some("application/pdf"),
    );
    for (idx, stream) in build_truncated_pdf_streams().iter().enumerate() {
        run_no_panic(
            &doc,
            &format!("trunc-{idx}"),
            stream,
            Some("application/pdf"),
        );
    }
}

#[test]
fn hostile_images_and_exif_loops_do_not_panic_or_hang() {
    let img = image_adapter();
    let cases = [
        build_hostile_png(0, 10, &[]),
        build_hostile_png(10, 0, &[]),
        build_hostile_png(u32::MAX, u32::MAX, &[]),
        build_hostile_png(20_000, 20_000, &[]),
        build_hostile_png(4, 4, &[0x78, 0x9C, 0xFF, 0xFF, 0x00]),
        build_jpeg_with_exif_ifd_loop(),
        vec![0xFF, 0xD8, 0xFF, 0xD9],
        vec![0xFF, 0xD8, 0xFF, 0xC0, 0x00, 0x0B, 8, 0, 0, 0, 0, 1],
        vec![137, 80, 78, 71, 13, 10, 26, 10],
        Vec::new(),
    ];
    let start = Instant::now();
    for (idx, bytes) in cases.iter().enumerate() {
        run_no_panic(&img, &format!("img-{idx}"), bytes, None);
    }
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn hostile_wav_and_mp4_containers_do_not_panic_or_amplify() {
    let audio = audio_adapter();
    let wav_cases = [
        Vec::new(),
        b"RIFF\xff\xff\xff\xffWAVEfmt ".to_vec(),
        build_hostile_wav(0, 44_100, 16, 64, 1),
        build_hostile_wav(2, 0, 16, 64, 1),
        build_hostile_wav(2, 44_100, 0, 64, 1),
        build_hostile_wav(2, 44_100, 255, u32::MAX, 1),
        build_hostile_wav(64, 48_000, 8, u32::MAX, 3),
    ];
    let start = Instant::now();
    for (idx, wav) in wav_cases.iter().enumerate() {
        run_no_panic(&audio, &format!("wav-{idx}"), wav, Some("audio/wav"));
    }

    let video = VideoAdapter::default();
    for (idx, mp4) in build_hostile_mp4_cases().iter().enumerate() {
        run_no_panic(&video, &format!("mp4-{idx}"), mp4, Some("video/mp4"));
    }
    assert!(start.elapsed() < Duration::from_secs(3));
}

#[test]
fn seeded_deterministic_mutations_across_all_adapters_never_panic() {
    let doc = DocumentAdapter::default();
    let img = image_adapter();
    let audio = audio_adapter();
    let video = VideoAdapter::default();
    let mut rng = SplitMix64(0x9E37_79B9_5167_CAFE);

    let pdf_seed = build_nested_pdf(4, true);
    let png_seed = build_hostile_png(2, 2, &[0x78, 0x9C, 0x03, 0x00, 0x00, 0x00, 0x00, 0x01]);
    let wav_seed = build_hostile_wav(1, 16_000, 16, 32, 1);
    let mp4_seed = mp4_box(16, b"ftyp", b"isom\0\0\0\0");

    let start = Instant::now();
    for i in 0..60 {
        let p = rng.mutate_bytes(&pdf_seed, 512);
        run_no_panic(&doc, &format!("mut-pdf-{i}"), &p, Some("application/pdf"));
        let im = rng.mutate_bytes(&png_seed, 512);
        run_no_panic(&img, &format!("mut-img-{i}"), &im, None);
        let au = rng.mutate_bytes(&wav_seed, 512);
        run_no_panic(&audio, &format!("mut-wav-{i}"), &au, Some("audio/wav"));
        let vi = rng.mutate_bytes(&mp4_seed, 512);
        run_no_panic(&video, &format!("mut-mp4-{i}"), &vi, Some("video/mp4"));
    }
    assert!(start.elapsed() < Duration::from_secs(5));
}
