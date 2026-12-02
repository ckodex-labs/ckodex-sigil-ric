use sigil_multimodal::{ChannelKind, ExtractedChannel};
use std::io::Cursor;

/// Estimate duration in seconds from the WAV spec and sample count.
///
/// `hound::WavReader::len()` returns the total number of samples across
/// all channels. To get the frame count (which determines duration), we
/// divide by the channel count.
pub(crate) fn estimate_duration(spec: &hound::WavSpec, sample_count: u32) -> f64 {
    if spec.sample_rate == 0 || spec.channels == 0 {
        return 0.0;
    }
    sample_count as f64 / spec.channels as f64 / spec.sample_rate as f64
}

/// Format facts rendered as `key = value` lines; scanned by the kernel
/// like any other text channel.
pub(crate) fn metadata_channel(
    spec: &hound::WavSpec,
    duration_secs: f64,
    adapter_id: &str,
) -> ExtractedChannel {
    let content = format!(
        "sample_rate = {}\nchannels = {}\nbits_per_sample = {}\nsample_format = {:?}\nduration_secs = {:.3}\n",
        spec.sample_rate, spec.channels, spec.bits_per_sample, spec.sample_format, duration_secs,
    );
    ExtractedChannel {
        channel_kind: ChannelKind::Metadata,
        content,
        extractor: crate::in_process_identity(format!("{adapter_id}/wav-header"), "hound/3.5", &[]),
        confidence: None,
        truncated: false,
    }
}

fn collect_samples<T, I>(
    iter: I,
    declared: usize,
    max_possible: usize,
    map: impl Fn(T) -> f32,
) -> (Vec<f32>, usize)
where
    I: Iterator<Item = std::result::Result<T, hound::Error>>,
{
    let mut samples = Vec::with_capacity(declared.min(max_possible).min(1_048_576));
    let mut dropped = 0usize;
    for r in iter.take(max_possible) {
        match r {
            Ok(s) => samples.push(map(s)),
            Err(_) => {
                dropped = declared.saturating_sub(samples.len()).max(1);
                break;
            }
        }
    }
    if dropped == 0 && declared > samples.len() {
        dropped = declared - samples.len();
    }
    (samples, dropped)
}

/// Read all samples normalized to f32 in -1.0..1.0.
///
/// The sample type must match `spec.sample_format` (hound returns `Err`
/// for every sample on mismatch) and `bits_per_sample` determines the
/// normalization factor — hound does not normalize integer samples
/// (see ruuda/hound#57). Bounds sample iteration against the input byte
/// buffer and stops on the first decode error to prevent crafted headers
/// from amplifying CPU/memory usage.
pub(crate) fn read_samples_f32(
    bytes: &[u8],
    spec: &hound::WavSpec,
    scale: f32,
) -> (Vec<f32>, usize) {
    let reader = match hound::WavReader::new(Cursor::new(bytes)) {
        Ok(reader) => reader,
        Err(_) => return (Vec::new(), 0),
    };
    let declared = reader.len() as usize;
    let bytes_per_sample = (spec.bits_per_sample as usize).div_ceil(8).max(1);
    let max_possible = bytes.len() / bytes_per_sample;
    match spec.sample_format {
        hound::SampleFormat::Float => {
            collect_samples(reader.into_samples::<f32>(), declared, max_possible, |s| s)
        }
        hound::SampleFormat::Int if spec.bits_per_sample > 16 => {
            collect_samples(reader.into_samples::<i32>(), declared, max_possible, |s| {
                s as f32 / scale
            })
        }
        hound::SampleFormat::Int => {
            collect_samples(reader.into_samples::<i16>(), declared, max_possible, |s| {
                s as f32 / scale
            })
        }
    }
}

/// FFT-based subliminal + steganography analysis serialized as JSON for
/// the kernel to consume. `None` when analysis cannot run (e.g. too few
/// samples); `truncated` marks channels built from partial sample data.
pub(crate) fn spectral_channel(
    mono: &[f32],
    spec: &hound::WavSpec,
    adapter_id: &str,
    artifact_digest: &str,
    dropped_samples: usize,
) -> Option<ExtractedChannel> {
    let config = crate::spectral::SpectralConfig::default();
    let report =
        crate::spectral::analyze_spectrum(mono, spec.sample_rate, &config, artifact_digest)?;
    let content = serde_json::to_string_pretty(&report)
        .unwrap_or_else(|_| "spectral_analysis_error".to_string());
    Some(ExtractedChannel {
        channel_kind: ChannelKind::Facts,
        content,
        extractor: crate::in_process_identity(
            format!("{adapter_id}/spectral"),
            "realfft/3.5",
            &[("config", format!("{config:?}"))],
        ),
        confidence: None,
        truncated: dropped_samples > 0,
    })
}
