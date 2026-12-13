#![no_main]

use libfuzzer_sys::fuzz_target;
use sigil_multimodal::{ArtifactRef, PerceptionAdapter};
use sigil_perception::ImageAdapter;
use sigil_perception::audio::AudioAdapter;

// `ImageAdapter` and `AudioAdapter` do not implement `Default`, so all optional
// external tool/profile fields are initialized explicitly to `None`.
fuzz_target!(|data: &[u8]| {
    let image = ImageAdapter {
        ocr: None,
        profile: None,
        interpreter: None,
        ocr_min_confidence: None,
    };
    let _ = image.perceive(&ArtifactRef {
        source_id: "fuzz-image".to_string(),
        bytes: data,
        media_type: None,
    });

    let audio = AudioAdapter {
        transcript: None,
        profile: None,
        resampler: None,
    };
    let _ = audio.perceive(&ArtifactRef {
        source_id: "fuzz-audio".to_string(),
        bytes: data,
        media_type: Some("audio/wav".to_string()),
    });
});
