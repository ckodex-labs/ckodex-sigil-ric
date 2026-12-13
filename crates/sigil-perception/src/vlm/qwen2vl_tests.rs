use super::*;

fn test_interpreter() -> Qwen2VlInterpreter {
    let tokenizer_json = serde_json::json!({
        "normalizer": { "type": "NFC" },
        "pre_tokenizer": {
            "type": "Sequence",
            "pretokenizers": [
                { "type": "Split", "behavior": "Isolated", "invert": false, "pattern": { "Regex": "\\S+" } },
                { "type": "ByteLevel", "add_prefix_space": false, "use_regex": false }
            ]
        },
        "added_tokens": [],
        "model": {
            "type": "BPE",
            "byte_fallback": false,
            "vocab": { "a": 0 },
            "merges": []
        }
    });
    let bpe =
        ByteLevelBpe::from_tokenizer_json(tokenizer_json.to_string().as_bytes()).expect("bpe");
    Qwen2VlInterpreter {
        bpe,
        vision_start: 1,
        vision_end: 2,
        image_pad: 3,
        processor: ProcessorConfig {
            patch_size: 14,
            temporal_patch_size: 2,
            merge_size: 2,
            min_pixels: 3136,
            max_pixels: 12_845_056,
            image_mean: [0.5, 0.5, 0.5],
            image_std: [0.5, 0.5, 0.5],
        },
        identity: "test".to_string(),
    }
}

#[test]
fn placeholders_reject_overflow_and_oom_grids() {
    let interp = test_interpreter();
    assert_eq!(interp.placeholders([1, 4, 4]).expect("valid grid"), 4);
    assert!(matches!(
        interp.placeholders([u64::MAX, 2, 2]),
        Err(InterpreterError::Grid(_))
    ));
    assert!(matches!(
        interp.placeholders([1, 100_000, 100_000]),
        Err(InterpreterError::Grid(_))
    ));
}

#[test]
fn encode_request_rejects_multi_image_placeholder_overflow() {
    let interp = test_interpreter();
    let near_cap = [1u64, 1_000, 3_200]; // 3_200_000 / 4 = 800_000 (< 1_048_576)
    assert!(interp.placeholders(near_cap).is_ok());
    let err = interp
        .encode_request(&[
            Part::Image { grid_thw: near_cap },
            Part::Image { grid_thw: near_cap },
        ])
        .expect_err("cumulative placeholders over request cap must fail");
    assert!(matches!(err, InterpreterError::Grid(_)));
}
