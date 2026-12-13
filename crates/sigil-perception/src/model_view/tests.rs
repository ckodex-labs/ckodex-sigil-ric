use super::*;

#[test]
fn the_source_budget_rejects_huge_images_before_conversion() {
    assert!(within_source_budget(8_192, 8_192));
    assert!(!within_source_budget(23_170, 23_170), "the 1.5 GiB L8 case");
    assert!(!within_source_budget(u32::MAX, u32::MAX), "no overflow");
}

#[test]
fn replicate_rejects_excessive_ocr_upscale() {
    // 1x100_000 needs factor = 480 -> 480 * 48_000_000 > MAX_RESAMPLE_PIXELS.
    let extreme = Rgb8 {
        width: 1,
        height: 100_000,
        data: vec![0; 100_000 * 3],
    };
    let err = replicate(&extreme, 480).expect_err("upscale budget must fail closed");
    assert!(matches!(err, PerceptionError::ExtractorFailed(_)));
}
