use serde::Deserialize;
use sigil_core::{SpecialTokenMode, Vocab};
use std::collections::HashMap;

const GOLDEN_JSON: &str = include_str!("fixtures/tiktoken_parity_golden.json");

#[derive(Debug, Deserialize)]
struct SpecialCase {
    sample: String,
    allowed_all: Vec<u32>,
}

#[derive(Debug, Deserialize)]
struct GoldenFixture {
    schema_version: u32,
    encodings: Vec<String>,
    samples: Vec<String>,
    ordinary: HashMap<String, Vec<Vec<u32>>>,
    special: HashMap<String, Vec<SpecialCase>>,
}

fn load_golden() -> GoldenFixture {
    let fixture: GoldenFixture = serde_json::from_str(GOLDEN_JSON).expect("valid golden json");
    assert_eq!(fixture.schema_version, 1);
    assert_eq!(fixture.encodings, supported_encodings());
    assert!(fixture.samples.len() >= 139);
    fixture
}

#[test]
fn matches_upstream_tiktoken_for_randomized_corpus() {
    let golden = load_golden();

    for encoding in &golden.encodings {
        let vocab = Vocab::tiktoken(encoding.clone());
        let expected = golden
            .ordinary
            .get(encoding)
            .unwrap_or_else(|| panic!("missing oracle outputs for {encoding}"));
        assert_eq!(expected.len(), golden.samples.len());

        for (sample, expected_tokens) in golden.samples.iter().zip(expected.iter()) {
            let actual = vocab
                .encode_text(sample)
                .into_iter()
                .map(|token| token.token_id)
                .collect::<Vec<_>>();
            assert_eq!(
                actual, *expected_tokens,
                "ordinary parity mismatch for {encoding} sample {sample:?}",
            );

            let decoded = vocab.decode(&actual);
            assert_eq!(
                decoded, *sample,
                "decode round-trip mismatch for {encoding} sample {sample:?}",
            );
        }
    }
}

#[test]
fn matches_upstream_tiktoken_special_token_semantics() {
    let golden = load_golden();

    for encoding in &golden.encodings {
        let vocab = Vocab::tiktoken(encoding.clone());
        let cases = golden
            .special
            .get(encoding)
            .unwrap_or_else(|| panic!("missing special cases for {encoding}"));
        assert!(!cases.is_empty());

        for case in cases {
            let disallow = vocab.try_encode(&case.sample);
            assert!(
                disallow.is_err(),
                "expected disallowing specials to fail for {encoding} sample {:?}",
                case.sample
            );

            let actual = vocab
                .encode_with_specials(&case.sample, SpecialTokenMode::AllowAll)
                .into_iter()
                .map(|token| token.token_id)
                .collect::<Vec<_>>();
            assert_eq!(
                actual, case.allowed_all,
                "special-token parity mismatch for {encoding} sample {:?}",
                case.sample
            );
        }
    }
}

fn supported_encodings() -> Vec<String> {
    [
        "gpt2",
        "r50k_base",
        "p50k_base",
        "p50k_edit",
        "cl100k_base",
        "o200k_base",
        "o200k_harmony",
    ]
    .into_iter()
    .map(ToString::to_string)
    .collect()
}
