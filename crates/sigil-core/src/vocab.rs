mod encode;
#[cfg(test)]
mod encode_tests;
mod tables;

use crate::tokenizer_ffi::ZigTokenizer;
use crate::types::{ByteRange, Provenance, TrustLevel};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

#[derive(Clone, Debug)]
pub struct Vocab {
    pub name: String,
    pub unknown_token_id: u32,
    pub(crate) cached_tokenizer: Arc<OnceLock<(String, Arc<ZigTokenizer>)>>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EncodedToken {
    pub token_id: u32,
    pub text: String,
    pub byte_range: ByteRange,
    pub provenance: Provenance,
    pub trust_level: TrustLevel,
    pub normalized: bool,
    pub boundary: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub enum SpecialTokenMode {
    #[default]
    Disallow,
    AllowAll,
    AllowOnly(HashSet<String>),
}

#[derive(Clone, Copy)]
pub(crate) struct MaterializationContext<'a> {
    pub(crate) text: &'a str,
    pub(crate) base_offset: usize,
    pub(crate) provenance: Provenance,
    pub(crate) trust_level: TrustLevel,
    pub(crate) normalized: bool,
    pub(crate) boundary: bool,
}

#[cfg(test)]
mod tests {
    use crate::tokenizer_ffi::tokenizer_for_name;
    use crate::vocab::Vocab;

    #[test]
    fn zig_and_rust_pretokenization_and_bpe_match_across_encodings() {
        let long_piece = "a".repeat(16_384);
        let samples: [&str; 16] = [
            "don't DON'T I'll I'LL",
            "HelloWorld FOOBar FOO",
            "/path/to/file\n\n",
            "   \n  x",
            "  \t  ",
            "\n  ",
            "\r\n  ",
            "   \x1fa",
            "a\x1c\x1d\x1e\x1fb",
            "123456 99",
            "café\u{0301} 中A A中",
            "🚀\n/foo bar",
            "   ",
            "",
            "alpha 's bar\r\nbaz",
            &long_piece,
        ];

        for encoding in ["gpt2", "cl100k_base", "o200k_base"] {
            let vocab = Vocab::tiktoken(encoding);
            let zig = tokenizer_for_name(encoding).expect("zig tokenizer");
            for &sample in &samples {
                let rust_tokens: Vec<(u32, usize, usize)> = vocab
                    .try_encode_text(sample)
                    .expect("rust encode_text")
                    .into_iter()
                    .map(|t| (t.token_id, t.byte_range.start, t.byte_range.end))
                    .collect();
                let zig_tokens: Vec<(u32, usize, usize)> = zig
                    .encode_ordinary(sample)
                    .expect("zig encode_ordinary")
                    .into_iter()
                    .map(|s| (s.token_id, s.start, s.end))
                    .collect();
                assert_eq!(
                    zig_tokens,
                    rust_tokens,
                    "parity mismatch for encoding={encoding} sample={:?}",
                    &sample[..sample.len().min(64)]
                );
            }
        }
    }
}
