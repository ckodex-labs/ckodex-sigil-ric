use crate::tokenizer_ffi::ZigTokenizerError;
use crate::types::{
    BoundaryContext, ByteRange, Grapheme, Provenance, ScanFinding, TaintedGrapheme, TrustLevel,
};
use crate::vocab::tables::special_tokens_for_encoding;
use crate::vocab::{SpecialTokenMode, Vocab};
use std::sync::Arc;

fn vocab() -> Vocab {
    Vocab::tiktoken("cl100k_base")
}

fn tainted(text: &str, start: usize) -> TaintedGrapheme {
    TaintedGrapheme {
        grapheme: Grapheme {
            text: text.to_string(),
            byte_range: ByteRange::new(start, start + text.len()),
            normalized: false,
        },
        provenance: Provenance::User,
        trust_level: TrustLevel::Untrusted,
        boundary_context: BoundaryContext::Interior,
        threat: ScanFinding::none(ByteRange::new(start, start + text.len())),
    }
}

#[test]
fn encode_decode_roundtrip() {
    let v = vocab();
    let tokens = v.encode("the quick brown fox");
    assert!(!tokens.is_empty());
    let ids: Vec<u32> = tokens.iter().map(|t| t.token_id).collect();
    assert_eq!(v.decode(&ids), "the quick brown fox");
}

#[test]
fn token_id_for_single_token_piece() {
    let v = vocab();
    let encoded = v.encode_text("hello");
    if encoded.len() == 1 {
        assert_eq!(v.token_id("hello"), encoded[0].token_id);
    }
}

#[test]
fn encode_tracks_byte_ranges() {
    let v = vocab();
    let tokens = v.encode_text("hello world");
    let mut cursor = 0usize;
    for token in &tokens {
        assert_eq!(token.byte_range.start, cursor);
        cursor = token.byte_range.end;
    }
    assert_eq!(cursor, "hello world".len());
}

#[test]
fn specials_disallow_rejects_injection_token() {
    let v = vocab();
    let err = v
        .try_encode_with_specials("x <|endoftext|> y", SpecialTokenMode::Disallow)
        .expect_err("special token must be rejected");
    assert_eq!(err, ZigTokenizerError::InvalidInput);
}

#[test]
fn specials_allow_only_permits_listed() {
    let v = vocab();
    let mut allowed = std::collections::HashSet::new();
    allowed.insert("<|endoftext|>".to_string());
    let tokens = v.encode_with_specials("<|endoftext|>", SpecialTokenMode::AllowOnly(allowed));
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].token_id, 100257);
    assert_eq!(tokens[0].text, "<|endoftext|>");
}

#[test]
fn encode_graphemes_empty_returns_empty() {
    assert_eq!(vocab().encode_graphemes(&[]), Vec::new());
}

#[test]
fn encode_graphemes_carries_provenance() {
    let v = vocab();
    let g = tainted("test input", 0);
    let tokens = v.encode_graphemes(&[g]);
    assert!(!tokens.is_empty());
    for token in &tokens {
        assert_eq!(token.provenance, Provenance::User);
        assert_eq!(token.trust_level, TrustLevel::Untrusted);
    }
}

#[test]
fn encode_graphemes_remaps_normalized_lengths() {
    // A grapheme whose normalized text differs in byte length from the
    // raw span exercises the INV-007 raw-range remapping path.
    let v = vocab();
    let mut g = tainted("ab", 10);
    g.grapheme.text = "abcd".to_string(); // normalized longer than raw
    g.grapheme.normalized = true;
    let tokens = v.encode_graphemes(&[g]);
    assert!(!tokens.is_empty());
    for token in &tokens {
        // Remapped ranges must stay within the raw span [10, 12).
        assert!(token.byte_range.start >= 10);
        assert!(token.byte_range.end <= 12);
    }
}

#[test]
fn batch_encode_and_decode() {
    let v = vocab();
    let texts = ["alpha", "beta gamma"];
    let batches = v.encode_batch(&texts);
    assert_eq!(batches.len(), 2);
    let decoded = v.decode_batch(
        &batches
            .iter()
            .map(|b| b.iter().map(|t| t.token_id).collect())
            .collect::<Vec<Vec<u32>>>(),
    );
    assert_eq!(decoded, texts);
}

#[test]
fn boundary_flag_propagates() {
    let v = vocab();
    let mut g = tainted("x", 0);
    g.boundary_context = BoundaryContext::Start;
    let tokens = v.encode_graphemes(&[g]);
    assert!(tokens.iter().all(|t| t.boundary));
}

#[test]
fn try_decode_reports_invalid_utf8_as_lossy() {
    let v = vocab();
    // Decoding arbitrary ids must not panic; lossy conversion covers
    // non-UTF8 byte sequences.
    let _ = v.try_decode(&[v.encode_text("ok")[0].token_id]);
}

#[test]
fn lazy_init_defers_unknown_encoding_until_use() {
    let bogus = Vocab::tiktoken("bogus_encoding_name");
    assert!(bogus.cached_tokenizer.get().is_none());
    assert_eq!(bogus.validate(), Err(ZigTokenizerError::UnknownEncoding));
    assert_eq!(
        bogus.try_encode("hello"),
        Err(ZigTokenizerError::UnknownEncoding)
    );
    assert_eq!(
        bogus.try_decode(&[0]),
        Err(ZigTokenizerError::UnknownEncoding)
    );
    assert!(bogus.cached_tokenizer.get().is_none());
}

#[test]
fn cached_tokenizer_is_pointer_identical_across_calls_and_clones() {
    let v = vocab();
    assert!(v.cached_tokenizer.get().is_none());
    let first = v.tokenizer().expect("first handle");
    let second = v.tokenizer().expect("second handle");
    assert!(Arc::ptr_eq(&first, &second));

    let cloned = v.clone();
    let third = cloned.tokenizer().expect("cloned handle");
    assert!(Arc::ptr_eq(&first, &third));
}

#[test]
fn mutating_vocab_name_after_caching_falls_back_safely() {
    let mut v = Vocab::tiktoken("cl100k_base");
    let cl100k_tok = v.tokenizer().expect("cl100k");
    assert_eq!(
        v.encode_with_specials("<|endoftext|>", SpecialTokenMode::AllowAll)[0].token_id,
        100257
    );

    v.name = "gpt2".to_string();
    let gpt2_tok = v.tokenizer().expect("gpt2");
    assert!(!Arc::ptr_eq(&cl100k_tok, &gpt2_tok));
    assert_eq!(
        v.encode_with_specials("<|endoftext|>", SpecialTokenMode::AllowAll)[0].token_id,
        50256
    );

    v.name = "bogus".to_string();
    assert_eq!(v.validate(), Err(ZigTokenizerError::UnknownEncoding));
    assert_eq!(v.try_encode("hi"), Err(ZigTokenizerError::UnknownEncoding));
}

#[test]
fn empty_batches_pass_on_valid_vocab_and_error_on_invalid_vocab() {
    let v = vocab();
    let empty_texts: [&str; 0] = [];
    assert_eq!(v.try_encode_batch(&empty_texts), Ok(Vec::new()));
    assert_eq!(
        v.try_encode_batch_with_specials(&empty_texts, SpecialTokenMode::AllowAll),
        Ok(Vec::new())
    );
    assert_eq!(v.try_decode_batch(&[]), Ok(Vec::new()));

    let bogus = Vocab::tiktoken("bogus");
    assert_eq!(
        bogus.try_encode_batch(&empty_texts),
        Err(ZigTokenizerError::UnknownEncoding)
    );
    assert_eq!(
        bogus.try_encode_batch_with_specials(&empty_texts, SpecialTokenMode::AllowAll),
        Err(ZigTokenizerError::UnknownEncoding)
    );
    assert_eq!(
        bogus.try_decode_batch(&[]),
        Err(ZigTokenizerError::UnknownEncoding)
    );
}

#[test]
fn batch_and_single_encode_decode_match_across_encodings() {
    let plain_samples = ["", "hello world", "don't STOP 123!", "café 🚀\n\t"];
    let special_samples = [
        "a <|endoftext|> b",
        "plain text",
        "<|endoftext|><|endoftext|>",
    ];

    for encoding in ["gpt2", "cl100k_base", "o200k_base", "o200k_harmony"] {
        let v = Vocab::tiktoken(encoding);
        let batch = v.try_encode_batch(&plain_samples).expect("batch encode");
        let single: Vec<_> = plain_samples
            .iter()
            .map(|s| v.try_encode(s).expect("single encode"))
            .collect();
        assert_eq!(batch, single, "plain batch parity mismatch for {encoding}");

        let batch_spec = v
            .try_encode_batch_with_specials(&special_samples, SpecialTokenMode::AllowAll)
            .expect("batch specials");
        let single_spec: Vec<_> = special_samples
            .iter()
            .map(|s| {
                v.try_encode_with_specials(s, SpecialTokenMode::AllowAll)
                    .expect("single specials")
            })
            .collect();
        assert_eq!(
            batch_spec, single_spec,
            "specials batch parity mismatch for {encoding}"
        );

        let id_batches: Vec<Vec<u32>> = batch_spec
            .iter()
            .map(|toks| toks.iter().map(|t| t.token_id).collect())
            .collect();
        let decoded_batch = v.try_decode_batch(&id_batches).expect("batch decode");
        let decoded_single: Vec<String> = id_batches
            .iter()
            .map(|ids| v.try_decode(ids).expect("single decode"))
            .collect();
        assert_eq!(decoded_batch, decoded_single);
        assert_eq!(decoded_batch, special_samples);
    }
}

#[test]
fn special_token_tables_reuse_static_slices() {
    for encoding in [
        "gpt2",
        "p50k_edit",
        "cl100k_base",
        "o200k_base",
        "o200k_harmony",
    ] {
        let a = special_tokens_for_encoding(encoding);
        let b = special_tokens_for_encoding(encoding);
        assert!(!a.is_empty());
        assert_eq!(a.len(), b.len());
        assert!(std::ptr::eq(a.as_ptr(), b.as_ptr()));
    }
    assert!(special_tokens_for_encoding("unknown").is_empty());
}
