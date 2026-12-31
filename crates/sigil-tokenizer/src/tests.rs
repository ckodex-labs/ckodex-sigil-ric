use super::*;

fn cl100k() -> Arc<ZigTokenizer> {
    tokenizer_for_name("cl100k_base").expect("cl100k tokenizer")
}

#[test]
fn encode_piece_matches_ordinary_shape() {
    let tok = cl100k();
    let piece = tok.encode_piece("hello").expect("encode_piece");
    let ordinary = tok.encode_ordinary("hello").expect("encode_ordinary");
    assert!(!piece.is_empty());
    assert_eq!(piece.len(), ordinary.len());
    for (p, o) in piece.iter().zip(ordinary.iter()) {
        assert_eq!(p.token_id, o.token_id);
        assert_eq!((p.start, p.end), (o.start, o.end));
    }
}

#[test]
fn encode_single_token_returns_id() {
    let tok = cl100k();
    let spans = tok.encode_ordinary("hello").expect("encode");
    if spans.len() == 1 {
        let id = tok.encode_single_token("hello").expect("single token");
        assert_eq!(id, spans[0].token_id);
    }
}

#[test]
fn decode_bytes_roundtrips() {
    let tok = cl100k();
    let text = "round trip through zig";
    let spans = tok.encode_ordinary(text).expect("encode");
    let ids: Vec<u32> = spans.iter().map(|s| s.token_id).collect();
    let bytes = tok.decode_bytes(&ids).expect("decode");
    assert_eq!(bytes, text.as_bytes());
}

#[test]
fn decode_empty_input_returns_empty() {
    let tok = cl100k();
    assert_eq!(tok.decode_bytes(&[]).expect("decode"), Vec::<u8>::new());
}

#[test]
fn special_token_lookup_hit_and_miss() {
    let tok = cl100k();
    let eot = tok
        .special_token_id("<|endoftext|>")
        .expect("special lookup");
    assert_eq!(eot, Some(100257));
    let missing = tok
        .special_token_id("<|definitely_not_a_token|>")
        .expect("lookup");
    assert_eq!(missing, None);
}

#[test]
fn open_rejects_unknown_encoding() {
    let err =
        ZigTokenizer::open("not_a_real_encoding_name").expect_err("unknown encoding must fail");
    assert_eq!(err, ZigTokenizerError::UnknownEncoding);
}

#[test]
fn error_codes_map_to_variants() {
    assert_eq!(
        ZigTokenizerError::from_code(1),
        ZigTokenizerError::UnknownEncoding
    );
    assert_eq!(
        ZigTokenizerError::from_code(2),
        ZigTokenizerError::InvalidUtf8
    );
    assert_eq!(
        ZigTokenizerError::from_code(3),
        ZigTokenizerError::TokenNotFound
    );
    assert_eq!(
        ZigTokenizerError::from_code(4),
        ZigTokenizerError::AllocFailed
    );
    assert_eq!(
        ZigTokenizerError::from_code(99),
        ZigTokenizerError::InvalidInput
    );
}

#[test]
fn tokenizer_cache_returns_shared_handle() {
    let a = tokenizer_for_name("cl100k_base").expect("first");
    let b = tokenizer_for_name("cl100k_base").expect("second");
    assert!(Arc::ptr_eq(&a, &b));
}

#[test]
fn concurrent_tokenizer_cache_and_roundtrip() {
    let handles: Vec<_> = (0..8)
        .map(|idx| {
            std::thread::spawn(move || {
                let tok = tokenizer_for_name("cl100k_base").expect("cached tokenizer");
                let text = format!("concurrent thread {idx} roundtrip payload");
                let spans = tok.encode_ordinary(&text).expect("encode");
                let ids: Vec<u32> = spans.iter().map(|s| s.token_id).collect();
                let decoded = tok.decode_bytes(&ids).expect("decode");
                assert_eq!(decoded, text.as_bytes());
                tok
            })
        })
        .collect();

    let first = handles
        .into_iter()
        .map(|h| h.join().expect("thread join"))
        .collect::<Vec<_>>();
    for tok in &first[1..] {
        assert!(Arc::ptr_eq(&first[0], tok));
    }
}

#[cfg(not(feature = "blood-backend"))]
#[test]
fn c_abi_encode_null_and_empty_slices() {
    let tok = cl100k();
    let mut tok_buf = ZigTokenBuffer {
        items: null_mut(),
        len: 0,
    };
    let mut out_handle = null_mut();
    // SAFETY: passing null input pointers with len 0/1 to verify Zig C ABI bounds checks;
    // out pointers are valid stack locals and empty buffers are freed with matching helper.
    unsafe {
        assert_eq!(zig_tiktoken_open(std::ptr::null(), 3, &mut out_handle), 5);
        assert_eq!(
            zig_tiktoken_encode_ordinary(tok.handle.as_ptr(), std::ptr::null(), 0, &mut tok_buf),
            0
        );
        assert_eq!(tok_buf.len, 0);
        zig_tiktoken_free_tokens(tok.handle.as_ptr(), &mut tok_buf);
        assert_eq!(
            zig_tiktoken_encode_ordinary(tok.handle.as_ptr(), std::ptr::null(), 1, &mut tok_buf),
            5
        );
        assert_eq!(
            zig_tiktoken_encode_piece(tok.handle.as_ptr(), std::ptr::null(), 0, &mut tok_buf),
            0
        );
        zig_tiktoken_free_tokens(tok.handle.as_ptr(), &mut tok_buf);
        assert_eq!(
            zig_tiktoken_encode_piece(tok.handle.as_ptr(), std::ptr::null(), 1, &mut tok_buf),
            5
        );
    }
}

#[cfg(not(feature = "blood-backend"))]
#[test]
fn c_abi_single_token_and_decode_null_and_empty_slices() {
    let tok = cl100k();
    let mut byte_buf = ZigByteBuffer {
        items: null_mut(),
        len: 0,
    };
    let mut id = 0u32;
    // SAFETY: live tokenizer handle, null input pointers with len 0/1 to verify Zig C ABI
    // bounds checks, and valid stack out pointers.
    unsafe {
        assert_eq!(
            zig_tiktoken_encode_single_token(tok.handle.as_ptr(), std::ptr::null(), 0, &mut id),
            3
        );
        assert_eq!(
            zig_tiktoken_encode_single_token(tok.handle.as_ptr(), std::ptr::null(), 1, &mut id),
            5
        );
        assert_eq!(
            zig_tiktoken_decode_bytes(tok.handle.as_ptr(), std::ptr::null(), 0, &mut byte_buf),
            0
        );
        zig_tiktoken_free_bytes(tok.handle.as_ptr(), &mut byte_buf);
        assert_eq!(
            zig_tiktoken_decode_bytes(tok.handle.as_ptr(), std::ptr::null(), 1, &mut byte_buf),
            5
        );
    }
}

#[cfg(feature = "blood-backend")]
#[test]
fn blood_c_abi_null_and_empty_slices() {
    let tok = cl100k();
    let handle = tok.handle.raw();
    let (mut buf, mut len) = (0u64, 0u64);
    let mut out_handle = 0u64;
    let mut id = 0u32;
    // SAFETY: verifies Blood's generated C ABI rejects `(NULL, n > 0)` via trap code
    // and accepts `(NULL, 0)` as empty slices without UB.
    unsafe {
        let rc = blood_backend::blood_tiktoken_open(std::ptr::null(), 3, &mut out_handle);
        assert_eq!(blood_backend::check_rc(rc), Err(ZigTokenizerError::InvalidInput));
        let rc = blood_backend::blood_tiktoken_encode_ordinary(
            handle,
            std::ptr::null(),
            0,
            &mut buf,
            &mut len,
        );
        assert_eq!(blood_backend::check_rc(rc), Ok(()));
        assert_eq!((buf, len), (0, 0));
        let rc = blood_backend::blood_tiktoken_encode_ordinary(
            handle,
            std::ptr::null(),
            1,
            &mut buf,
            &mut len,
        );
        assert_eq!(blood_backend::check_rc(rc), Err(ZigTokenizerError::InvalidInput));
        let rc = blood_backend::blood_tiktoken_encode_piece(
            handle,
            std::ptr::null(),
            0,
            &mut buf,
            &mut len,
        );
        assert_eq!(blood_backend::check_rc(rc), Ok(()));
        assert_eq!((buf, len), (0, 0));
        let rc = blood_backend::blood_tiktoken_encode_single_token(handle, std::ptr::null(), 0, &mut id);
        assert_eq!(rc, 3);
        let rc = blood_backend::blood_tiktoken_decode_bytes(
            handle,
            std::ptr::null(),
            0,
            &mut buf,
            &mut len,
        );
        assert_eq!(blood_backend::check_rc(rc), Ok(()));
        assert_eq!((buf, len), (0, 0));
        blood_backend::blood_tiktoken_free_tokens(0);
        blood_backend::blood_tiktoken_free_bytes(0);
    }
}
