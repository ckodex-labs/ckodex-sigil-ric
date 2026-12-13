"""Pytest suite for sigil_tiktoken ctypes bindings."""

from __future__ import annotations

import pytest

from sigil_tiktoken import SigilTokenizerError, TokenSpan, Tokenizer, library_version


def _require_native_library() -> str | None:
    try:
        return library_version()
    except SigilTokenizerError as exc:
        if "unable to locate" in str(exc):
            pytest.skip(f"native libsigil/libzig_tiktoken shared library not built: {exc}")
        raise


def test_library_version() -> None:
    ver = _require_native_library()
    assert ver is None or isinstance(ver, str)
    if ver is not None:
        assert len(ver) > 0


def test_cl100k_encode_decode_roundtrip_and_spans() -> None:
    _require_native_library()
    text = "hello world! SIGIL v2"
    with Tokenizer("cl100k_base") as tok:
        ids = tok.encode(text)
        assert ids
        assert tok.decode(ids) == text
        assert tok.decode_bytes(ids) == text.encode("utf-8")

        spans = tok.encode_spans(text)
        assert [s.token_id for s in spans] == ids
        assert all(isinstance(s, TokenSpan) for s in spans)
        assert spans[0].start == 0
        assert spans[-1].end == len(text.encode("utf-8"))
        assert all(spans[i].end == spans[i + 1].start for i in range(len(spans) - 1))

        assert tok.encode("") == []
        assert tok.encode_spans("") == []


def test_special_token_id() -> None:
    _require_native_library()
    with Tokenizer.open("cl100k_base") as tok:
        eot_id = tok.special_token_id("<|endoftext|>")
        assert isinstance(eot_id, int)
        assert eot_id == 100257
        assert tok.special_token_id("<|definitely_not_a_special_token|>") is None
        assert tok.special_token_id("") is None


def test_unknown_encoding_raises() -> None:
    _require_native_library()
    with pytest.raises(SigilTokenizerError, match="unknown encoding"):
        Tokenizer("does_not_exist_encoding")


def test_post_close_guard() -> None:
    _require_native_library()
    tok = Tokenizer("cl100k_base")
    assert tok.encode("ok")
    tok.close()
    # Idempotent close should succeed without error.
    tok.close()

    with pytest.raises(SigilTokenizerError, match="closed"):
        tok.encode("fail")
    with pytest.raises(SigilTokenizerError, match="closed"):
        tok.encode_spans("fail")
    with pytest.raises(SigilTokenizerError, match="closed"):
        tok.decode([1])
    with pytest.raises(SigilTokenizerError, match="closed"):
        tok.special_token_id("<|endoftext|>")


def test_top_level_sdk_exports() -> None:
    import sigil_tiktoken

    assert sigil_tiktoken.__version__ == "0.5.0"
    assert sigil_tiktoken.canonicalize_json({"b": 2, "a": 1}) == '{"a":1,"b":2}'
    assert callable(sigil_tiktoken.verify_direct)
    assert callable(sigil_tiktoken.verify_dsse)
    assert callable(sigil_tiktoken.verify_signed_trust_snapshot)
    assert sigil_tiktoken.VerificationReport is sigil_tiktoken.session_verify.VerificationReport
