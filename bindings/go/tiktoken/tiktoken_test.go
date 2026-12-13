package tiktoken

import (
	"testing"
)

func TestOpenUnknownAndEmptyEncoding(t *testing.T) {
	if _, err := Open(""); err == nil {
		t.Fatal("expected error for empty encoding name")
	}
	if _, err := Open("nonexistent_encoding_xyz"); err == nil {
		t.Fatal("expected error for unknown encoding")
	}
}

func TestEncodeDecodeRoundtrip(t *testing.T) {
	tok, err := Open("cl100k_base")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer tok.Close()

	samples := []string{
		"",
		"hello world",
		"contractions: don't, won't, they're",
		"Unicode & emoji: café, naïve, 日本語 🚀",
	}
	for _, sample := range samples {
		ids, err := tok.Encode(sample)
		if err != nil {
			t.Fatalf("Encode(%q) failed: %v", sample, err)
		}
		if sample == "" {
			if len(ids) != 0 {
				t.Fatalf("expected 0 tokens for empty input, got %d", len(ids))
			}
		} else if len(ids) == 0 {
			t.Fatalf("expected non-empty tokens for %q", sample)
		}

		decoded, err := tok.Decode(ids)
		if err != nil {
			t.Fatalf("Decode(%v) failed: %v", ids, err)
		}
		if decoded != sample {
			t.Fatalf("roundtrip mismatch: got %q, want %q", decoded, sample)
		}
	}
}

func TestEncodeSpansOffsets(t *testing.T) {
	tok, err := Open("cl100k_base")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer tok.Close()

	input := "hello café 🚀 world"
	spans, err := tok.EncodeSpans(input)
	if err != nil {
		t.Fatalf("EncodeSpans failed: %v", err)
	}
	if len(spans) == 0 {
		t.Fatal("expected non-empty spans")
	}
	if spans[0].Start != 0 {
		t.Fatalf("expected first span to start at 0, got %d", spans[0].Start)
	}
	prevEnd := 0
	for i, span := range spans {
		if span.Start != prevEnd {
			t.Fatalf("span[%d] gap/overlap: start=%d prevEnd=%d", i, span.Start, prevEnd)
		}
		if span.End <= span.Start || span.End > len(input) {
			t.Fatalf("span[%d] invalid bounds [%d:%d] for len %d", i, span.Start, span.End, len(input))
		}
		prevEnd = span.End
	}
	if prevEnd != len(input) {
		t.Fatalf("spans ended at %d, want %d", prevEnd, len(input))
	}
}

func TestSpecialTokenID(t *testing.T) {
	tok, err := Open("cl100k_base")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	defer tok.Close()

	id, found, err := tok.SpecialTokenID("<|endoftext|>")
	if err != nil {
		t.Fatalf("SpecialTokenID failed: %v", err)
	}
	if !found || id != 100257 {
		t.Fatalf("got (%d, %v), want (100257, true)", id, found)
	}

	_, found, err = tok.SpecialTokenID("<|not_a_special_token|>")
	if err != nil {
		t.Fatalf("SpecialTokenID missing failed: %v", err)
	}
	if found {
		t.Fatal("expected missing special token not to be found")
	}
}

func TestPostCloseGuard(t *testing.T) {
	tok, err := Open("cl100k_base")
	if err != nil {
		t.Fatalf("Open failed: %v", err)
	}
	tok.Close()
	tok.Close() // idempotent

	if _, err := tok.Encode("hello"); err == nil {
		t.Fatal("expected error calling Encode on closed tokenizer")
	}
	if _, err := tok.EncodeSpans("hello"); err == nil {
		t.Fatal("expected error calling EncodeSpans on closed tokenizer")
	}
	if _, err := tok.EncodeSingleToken("hello"); err == nil {
		t.Fatal("expected error calling EncodeSingleToken on closed tokenizer")
	}
	if _, err := tok.Decode([]uint32{9906}); err == nil {
		t.Fatal("expected error calling Decode on closed tokenizer")
	}
	if _, err := tok.DecodeBytes([]uint32{9906}); err == nil {
		t.Fatal("expected error calling DecodeBytes on closed tokenizer")
	}
	if _, _, err := tok.SpecialTokenID("<|endoftext|>"); err == nil {
		t.Fatal("expected error calling SpecialTokenID on closed tokenizer")
	}
}
