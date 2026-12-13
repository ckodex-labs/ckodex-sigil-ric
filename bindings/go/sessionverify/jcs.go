package sessionverify

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// MaxSafeInteger is the largest integer magnitude exactly representable in
// IEEE 754 binary64 (2^53 - 1, I-JSON RFC 7493 §2.2).
const MaxSafeInteger int64 = (1 << 53) - 1

var (
	errJCSInvalidUTF8   = errors.New("jcs: invalid UTF-8")
	errJCSNonInteger    = errors.New("jcs: non-integer numbers are outside the canonical profile")
	errJCSUnsafeInteger = errors.New("jcs: integer magnitude exceeds 2^53 - 1")
	errJCSTrailingToken = errors.New("jcs: trailing tokens after root JSON value")
)

// CanonicalizeJSON parses raw JSON using json.Decoder with UseNumber(), validates
// the restricted SIGIL v2 RFC 8785 JCS profile, and emits canonical bytes.
func CanonicalizeJSON(raw []byte) ([]byte, error) {
	if !utf8.Valid(raw) {
		return nil, errJCSInvalidUTF8
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	var val any
	if err := dec.Decode(&val); err != nil {
		return nil, fmt.Errorf("jcs: decode failed: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, errJCSTrailingToken
	}
	return CanonicalizeValue(val)
}

// CanonicalizeValue serializes an already-decoded JSON value according to the
// restricted SIGIL v2 RFC 8785 JCS profile.
func CanonicalizeValue(val any) ([]byte, error) {
	var buf bytes.Buffer
	if err := writeJCSValue(&buf, val); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeJCSValue(buf *bytes.Buffer, val any) error {
	switch v := val.(type) {
	case nil:
		buf.WriteString("null")
	case bool:
		if v {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case json.Number:
		return writeJCSNumber(buf, v)
	case string:
		return writeJCSString(buf, v)
	case []any:
		buf.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSValue(buf, item); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			if !utf8.ValidString(k) {
				return errJCSInvalidUTF8
			}
			keys = append(keys, k)
		}
		slices.SortFunc(keys, compareUTF16)
		buf.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJCSString(buf, k); err != nil {
				return err
			}
			buf.WriteByte(':')
			if err := writeJCSValue(buf, v[k]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return fmt.Errorf("jcs: unsupported JSON value type %T", val)
	}
	return nil
}

func writeJCSNumber(buf *bytes.Buffer, num json.Number) error {
	s := num.String()
	if strings.ContainsAny(s, ".eE") {
		return errJCSNonInteger
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		if errors.Is(err, strconv.ErrRange) {
			return errJCSUnsafeInteger
		}
		return errJCSNonInteger
	}
	if n < -MaxSafeInteger || n > MaxSafeInteger {
		return errJCSUnsafeInteger
	}
	buf.WriteString(strconv.FormatInt(n, 10))
	return nil
}

func writeJCSString(buf *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errJCSInvalidUTF8
	}
	buf.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			buf.WriteString(`\"`)
		case '\\':
			buf.WriteString(`\\`)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if r >= 0 && r < 0x20 {
				fmt.Fprintf(buf, `\u%04x`, r)
			} else {
				buf.WriteRune(r)
			}
		}
	}
	buf.WriteByte('"')
	return nil
}

func compareUTF16(a, b string) int {
	ua := utf16.Encode([]rune(a))
	ub := utf16.Encode([]rune(b))
	n := len(ua)
	if len(ub) < n {
		n = len(ub)
	}
	for i := 0; i < n; i++ {
		if ua[i] < ub[i] {
			return -1
		}
		if ua[i] > ub[i] {
			return 1
		}
	}
	if len(ua) < len(ub) {
		return -1
	}
	if len(ua) > len(ub) {
		return 1
	}
	return 0
}
