//! RFC 8785 JSON Canonicalization Scheme (JCS), restricted to the values
//! session receipts use: objects, arrays, strings, booleans, null and
//! integers of magnitude at most 2^53 - 1.
//!
//! Non-integer numbers are rejected instead of formatted, so the ECMAScript
//! number serialisation that RFC 8785 section 3.2.2.3 requires never comes
//! into play. Object members sort by UTF-16 code units (section 3.2.3), and
//! strings use the JSON.stringify escaping that `serde_json` also produces:
//! short escapes for b, f, n, r and t, a six-character escape with lowercase
//! hex for other control characters, and every other character as raw UTF-8.

use serde_json::{Number, Value};

/// Largest integer an IEEE 754 double holds exactly (I-JSON, RFC 7493 2.2).
const MAX_SAFE_INTEGER: u64 = (1 << 53) - 1;

/// Values outside the canonical profile.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CanonicalError {
    #[error("non-integer numbers are outside the canonical profile")]
    NonInteger,
    #[error("integer magnitude exceeds 2^53 - 1")]
    UnsafeInteger,
    #[error("string serialisation failed")]
    Serialise,
}

/// Canonical JCS bytes for `value`.
///
/// # Errors
/// Returns [`CanonicalError`] for floats, unsafe integers or a failed write.
pub fn canonicalize(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    let mut out = Vec::new();
    write_value(value, &mut out)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(flag) => out.extend_from_slice(if *flag { b"true" } else { b"false" }),
        Value::Number(number) => write_number(number, out)?,
        Value::String(text) => write_string(text, out)?,
        Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_value(item, out)?;
            }
            out.push(b']');
        }
        Value::Object(members) => {
            let mut sorted: Vec<(&String, &Value)> = members.iter().collect();
            sorted.sort_by(|left, right| left.0.encode_utf16().cmp(right.0.encode_utf16()));
            out.push(b'{');
            for (index, (name, member)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_string(name, out)?;
                out.push(b':');
                write_value(member, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_number(number: &Number, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    let magnitude = match (number.as_u64(), number.as_i64()) {
        (Some(unsigned), _) => unsigned,
        (None, Some(signed)) => signed.unsigned_abs(),
        (None, None) => return Err(CanonicalError::NonInteger),
    };
    if magnitude > MAX_SAFE_INTEGER {
        return Err(CanonicalError::UnsafeInteger);
    }
    out.extend_from_slice(number.to_string().as_bytes());
    Ok(())
}

fn write_string(text: &str, out: &mut Vec<u8>) -> Result<(), CanonicalError> {
    serde_json::to_writer(out, text).map_err(|_| CanonicalError::Serialise)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn canon(value: &Value) -> String {
        String::from_utf8(canonicalize(value).expect("canonical")).expect("utf-8")
    }

    #[test]
    fn test_canonicalize_member_order_uses_utf16_not_utf8() {
        // U+E000 sorts before U+1F600 in UTF-8 but after it in UTF-16
        // (the surrogate 0xD83D is below 0xE000). JCS requires UTF-16 order.
        let value = json!({"\u{e000}": 1, "\u{1f600}": 2, "a": 3});
        assert_eq!(canon(&value), "{\"a\":3,\"\u{1f600}\":2,\"\u{e000}\":1}");
    }

    #[test]
    fn test_canonicalize_escapes_match_json_stringify() {
        let value = json!("q\"b\\c\u{8}\u{c}\n\r\t\u{1f}\u{7f}é/");
        let expected = concat!("\"q\\\"b\\\\c\\b\\f\\n\\r\\t", "\\u001f", "\u{7f}é/\"");
        assert_eq!(canon(&value), expected);
    }

    #[test]
    fn test_canonicalize_html_chars_remain_unescaped() {
        let value = json!({"a<b&c>": "<tag attr=\"x\">&amp;"});
        assert_eq!(canon(&value), "{\"a<b&c>\":\"<tag attr=\\\"x\\\">&amp;\"}");
    }

    #[test]
    fn test_canonicalize_nested_has_no_whitespace() {
        let value = json!({"b": [true, null, -5], "a": {"y": "1", "x": 0}});
        assert_eq!(
            canon(&value),
            "{\"a\":{\"x\":0,\"y\":\"1\"},\"b\":[true,null,-5]}"
        );
    }

    #[test]
    fn test_canonicalize_float_rejected() {
        assert_eq!(canonicalize(&json!(1.5)), Err(CanonicalError::NonInteger));
        assert_eq!(canonicalize(&json!(-0.5)), Err(CanonicalError::NonInteger));
        assert_eq!(canonicalize(&json!(1.0)), Err(CanonicalError::NonInteger));
    }

    #[test]
    fn test_canonicalize_integer_beyond_safe_range_rejected() {
        let max_safe = 9_007_199_254_740_991_i64;
        assert_eq!(canon(&json!(max_safe)), "9007199254740991");
        assert_eq!(canon(&json!(-max_safe)), "-9007199254740991");
        assert_eq!(
            canonicalize(&json!(max_safe + 1)),
            Err(CanonicalError::UnsafeInteger)
        );
        assert_eq!(
            canonicalize(&json!(-(max_safe + 1))),
            Err(CanonicalError::UnsafeInteger)
        );
        assert_eq!(
            canonicalize(&json!(i64::MIN)),
            Err(CanonicalError::UnsafeInteger)
        );
    }
}
