//! Deterministic RFC 8785-style JSON Canonicalization Scheme (JCS) encoder
//! for v2 delegation leases and envelopes.

use crate::delegation::types::DelegationError;
use serde::Serialize;
use serde_json::{Number, Value};

/// Encodes any serializable payload as domain-separated canonical JSON bytes:
/// `<domain>\n<jcs-json>`.
pub(crate) fn encode_domain_jcs<T: Serialize>(
    domain: &str,
    payload: &T,
) -> Result<Vec<u8>, DelegationError> {
    let value = serde_json::to_value(payload)
        .map_err(|e| DelegationError::CanonicalEncoding(e.to_string()))?;
    let canonical = canonicalize_json(&value)?;
    let mut out = Vec::with_capacity(domain.len() + 1 + canonical.len());
    out.extend_from_slice(domain.as_bytes());
    out.push(b'\n');
    out.extend_from_slice(&canonical);
    Ok(out)
}

/// Encodes `value` into deterministic compact JSON with object keys sorted by
/// UTF-16 code units (RFC 8785 §3.2.3).
pub(crate) fn canonicalize_json(value: &Value) -> Result<Vec<u8>, DelegationError> {
    let mut out = Vec::new();
    write_value(value, &mut out)?;
    Ok(out)
}

fn write_value(value: &Value, out: &mut Vec<u8>) -> Result<(), DelegationError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(flag) => out.extend_from_slice(if *flag { b"true" } else { b"false" }),
        Value::Number(num) => write_number(num, out)?,
        Value::String(text) => write_string(text, out)?,
        Value::Array(items) => write_array(items, out)?,
        Value::Object(members) => write_object(members, out)?,
    }
    Ok(())
}

fn write_array(items: &[Value], out: &mut Vec<u8>) -> Result<(), DelegationError> {
    out.push(b'[');
    for (idx, item) in items.iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        write_value(item, out)?;
    }
    out.push(b']');
    Ok(())
}

fn write_object(
    members: &serde_json::Map<String, Value>,
    out: &mut Vec<u8>,
) -> Result<(), DelegationError> {
    let mut sorted: Vec<(&String, &Value)> = members.iter().collect();
    sorted.sort_by(|left, right| left.0.encode_utf16().cmp(right.0.encode_utf16()));
    out.push(b'{');
    for (idx, (key, val)) in sorted.into_iter().enumerate() {
        if idx > 0 {
            out.push(b',');
        }
        write_string(key, out)?;
        out.push(b':');
        write_value(val, out)?;
    }
    out.push(b'}');
    Ok(())
}

fn write_number(number: &Number, out: &mut Vec<u8>) -> Result<(), DelegationError> {
    if number.as_u64().is_none() && number.as_i64().is_none() {
        return Err(DelegationError::CanonicalEncoding(
            "non-integer numbers are not permitted in canonical delegation messages".to_string(),
        ));
    }
    out.extend_from_slice(number.to_string().as_bytes());
    Ok(())
}

fn write_string(text: &str, out: &mut Vec<u8>) -> Result<(), DelegationError> {
    serde_json::to_writer(out, text).map_err(|e| DelegationError::CanonicalEncoding(e.to_string()))
}
