use crate::types::{McpEvidenceRecord, ServerTrustProfile, TaintLabel};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sigil_core::{
    Result, SigilError,
    signing::sha384_hex,
    types::{Severity, SigilOutput, Verdict},
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_JSON_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub output_schema: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub annotations: Option<Value>,
}

impl ToolDefinition {
    pub fn canonical_json(&self) -> String {
        let mut root = serde_json::Map::new();
        root.insert("name".to_string(), Value::String(self.name.clone()));
        root.insert(
            "description".to_string(),
            Value::String(self.description.clone()),
        );
        root.insert("input_schema".to_string(), self.input_schema.clone());
        if let Some(output_schema) = &self.output_schema {
            root.insert("output_schema".to_string(), output_schema.clone());
        }
        if let Some(annotations) = &self.annotations {
            root.insert("annotations".to_string(), annotations.clone());
        }
        canonical_json(&Value::Object(root))
    }

    pub fn canonical_digest(&self) -> String {
        sha384_hex(self.canonical_json().as_bytes())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolPinRecord {
    pub server_id: String,
    pub tool_name: String,
    pub canonical_digest: String,
    pub pinned_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ToolPinCheck {
    Unpinned,
    Matched(ToolPinRecord),
    Drift {
        expected_digest: String,
        actual_digest: String,
        pinned_record: ToolPinRecord,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PinnedToolEntry {
    record: ToolPinRecord,
    input_schema: Value,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolPinStore {
    pins: BTreeMap<String, BTreeMap<String, PinnedToolEntry>>,
}

impl ToolPinStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get(&self, server_id: &str, tool_name: &str) -> Option<&ToolPinRecord> {
        self.pins
            .get(server_id)
            .and_then(|tools| tools.get(tool_name))
            .map(|entry| &entry.record)
    }

    pub fn input_schema(&self, server_id: &str, tool_name: &str) -> Option<&Value> {
        self.pins
            .get(server_id)
            .and_then(|tools| tools.get(tool_name))
            .map(|entry| &entry.input_schema)
    }

    pub fn check(&self, server_id: &str, def: &ToolDefinition) -> ToolPinCheck {
        let Some(existing) = self.get(server_id, &def.name) else {
            return ToolPinCheck::Unpinned;
        };
        let actual_digest = def.canonical_digest();
        if existing.canonical_digest == actual_digest {
            ToolPinCheck::Matched(existing.clone())
        } else {
            ToolPinCheck::Drift {
                expected_digest: existing.canonical_digest.clone(),
                actual_digest,
                pinned_record: existing.clone(),
            }
        }
    }

    pub fn pin_if_unpinned(
        &mut self,
        server_id: &str,
        def: &ToolDefinition,
    ) -> std::result::Result<ToolPinRecord, ToolPinRecord> {
        match self.check(server_id, def) {
            ToolPinCheck::Matched(record) => Ok(record),
            ToolPinCheck::Drift { pinned_record, .. } => Err(pinned_record),
            ToolPinCheck::Unpinned => {
                let record = ToolPinRecord {
                    server_id: server_id.to_string(),
                    tool_name: def.name.clone(),
                    canonical_digest: def.canonical_digest(),
                    pinned_at_unix: unix_now_secs(),
                };
                self.pins.entry(server_id.to_string()).or_default().insert(
                    def.name.clone(),
                    PinnedToolEntry {
                        record: record.clone(),
                        input_schema: def.input_schema.clone(),
                    },
                );
                Ok(record)
            }
        }
    }

    pub fn len(&self) -> usize {
        self.pins.values().map(BTreeMap::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ToolRegistrationOutcome {
    pub server_id: String,
    pub tool_name: String,
    pub canonical_digest: String,
    pub pinned: bool,
    pub drift_detected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin_record: Option<ToolPinRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_digest: Option<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    pub verdict: Verdict,
    pub scan_output: SigilOutput,
    #[serde(default)]
    pub taint_labels: BTreeSet<TaintLabel>,
    pub evidence: McpEvidenceRecord,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct McpToolCallInspection {
    pub server_id: String,
    pub tool_name: String,
    pub request_hash: String,
    pub arguments_hash: String,
    pub trust_profile: ServerTrustProfile,
    pub pin_verified: bool,
    pub drift_detected: bool,
    pub schema_valid: bool,
    #[serde(default)]
    pub schema_errors: Vec<String>,
    #[serde(default)]
    pub reasons: Vec<String>,
    pub accumulated_taint: Severity,
    #[serde(default)]
    pub taint_labels: BTreeSet<TaintLabel>,
    pub scan_output: SigilOutput,
    pub verdict: Verdict,
    pub evidence: McpEvidenceRecord,
}

enum CanonStep<'a> {
    Val(&'a Value),
    Lit(&'static str),
    Key(&'a str),
}

pub fn canonical_json(value: &Value) -> String {
    let mut out = String::new();
    let mut stack = vec![CanonStep::Val(value)];
    while let Some(step) = stack.pop() {
        match step {
            CanonStep::Lit(s) => out.push_str(s),
            CanonStep::Key(k) => {
                out.push_str(&serde_json::to_string(k).unwrap_or_default());
                out.push(':');
            }
            CanonStep::Val(Value::Array(items)) => {
                out.push('[');
                stack.push(CanonStep::Lit("]"));
                push_array_steps(&mut stack, items);
            }
            CanonStep::Val(Value::Object(map)) => {
                out.push('{');
                stack.push(CanonStep::Lit("}"));
                push_object_steps(&mut stack, map);
            }
            CanonStep::Val(scalar) => {
                out.push_str(&serde_json::to_string(scalar).unwrap_or_default());
            }
        }
    }
    out
}

fn push_array_steps<'a>(stack: &mut Vec<CanonStep<'a>>, items: &'a [Value]) {
    for (idx, item) in items.iter().enumerate().rev() {
        stack.push(CanonStep::Val(item));
        if idx > 0 {
            stack.push(CanonStep::Lit(","));
        }
    }
}

fn push_object_steps<'a>(stack: &mut Vec<CanonStep<'a>>, map: &'a serde_json::Map<String, Value>) {
    let mut entries: Vec<(&String, &Value)> = map.iter().collect();
    entries.sort_by(|a, b| a.0.cmp(b.0));
    for (idx, (key, val)) in entries.into_iter().enumerate().rev() {
        stack.push(CanonStep::Val(val));
        stack.push(CanonStep::Key(key));
        if idx > 0 {
            stack.push(CanonStep::Lit(","));
        }
    }
}

pub(crate) fn collect_tool_definition_text(def: &ToolDefinition) -> Result<String> {
    let mut parts = Vec::new();
    if !def.description.is_empty() {
        parts.push(def.description.clone());
    }
    collect_leaves_into(&def.input_schema, &mut parts)?;
    if let Some(output_schema) = &def.output_schema {
        collect_leaves_into(output_schema, &mut parts)?;
    }
    if let Some(annotations) = &def.annotations {
        collect_leaves_into(annotations, &mut parts)?;
    }
    Ok(parts.join("\n"))
}

pub(crate) fn collect_json_string_leaves(value: &Value) -> Result<String> {
    let mut parts = Vec::new();
    collect_leaves_into(value, &mut parts)?;
    Ok(parts.join("\n"))
}

fn collect_leaves_into(root: &Value, out: &mut Vec<String>) -> Result<()> {
    let mut stack = vec![(0usize, root)];
    while let Some((depth, node)) = stack.pop() {
        if depth > MAX_JSON_DEPTH {
            return Err(SigilError::Schema(
                "json nesting depth exceeds maximum".to_string(),
            ));
        }
        match node {
            Value::String(s) if !s.is_empty() => out.push(s.clone()),
            Value::Array(items) => {
                for item in items.iter().rev() {
                    stack.push((depth + 1, item));
                }
            }
            Value::Object(map) => {
                let mut entries: Vec<(&String, &Value)> = map.iter().collect();
                entries.sort_by(|a, b| a.0.cmp(b.0));
                for (_, val) in entries.into_iter().rev() {
                    stack.push((depth + 1, val));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

pub(crate) fn validate_arguments_against_schema(arguments: &Value, schema: &Value) -> Vec<String> {
    let mut errors = Vec::new();
    validate_value(arguments, schema, "$", 0, &mut errors);
    errors
}

fn validate_value(
    value: &Value,
    schema: &Value,
    path: &str,
    depth: usize,
    errors: &mut Vec<String>,
) {
    if depth > MAX_JSON_DEPTH {
        errors.push(format!("{path}: schema nesting depth exceeded"));
        return;
    }
    match schema {
        Value::Bool(true) => {}
        Value::Bool(false) => errors.push(format!("{path}: schema forbids value")),
        Value::Object(obj) => validate_schema_object(value, obj, path, depth, errors),
        _ => errors.push(format!("{path}: invalid json schema node")),
    }
}

fn validate_schema_object(
    value: &Value,
    schema: &serde_json::Map<String, Value>,
    path: &str,
    depth: usize,
    errors: &mut Vec<String>,
) {
    if let Some(ty) = schema.get("type")
        && !matches_json_type(value, ty)
    {
        errors.push(format!("{path}: expected type {ty}"));
        return;
    }
    if let Some(Value::Array(allowed)) = schema.get("enum")
        && !allowed.contains(value)
    {
        errors.push(format!("{path}: value not in enum"));
    }
    match value {
        Value::Object(map) => validate_object_fields(map, schema, path, depth, errors),
        Value::Array(items) => validate_array_items(items, schema, path, depth, errors),
        _ => {
            let needs_object = schema.contains_key("required")
                || schema.contains_key("properties")
                || matches!(schema.get("additionalProperties"), Some(Value::Bool(false)));
            if needs_object && schema.get("type").is_none() {
                errors.push(format!("{path}: expected object"));
            }
        }
    }
}

fn validate_object_fields(
    obj: &serde_json::Map<String, Value>,
    schema: &serde_json::Map<String, Value>,
    path: &str,
    depth: usize,
    errors: &mut Vec<String>,
) {
    if let Some(Value::Array(required)) = schema.get("required") {
        for req in required {
            if let Some(name) = req.as_str()
                && !obj.contains_key(name)
            {
                errors.push(format!("{path}: missing required property '{name}'"));
            }
        }
    }
    let props = schema.get("properties").and_then(Value::as_object);
    if let Some(props_map) = props {
        for (key, prop_schema) in props_map {
            if let Some(val) = obj.get(key) {
                let child = format!("{path}.{key}");
                validate_value(val, prop_schema, &child, depth + 1, errors);
            }
        }
    }
    validate_additional_properties(
        obj,
        props,
        schema.get("additionalProperties"),
        path,
        depth,
        errors,
    );
}

fn validate_additional_properties(
    obj: &serde_json::Map<String, Value>,
    props: Option<&serde_json::Map<String, Value>>,
    additional: Option<&Value>,
    path: &str,
    depth: usize,
    errors: &mut Vec<String>,
) {
    let Some(rule) = additional else {
        return;
    };
    for (key, val) in obj {
        if props.is_some_and(|p| p.contains_key(key)) {
            continue;
        }
        match rule {
            Value::Bool(false) => {
                errors.push(format!("{path}: unexpected additional property '{key}'"));
            }
            Value::Bool(true) => {}
            other => {
                let child = format!("{path}.{key}");
                validate_value(val, other, &child, depth + 1, errors);
            }
        }
    }
}

fn validate_array_items(
    items: &[Value],
    schema: &serde_json::Map<String, Value>,
    path: &str,
    depth: usize,
    errors: &mut Vec<String>,
) {
    if let Some(item_schema) = schema.get("items") {
        for (idx, item) in items.iter().enumerate() {
            let child = format!("{path}[{idx}]");
            validate_value(item, item_schema, &child, depth + 1, errors);
        }
    }
}

fn matches_json_type(value: &Value, expected: &Value) -> bool {
    match expected {
        Value::String(name) => matches_primitive_type(value, name),
        Value::Array(names) => names
            .iter()
            .filter_map(Value::as_str)
            .any(|name| matches_primitive_type(value, name)),
        _ => false,
    }
}

fn matches_primitive_type(value: &Value, name: &str) -> bool {
    match name {
        "string" => value.is_string(),
        "integer" => value.is_i64() || value.is_u64(),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "array" => value.is_array(),
        "object" => value.is_object(),
        "null" => value.is_null(),
        _ => false,
    }
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
