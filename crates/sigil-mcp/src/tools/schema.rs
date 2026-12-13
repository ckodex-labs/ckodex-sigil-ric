use super::ToolDefinition;
use serde_json::Value;
use sigil_core::{Result, SigilError};

/// Maximum permitted JSON nesting depth for MCP tool definitions and arguments.
pub const MAX_TOOL_ARG_DEPTH: usize = 64;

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

pub(crate) fn check_json_depth(root: &Value, max_depth: usize) -> Result<()> {
    let mut stack = vec![(0usize, root)];
    while let Some((depth, node)) = stack.pop() {
        if depth > max_depth {
            return Err(SigilError::Schema(
                "json nesting depth exceeds maximum".to_string(),
            ));
        }
        match node {
            Value::Array(items) => {
                for item in items.iter().rev() {
                    stack.push((depth + 1, item));
                }
            }
            Value::Object(map) => {
                for val in map.values() {
                    stack.push((depth + 1, val));
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn collect_leaves_into(root: &Value, out: &mut Vec<String>) -> Result<()> {
    let mut stack = vec![(0usize, root)];
    while let Some((depth, node)) = stack.pop() {
        if depth > MAX_TOOL_ARG_DEPTH {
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
    if check_json_depth(arguments, MAX_TOOL_ARG_DEPTH).is_err() {
        errors.push("$: argument nesting depth exceeded".to_string());
        return errors;
    }
    if check_json_depth(schema, MAX_TOOL_ARG_DEPTH).is_err() {
        errors.push("$: schema nesting depth exceeded".to_string());
        return errors;
    }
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
    if depth > MAX_TOOL_ARG_DEPTH {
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
