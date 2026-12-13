mod schema;

pub use schema::{MAX_TOOL_ARG_DEPTH, canonical_json};
pub(crate) use schema::{
    collect_json_string_leaves, collect_tool_definition_text, validate_arguments_against_schema,
};

use crate::types::{McpEvidenceRecord, ServerTrustProfile, TaintLabel};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sigil_core::{
    signing::sha384_hex,
    types::{Severity, SigilOutput, Verdict},
};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{SystemTime, UNIX_EPOCH};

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

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
