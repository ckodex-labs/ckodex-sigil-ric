//! SIGIL MCP gate.
//!
//! This crate wraps SIGIL-core with per-server trust profiles, schema
//! validation, token budgeting, and cross-tool taint accumulation so that
//! MCP responses never enter a model context uninspected.

mod helpers;
mod session;
mod sink;
mod tools;
mod types;
mod xml_schema;

pub use session::{McpGate, McpSession};
pub use sink::{
    AsyncEvidenceConfig, AsyncEvidenceSink, AsyncEvidenceStats, EvidenceBackpressure, EvidenceSink,
    JsonlEvidenceSink,
};
pub use tools::{
    MAX_TOOL_ARG_DEPTH, McpToolCallInspection, ToolDefinition, ToolPinCheck, ToolPinRecord,
    ToolPinStore, ToolRegistrationOutcome, canonical_json,
};
pub use types::{
    ContentType, McpEvidenceRecord, McpInspection, McpScanConfig, ResourcePolicy, ResponseSchema,
    Result, ServerHistory, ServerTrustProfile, TaintLabel,
};

#[cfg(test)]
mod tests;
