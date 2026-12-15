//! SIGIL server façade.
//!
//! This crate provides a sidecar-style composition layer across SIGIL-core,
//! SIGIL-MCP, SIGIL-PROBE, SIGIL-M, and SIGIL-S.

pub use sigil_core::{
    Vocab,
    engine::Sigil,
    policy::Policy,
    signing::{ReceiptSigner, sha384_hex},
    sink::{
        AsyncEvidenceConfig, AsyncEvidenceSink, AsyncEvidenceStats, EvidenceBackpressure,
        EvidenceSink,
    },
    types::{EvidenceBundle, InputAssessment, Provenance, SigilOutput, TextSegment, Verdict},
};
pub use sigil_mcp::{
    McpGate, McpInspection, McpScanConfig, McpSession, McpToolCallInspection, ResponseSchema,
    TaintLabel, ToolDefinition, ToolRegistrationOutcome, canonical_json,
};
pub use sigil_multimodal::{ModalInput, Modality, MultimodalAssessment, MultimodalEngine};
pub use sigil_probe::{BaselineProfile, HealthReport, ProbeConfig, ProbeEngine, ProbeSample};
pub use sigil_s::{CompositeVerdict, SentinelModel, SentinelVerdict, compose_with_sigil};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};

#[derive(Clone)]
pub struct SidecarConfig {
    pub policy: Policy,
    pub vocab: Vocab,
    pub mcp: McpScanConfig,
    pub probe: ProbeConfig,
    pub baseline_samples: Vec<ProbeSample>,
    pub sentinel: SentinelModel,
    pub receipt_signer: Option<Arc<dyn ReceiptSigner>>,
    pub evidence_sink: Option<Arc<Mutex<dyn EvidenceSink<EvidenceBundle> + Send>>>,
}

impl std::fmt::Debug for SidecarConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SidecarConfig")
            .field("policy", &self.policy)
            .field("vocab", &self.vocab)
            .field("mcp", &self.mcp)
            .field("probe", &self.probe)
            .field("baseline_samples", &self.baseline_samples)
            .field("sentinel", &self.sentinel)
            .field("has_receipt_signer", &self.receipt_signer.is_some())
            .field("has_evidence_sink", &self.evidence_sink.is_some())
            .finish()
    }
}

impl Default for SidecarConfig {
    fn default() -> Self {
        Self {
            policy: Policy::default(),
            vocab: Vocab::tiktoken("cl100k_base"),
            mcp: McpScanConfig::default(),
            probe: ProbeConfig::default(),
            baseline_samples: Vec::new(),
            sentinel: SentinelModel::default(),
            receipt_signer: None,
            evidence_sink: None,
        }
    }
}

impl SidecarConfig {
    /// Override the active kernel security policy.
    #[must_use]
    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    /// Override the tokenizer vocabulary used across kernel, MCP, and multimodal gates.
    #[must_use]
    pub fn with_vocab(mut self, vocab: Vocab) -> Self {
        self.vocab = vocab;
        self
    }

    /// Override MCP scanner configuration.
    #[must_use]
    pub fn with_mcp_config(mut self, mcp: McpScanConfig) -> Self {
        self.mcp = mcp;
        self
    }

    /// Attach a receipt signer (`EcdsaP384Signer` or `AwsLcP384Signer`) to emitted evidence.
    #[must_use]
    pub fn with_receipt_signer(mut self, signer: Arc<dyn ReceiptSigner>) -> Self {
        self.receipt_signer = Some(signer);
        self
    }

    /// Attach a fail-closed append-only evidence sink to kernel inspection calls.
    #[must_use]
    pub fn with_evidence_sink(
        mut self,
        sink: Arc<Mutex<dyn EvidenceSink<EvidenceBundle> + Send>>,
    ) -> Self {
        self.evidence_sink = Some(sink);
        self
    }
}

#[derive(Clone, Debug)]
pub struct SigilSidecar {
    core: Sigil,
    mcp_session: McpSession,
    probe: ProbeEngine,
    multimodal: MultimodalEngine,
    sentinel: SentinelModel,
}

impl SigilSidecar {
    pub fn new(config: SidecarConfig) -> sigil_core::Result<Self> {
        let policy = config.policy.clone();
        let vocab = config.vocab.clone();
        let mut core = Sigil::new(vocab.clone(), policy.clone())?;
        if core.policy().scan.terminal_escapes.enabled {
            core = core.with_terminal_scanner(Arc::new(sigil_vt::VtScanner::new()));
        }
        if let Some(signer) = config.receipt_signer.as_ref() {
            core = core.with_receipt_signer(Arc::clone(signer));
        }
        if let Some(sink) = config.evidence_sink.as_ref() {
            core = core.with_evidence_sink(Arc::clone(sink));
        }
        let mut gate = McpGate::new(policy.clone(), config.mcp, vocab.clone())?;
        if let Some(signer) = config.receipt_signer.as_ref() {
            gate = gate.with_receipt_signer(Arc::clone(signer));
        }
        let mcp_session = McpSession::new(gate);
        let probe = ProbeEngine::new(
            BaselineProfile::from_samples(&config.baseline_samples),
            config.probe,
        );
        let mut multimodal = MultimodalEngine::new(policy, vocab)?;
        if let Some(signer) = config.receipt_signer.as_ref() {
            multimodal = multimodal.with_receipt_signer(Arc::clone(signer));
        }

        Ok(Self {
            core,
            mcp_session,
            probe,
            multimodal,
            sentinel: config.sentinel,
        })
    }

    pub fn inspect_text(&self, text: &str) -> sigil_core::Result<SigilOutput> {
        self.core.process_text_segments(&[TextSegment {
            text,
            provenance: Provenance::User,
        }])
    }

    pub fn inspect_segments(
        &self,
        segments: &[TextSegment<'_>],
    ) -> sigil_core::Result<SigilOutput> {
        self.core.process_text_segments(segments)
    }

    pub fn register_mcp_tool(
        &mut self,
        server_id: &str,
        def: &ToolDefinition,
    ) -> sigil_core::Result<ToolRegistrationOutcome> {
        self.mcp_session.register_tool(server_id, def)
    }

    pub fn inspect_mcp_tool_call(
        &mut self,
        server_id: &str,
        tool_name: &str,
        arguments: &serde_json::Value,
    ) -> sigil_core::Result<McpToolCallInspection> {
        let canonical = canonical_json(arguments);
        let request_hash = sha384_hex(format!("{server_id}:{tool_name}:{canonical}").as_bytes());
        self.mcp_session
            .inspect_tool_call(server_id, tool_name, &request_hash, arguments, None)
    }

    pub fn mcp_taint_labels(&self) -> &BTreeSet<TaintLabel> {
        self.mcp_session.taint_labels()
    }

    pub fn inspect_mcp_response(
        &mut self,
        server_id: &str,
        request_hash: &str,
        response: &str,
        schema: Option<&ResponseSchema>,
    ) -> sigil_core::Result<McpInspection> {
        self.mcp_session
            .inspect_response(server_id, request_hash, response, schema)
    }

    pub fn inspect_multimodal(
        &self,
        inputs: &[ModalInput],
    ) -> sigil_core::Result<MultimodalAssessment> {
        self.multimodal.analyze(inputs)
    }

    pub fn inspect_sentinel(
        &self,
        text: &str,
        assessment: Option<&InputAssessment>,
    ) -> SentinelVerdict {
        self.sentinel.classify(text, assessment)
    }

    pub fn compose_sentinel(
        &self,
        assessment: &InputAssessment,
        sentinel: &SentinelVerdict,
    ) -> CompositeVerdict {
        compose_with_sigil(assessment, sentinel)
    }

    pub fn probe_health(
        &self,
        samples: &[ProbeSample],
        canaries: &[sigil_probe::CanaryCase],
        fingerprints: &[sigil_probe::FingerprintProbe],
        boundaries: &[sigil_probe::BoundaryProbe],
    ) -> HealthReport {
        self.probe
            .analyze(samples, canaries, fingerprints, boundaries)
    }

    pub fn mcp_session_mut(&mut self) -> &mut McpSession {
        &mut self.mcp_session
    }
}

#[cfg(test)]
mod tests;
