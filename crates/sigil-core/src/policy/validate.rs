//! Fail-closed policy validation: a control that is configured but cannot run
//! is a configuration error, never a silently disabled detector.

use super::DlpPolicy;
use crate::error::{Result, SigilError};
use serde::Deserialize;
use std::collections::BTreeMap;

fn schema_err(index: usize, entry: &str, why: impl std::fmt::Display) -> SigilError {
    SigilError::Schema(format!(
        "scan.dlp.custom_patterns[{index}] ({entry}): {why}"
    ))
}

impl DlpPolicy {
    pub(super) fn expand_custom_pattern_files(
        &mut self,
        pattern_files: &BTreeMap<String, String>,
    ) -> Result<()> {
        let mut expanded = Vec::with_capacity(self.custom_patterns.len());
        for (index, entry) in self.custom_patterns.iter().enumerate() {
            if !entry.ends_with(".toml") {
                expanded.push(entry.clone());
                continue;
            }
            let raw = pattern_files.get(entry).ok_or_else(|| {
                schema_err(index, entry, "pattern file contents were not supplied")
            })?;
            let patterns =
                parse_custom_pattern_toml(raw).map_err(|err| schema_err(index, entry, err))?;
            expanded.extend(patterns);
        }
        self.custom_patterns = expanded;
        Ok(())
    }

    pub(super) fn validate_custom_patterns(&self) -> Result<()> {
        self.compile_custom_patterns().map(|_| ())
    }

    pub(crate) fn compile_custom_patterns(&self) -> Result<Vec<(String, regex::Regex)>> {
        let mut compiled = Vec::new();
        for (index, entry) in self.custom_patterns.iter().enumerate() {
            if entry.ends_with(".toml") {
                return Err(schema_err(
                    index,
                    entry,
                    "external pattern files must be resolved via Policy::from_toml_str_with_patterns",
                ));
            }
            let re = regex::Regex::new(entry).map_err(|err| {
                schema_err(
                    index,
                    entry,
                    format!("pattern {entry:?} does not compile: {err}"),
                )
            })?;
            compiled.push((entry.clone(), re));
        }
        Ok(compiled)
    }
}

/// Parses a custom DLP pattern file payload (`patterns = ["…"]`).
pub fn parse_custom_pattern_toml(contents: &str) -> Result<Vec<String>> {
    #[derive(Deserialize)]
    struct CustomPatternFile {
        patterns: Vec<String>,
    }
    let file: CustomPatternFile = toml::from_str(contents)?;
    Ok(file.patterns)
}

#[cfg(test)]
mod tests {
    use crate::error::SigilError;
    use crate::policy::Policy;
    use std::collections::BTreeMap;

    fn policy_with(entry: &str, files: &BTreeMap<String, String>) -> crate::error::Result<Policy> {
        let raw = format!("[scan.dlp]\ncustom_patterns = [{entry:?}]\n");
        Policy::from_toml_str_with_patterns(&raw, files)
    }

    fn assert_rejected(result: crate::error::Result<Policy>, needle: &str) {
        match result {
            Err(SigilError::Schema(message)) => {
                assert!(message.contains("scan.dlp.custom_patterns["), "{message}");
                assert!(message.contains(needle), "{message} lacks {needle:?}");
            }
            other => panic!("configured-but-unusable DLP must fail closed, got {other:?}"),
        }
    }

    #[test]
    fn missing_pattern_file_is_a_config_error_not_a_disabled_detector() {
        assert_rejected(
            policy_with("missing-patterns.toml", &BTreeMap::new()),
            "missing-patterns.toml",
        );
    }

    #[test]
    fn malformed_and_empty_pattern_files_are_rejected() {
        for (name, body) in [
            ("malformed.toml", "patterns = \"not an array\""),
            ("empty.toml", ""),
        ] {
            let files = BTreeMap::from([(name.to_string(), body.to_string())]);
            assert_rejected(policy_with(name, &files), name);
        }
    }

    #[test]
    fn uncompilable_inline_and_file_patterns_are_rejected() {
        assert_rejected(
            policy_with("[unclosed", &BTreeMap::new()),
            "does not compile",
        );
        let files = BTreeMap::from([(
            "badregex.toml".to_string(),
            "patterns = [\"OK-[0-9]+\", \"(open\"]".to_string(),
        )]);
        assert_rejected(policy_with("badregex.toml", &files), "(open");
    }

    #[test]
    fn valid_file_and_inline_patterns_load_in_memory() {
        let files = BTreeMap::from([(
            "valid.toml".to_string(),
            "patterns = [\"TOKEN-[A-Z]+\"]".to_string(),
        )]);
        let toml = "[scan.dlp]\ncustom_patterns = [\"valid.toml\", \"SECRET-[0-9]+\"]\n";
        let policy =
            Policy::from_toml_str_with_patterns(toml, &files).expect("valid custom patterns load");
        assert_eq!(policy.scan.dlp.custom_patterns.len(), 2);
        assert!(Policy::from_toml_str("").is_ok());
    }

    #[test]
    fn compiled_custom_dlp_snapshot_runs_without_filesystem() {
        let mut unvalidated = Policy::default();
        unvalidated
            .scan
            .dlp
            .custom_patterns
            .push("unresolved.toml".to_string());
        assert!(crate::Sigil::new(crate::Vocab::tiktoken("cl100k_base"), unvalidated).is_err());

        let files = BTreeMap::from([(
            "snapshot.toml".to_string(),
            "patterns = [\"SECRET-[0-9]{4}\"]".to_string(),
        )]);
        let policy = Policy::from_toml_str_with_patterns(
            "[scan.dlp]\ncustom_patterns = [\"snapshot.toml\"]\n",
            &files,
        )
        .expect("load policy");
        let engine =
            crate::Sigil::new(crate::Vocab::tiktoken("cl100k_base"), policy).expect("engine");
        let out = engine
            .scan_text("leaked SECRET-1234 in output")
            .expect("scan succeeds using compiled snapshot");
        assert!(!out.assessment.dlp_findings.is_empty());
    }
}
