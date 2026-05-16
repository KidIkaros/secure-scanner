//! Plugin harness interface for LLM rule generation
//!
//! External tools implement this trait to connect any LLM service to the scanner.
//! The scanner core has zero HTTP dependencies — all LLM communication
//! is handled by the plugin implementation.

use crate::behavior::types::BehaviorFinding;
use crate::llm::types::{GenerationRequest, GenerationResult};

/// Plugin trait for LLM-assisted rule generation
///
/// Implement this trait to connect any LLM service to the scanner.
/// The plugin receives structured generation requests and returns
/// validated Sigma rules.
pub trait RuleGeneratorPlugin: Send + Sync {
    /// Generate a Sigma rule from a structured request
    fn generate(&self, request: &GenerationRequest) -> GenerationResult;

    /// Generate rules from multiple behavioral findings
    fn generate_from_findings(
        &self,
        findings: &[BehaviorFinding],
        sample_content: Option<&str>,
    ) -> Vec<GenerationResult> {
        findings
            .iter()
            .filter(|f| f.risk_score() >= 50)
            .map(|f| {
                let request = GenerationRequest::from_finding(f, sample_content);
                self.generate(&request)
            })
            .collect()
    }

    /// Plugin name/identifier
    fn name(&self) -> &str;
}

/// No-op plugin (default when no LLM is configured)
pub struct NoOpPlugin;

impl RuleGeneratorPlugin for NoOpPlugin {
    fn generate(&self, _request: &GenerationRequest) -> GenerationResult {
        GenerationResult::failure(
            "No LLM plugin configured. Implement RuleGeneratorPlugin to enable rule generation.",
            "",
        )
    }

    fn name(&self) -> &str {
        "noop"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_noop_plugin_returns_failure() {
        let plugin = NoOpPlugin;
        let request = GenerationRequest::new("test");
        let result = plugin.generate(&request);
        assert!(!result.success);
        assert!(result.error.is_some());
    }

    /// Example mock plugin for testing
    struct MockPlugin;

    impl RuleGeneratorPlugin for MockPlugin {
        fn generate(&self, request: &GenerationRequest) -> GenerationResult {
            let rule = crate::behavior::sigma::SigmaRule {
                title: format!("Mock: {}", request.threat_description),
                id: "mock-001".into(),
                level: crate::behavior::sigma::SigmaLevel::High,
                description: request.threat_description.clone(),
                tactic: "execution".into(),
                technique: request
                    .technique
                    .as_ref()
                    .map(|t| t.id.clone())
                    .unwrap_or_default(),
                strings: request.indicators.clone(),
                condition: "any".into(),
            };
            GenerationResult::success(rule, "mock response")
        }

        fn name(&self) -> &str {
            "mock"
        }
    }

    #[test]
    fn test_mock_plugin_generates_rules() {
        let plugin = MockPlugin;
        let request =
            GenerationRequest::new("Test threat").with_indicators(vec!["pattern1".into()]);
        let result = plugin.generate(&request);
        assert!(result.success);
        assert_eq!(result.rule.as_ref().unwrap().title, "Mock: Test threat");
    }

    #[test]
    fn test_mock_plugin_from_findings() {
        use crate::behavior::types::Severity;
        let plugin = MockPlugin;
        let finding = BehaviorFinding::new("Test", Severity::High, "test")
            .with_confidence(80)
            .with_evidence("evidence1");
        let results = plugin.generate_from_findings(&[finding], None);
        assert!(!results.is_empty());
        assert!(results[0].success);
    }
}
