//! Rule generation engine using LLM

use crate::behavior::sigma::SigmaRule;
use crate::behavior::types::{BehaviorFinding, MitreTechnique, Severity};
use crate::llm::provider::{LlmProvider, LlmConfig, HttpLlmProvider, LlmResponse};

/// Request for rule generation
#[derive(Debug, Clone)]
pub struct GenerationRequest {
    /// Description of the threat or behavior to detect
    pub threat_description: String,
    /// Sample content (malicious file content, script, etc.)
    pub sample_content: Option<String>,
    /// Observed indicators (strings, patterns, behaviors)
    pub indicators: Vec<String>,
    /// MITRE ATT&CK technique (if known)
    pub technique: Option<MitreTechnique>,
    /// Desired severity level
    pub severity: Option<Severity>,
    /// Additional context
    pub context: Option<String>,
}

impl GenerationRequest {
    pub fn new(threat_description: &str) -> Self {
        Self {
            threat_description: threat_description.to_string(),
            sample_content: None,
            indicators: Vec::new(),
            technique: None,
            severity: None,
            context: None,
        }
    }

    pub fn with_sample(mut self, content: &str) -> Self {
        self.sample_content = Some(content.to_string());
        self
    }

    pub fn with_indicators(mut self, indicators: Vec<String>) -> Self {
        self.indicators = indicators;
        self
    }

    pub fn with_technique(mut self, technique: MitreTechnique) -> Self {
        self.technique = Some(technique);
        self
    }

    pub fn with_severity(mut self, severity: Severity) -> Self {
        self.severity = Some(severity);
        self
    }

    pub fn with_context(mut self, context: &str) -> Self {
        self.context = Some(context.to_string());
        self
    }

    /// Build a generation request from a behavioral finding
    pub fn from_finding(finding: &BehaviorFinding, sample: Option<&str>) -> Self {
        let mut req = Self::new(&finding.description)
            .with_indicators(finding.evidence.clone());

        if let Some(technique) = finding.techniques.first() {
            req = req.with_technique(technique.clone());
        }

        if let Some(content) = sample {
            req = req.with_sample(content);
        }

        req
    }
}

/// Result of rule generation
#[derive(Debug, Clone)]
pub struct GenerationResult {
    /// Generated Sigma rule (if successful)
    pub rule: Option<SigmaRule>,
    /// Raw LLM response
    pub raw_response: String,
    /// Whether generation succeeded
    pub success: bool,
    /// Error message (if failed)
    pub error: Option<String>,
    /// Tokens used
    pub tokens_used: u32,
}

impl GenerationResult {
    pub fn success(rule: SigmaRule, raw: &str, tokens: u32) -> Self {
        Self {
            rule: Some(rule),
            raw_response: raw.to_string(),
            success: true,
            error: None,
            tokens_used: tokens,
        }
    }

    pub fn failure(error: &str, raw: &str) -> Self {
        Self {
            rule: None,
            raw_response: raw.to_string(),
            success: false,
            error: Some(error.to_string()),
            tokens_used: 0,
        }
    }
}

/// Rule generation engine
pub struct RuleGenerator {
    provider: Box<dyn LlmProvider>,
}

impl RuleGenerator {
    pub fn new(provider: Box<dyn LlmProvider>) -> Self {
        Self { provider }
    }

    /// Create with default Ollama provider
    pub fn with_ollama(model: &str) -> Self {
        Self::new(Box::new(HttpLlmProvider::new(LlmConfig::ollama(model))))
    }

    /// Create with OpenAI provider
    pub fn with_openai(model: &str, api_key: &str) -> Self {
        Self::new(Box::new(HttpLlmProvider::new(LlmConfig::openai(model, api_key))))
    }

    /// Create with custom provider
    pub fn with_config(config: LlmConfig) -> Self {
        Self::new(Box::new(HttpLlmProvider::new(config)))
    }

    /// Generate a Sigma rule from a request
    pub fn generate(&self, request: &GenerationRequest) -> GenerationResult {
        let prompt = self.build_prompt(request);

        match self.provider.generate(&prompt) {
            Ok(response) => self.process_response(&response, request),
            Err(e) => GenerationResult::failure(&e, ""),
        }
    }

    /// Generate rules from multiple behavioral findings
    pub fn generate_from_findings(
        &self,
        findings: &[BehaviorFinding],
        sample_content: Option<&str>,
    ) -> Vec<GenerationResult> {
        findings
            .iter()
            .filter(|f| f.risk_score() >= 50) // Only generate rules for meaningful findings
            .map(|f| {
                let request = GenerationRequest::from_finding(f, sample_content);
                self.generate(&request)
            })
            .collect()
    }

    /// Generate a rule from raw suspicious content
    pub fn generate_from_content(&self, content: &str, description: &str) -> GenerationResult {
        let request = GenerationRequest::new(description)
            .with_sample(content);
        self.generate(&request)
    }

    /// Build the prompt for rule generation
    fn build_prompt(&self, request: &GenerationRequest) -> String {
        let mut prompt = String::new();

        prompt.push_str("Generate a Sigma detection rule for the following threat.\n\n");
        prompt.push_str(&format!("THREAT: {}\n\n", request.threat_description));

        if let Some(ref technique) = request.technique {
            prompt.push_str(&format!("MITRE ATT&CK: {} ({}) - {}\n\n",
                technique.id, technique.name, technique.tactic));
        }

        if let Some(ref severity) = request.severity {
            let level = match severity {
                Severity::Critical => "critical",
                Severity::High => "high",
                Severity::Medium => "medium",
                Severity::Low => "low",
                Severity::Info => "low",
            };
            prompt.push_str(&format!("SEVERITY: {}\n\n", level));
        }

        if !request.indicators.is_empty() {
            prompt.push_str("INDICATORS:\n");
            for indicator in &request.indicators {
                prompt.push_str(&format!("- {}\n", indicator));
            }
            prompt.push('\n');
        }

        if let Some(ref sample) = request.sample_content {
            // Truncate sample to avoid token limits
            let truncated = if sample.len() > 2000 {
                &sample[..2000]
            } else {
                sample.as_str()
            };
            prompt.push_str(&format!("SAMPLE CONTENT:\n```\n{}\n```\n\n", truncated));
        }

        if let Some(ref context) = request.context {
            prompt.push_str(&format!("CONTEXT: {}\n\n", context));
        }

        prompt.push_str("Output ONLY a valid Sigma rule in this format:\n");
        prompt.push_str("title: <descriptive title>\n");
        prompt.push_str("id: <unique-id>\n");
        prompt.push_str("level: <low|medium|high|critical>\n");
        prompt.push_str("description: <description>\n");
        prompt.push_str("tactic: <tactic>\n");
        prompt.push_str("technique: <TXXXX>\n");
        prompt.push_str("detection:\n");
        prompt.push_str("  strings:\n");
        prompt.push_str("    - \"<pattern1>\"\n");
        prompt.push_str("    - \"<pattern2>\"\n");
        prompt.push_str("  condition: any\n");
        prompt.push_str("\nDo NOT include any explanation or markdown formatting.\n");

        prompt
    }

    /// Process LLM response and extract Sigma rule
    fn process_response(&self, response: &LlmResponse, _request: &GenerationRequest) -> GenerationResult {
        let content = response.content.trim();

        // Try to extract YAML block if wrapped in markdown
        let yaml_content = if content.starts_with("```") {
            // Extract content between ```yaml and ```
            content
                .trim_start_matches("```yaml")
                .trim_start_matches("```")
                .trim_end_matches("```")
                .trim()
        } else {
            content
        };

        match SigmaRule::parse(yaml_content) {
            Ok(rule) => GenerationResult::success(rule, &response.content, response.tokens_used),
            Err(e) => GenerationResult::failure(
                &format!("Failed to parse generated rule: {}", e),
                &response.content,
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Mock provider for testing
    struct MockProvider {
        response: String,
    }

    impl LlmProvider for MockProvider {
        fn generate(&self, _prompt: &str) -> Result<LlmResponse, String> {
            Ok(LlmResponse {
                content: self.response.clone(),
                tokens_used: 100,
                truncated: false,
            })
        }

        fn name(&self) -> &str { "mock" }
    }

    #[test]
    fn test_generator_builds_prompt() {
        let mock = MockProvider { response: String::new() };
        let generator = RuleGenerator::new(Box::new(mock));

        let request = GenerationRequest::new("Test threat")
            .with_sample("sample content")
            .with_indicators(vec!["indicator1".into()])
            .with_technique(MitreTechnique::powershell())
            .with_severity(Severity::High);

        let prompt = generator.build_prompt(&request);
        assert!(prompt.contains("Test threat"));
        assert!(prompt.contains("sample content"));
        assert!(prompt.contains("indicator1"));
        assert!(prompt.contains("T1059.001"));
        assert!(prompt.contains("SEVERITY: high"));
    }

    #[test]
    fn test_generator_parses_valid_rule() {
        let mock_response = r#"title: Test Rule
id: test-001
level: high
description: Test description
tactic: execution
technique: T1059
detection:
  strings:
    - "test_pattern"
  condition: any"#;

        let mock = MockProvider { response: mock_response.to_string() };
        let generator = RuleGenerator::new(Box::new(mock));

        let request = GenerationRequest::new("test");
        let result = generator.generate(&request);

        assert!(result.success);
        assert!(result.rule.is_some());
        let rule = result.rule.unwrap();
        assert_eq!(rule.title, "Test Rule");
        assert_eq!(rule.strings, vec!["test_pattern"]);
    }

    #[test]
    fn test_generator_handles_markdown_wrapped() {
        let mock_response = r#"```yaml
title: Markdown Rule
id: md-001
level: medium
description: Markdown wrapped
tactic: execution
technique: T1059
detection:
  strings:
    - "md_pattern"
  condition: any
```"#;

        let mock = MockProvider { response: mock_response.to_string() };
        let generator = RuleGenerator::new(Box::new(mock));

        let result = generator.generate(&GenerationRequest::new("test"));

        assert!(result.success);
        assert_eq!(result.rule.as_ref().unwrap().title, "Markdown Rule");
    }

    #[test]
    fn test_generator_handles_invalid_response() {
        let mock = MockProvider { response: "This is not a valid rule".to_string() };
        let generator = RuleGenerator::new(Box::new(mock));

        let result = generator.generate(&GenerationRequest::new("test"));

        assert!(!result.success);
        assert!(result.error.is_some());
    }

    #[test]
    fn test_generate_from_findings() {
        let mock_response = r#"title: Finding Rule
id: finding-001
level: high
description: Generated from finding
tactic: execution
technique: T1059
detection:
  strings:
    - "finding_pattern"
  condition: any"#;

        let mock = MockProvider { response: mock_response.to_string() };
        let generator = RuleGenerator::new(Box::new(mock));

        let finding = BehaviorFinding::new("Test finding", Severity::High, "test").with_confidence(80)
            .with_technique(MitreTechnique::powershell())
            .with_evidence("evidence1");

        let results = generator.generate_from_findings(&[finding], None);
        assert!(!results.is_empty());
        assert!(results[0].success);
    }
}
