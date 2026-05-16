//! Types for LLM rule generation

use crate::behavior::sigma::SigmaRule;
use crate::behavior::types::{BehaviorFinding, MitreTechnique, Severity};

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
        let mut req = Self::new(&finding.description).with_indicators(finding.evidence.clone());

        if let Some(technique) = finding.techniques.first() {
            req = req.with_technique(technique.clone());
        }

        if let Some(content) = sample {
            req = req.with_sample(content);
        }

        req
    }

    /// Build a prompt string for the LLM plugin to consume
    pub fn build_prompt(&self) -> String {
        let mut prompt = String::new();
        prompt.push_str("Generate a Sigma detection rule for the following threat.\n\n");
        prompt.push_str(&format!("THREAT: {}\n\n", self.threat_description));

        if let Some(ref technique) = self.technique {
            prompt.push_str(&format!(
                "MITRE ATT&CK: {} ({}) - {}\n\n",
                technique.id, technique.name, technique.tactic
            ));
        }

        if let Some(ref severity) = self.severity {
            let level = match severity {
                Severity::Critical => "critical",
                Severity::High => "high",
                Severity::Medium => "medium",
                Severity::Low => "low",
                Severity::Info => "low",
            };
            prompt.push_str(&format!("SEVERITY: {}\n\n", level));
        }

        if !self.indicators.is_empty() {
            prompt.push_str("INDICATORS:\n");
            for indicator in &self.indicators {
                prompt.push_str(&format!("- {}\n", indicator));
            }
            prompt.push('\n');
        }

        if let Some(ref sample) = self.sample_content {
            let truncated = if sample.len() > 2000 {
                &sample[..2000]
            } else {
                sample.as_str()
            };
            prompt.push_str(&format!("SAMPLE CONTENT:\n```\n{}\n```\n\n", truncated));
        }

        if let Some(ref context) = self.context {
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
        prompt.push_str("  condition: any\n");
        prompt.push_str("\nDo NOT include any explanation or markdown formatting.\n");

        prompt
    }
}

/// Result of rule generation
#[derive(Debug, Clone)]
pub struct GenerationResult {
    /// Generated Sigma rule (if successful)
    pub rule: Option<SigmaRule>,
    /// Raw plugin response
    pub raw_response: String,
    /// Whether generation succeeded
    pub success: bool,
    /// Error message (if failed)
    pub error: Option<String>,
    /// Tokens/cost info (plugin-specific)
    pub metadata: std::collections::HashMap<String, String>,
}

impl GenerationResult {
    pub fn success(rule: SigmaRule, raw: &str) -> Self {
        Self {
            rule: Some(rule),
            raw_response: raw.to_string(),
            success: true,
            error: None,
            metadata: std::collections::HashMap::new(),
        }
    }

    pub fn failure(error: &str, raw: &str) -> Self {
        Self {
            rule: None,
            raw_response: raw.to_string(),
            success: false,
            error: Some(error.to_string()),
            metadata: std::collections::HashMap::new(),
        }
    }

    pub fn with_metadata(mut self, key: &str, value: &str) -> Self {
        self.metadata.insert(key.to_string(), value.to_string());
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_request_builds_prompt() {
        let request = GenerationRequest::new("Test threat")
            .with_sample("sample content")
            .with_indicators(vec!["indicator1".into()])
            .with_technique(MitreTechnique::powershell())
            .with_severity(Severity::High);

        let prompt = request.build_prompt();
        assert!(prompt.contains("Test threat"));
        assert!(prompt.contains("sample content"));
        assert!(prompt.contains("indicator1"));
        assert!(prompt.contains("T1059.001"));
        assert!(prompt.contains("SEVERITY: high"));
    }

    #[test]
    fn test_generation_result_success() {
        let rule = SigmaRule {
            title: "Test".into(),
            id: "1".into(),
            level: crate::behavior::sigma::SigmaLevel::Medium,
            description: String::new(),
            tactic: String::new(),
            technique: String::new(),
            strings: vec!["test".into()],
            condition: "any".into(),
        };
        let result = GenerationResult::success(rule, "raw");
        assert!(result.success);
        assert!(result.rule.is_some());
    }

    #[test]
    fn test_generation_result_failure() {
        let result = GenerationResult::failure("error", "raw");
        assert!(!result.success);
        assert!(result.error.is_some());
    }
}
