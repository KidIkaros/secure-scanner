//! Rule validation and sanitization

use crate::behavior::sigma::SigmaRule;

/// Validates and sanitizes generated Sigma rules
pub struct RuleValidator;

impl RuleValidator {
    pub fn new() -> Self {
        Self
    }

    /// Validate a Sigma rule for correctness and safety
    pub fn validate(&self, rule: &SigmaRule) -> ValidationResult {
        let mut issues = Vec::new();

        if rule.title.is_empty() {
            issues.push(ValidationIssue::Error("Title is empty".into()));
        }
        if rule.id.is_empty() {
            issues.push(ValidationIssue::Error("ID is empty".into()));
        }
        if rule.description.is_empty() {
            issues.push(ValidationIssue::Warning("Description is empty".into()));
        }
        if rule.strings.is_empty() {
            issues.push(ValidationIssue::Error("No detection strings".into()));
        }

        for pattern in &rule.strings {
            if pattern.len() < 3 {
                issues.push(ValidationIssue::Warning(format!(
                    "String pattern too short (may cause false positives): '{}'",
                    pattern
                )));
            }
            if pattern == "." || pattern == "*" || pattern == ".*" {
                issues.push(ValidationIssue::Error(format!(
                    "Overly broad pattern: '{}'",
                    pattern
                )));
            }
            if pattern.contains("${") || pattern.contains("`") {
                issues.push(ValidationIssue::Warning(
                    "Pattern contains shell interpolation characters".into(),
                ));
            }
        }

        if rule.condition.is_empty() {
            issues.push(ValidationIssue::Error("Condition is empty".into()));
        } else if !["any", "all"].contains(&rule.condition.as_str()) {
            issues.push(ValidationIssue::Warning(format!(
                "Non-standard condition: '{}'",
                rule.condition
            )));
        }

        let mut seen = std::collections::HashSet::new();
        for pattern in &rule.strings {
            if !seen.insert(pattern.to_lowercase()) {
                issues.push(ValidationIssue::Warning(format!(
                    "Duplicate string pattern: '{}'",
                    pattern
                )));
            }
        }

        ValidationResult {
            is_valid: issues
                .iter()
                .all(|i| !matches!(i, ValidationIssue::Error(_))),
            issues,
        }
    }

    /// Sanitize a rule by fixing common issues
    pub fn sanitize(&self, rule: &SigmaRule) -> SigmaRule {
        let mut sanitized = rule.clone();
        sanitized.strings.retain(|s| !s.trim().is_empty());
        let mut seen = std::collections::HashSet::new();
        sanitized.strings.retain(|s| seen.insert(s.to_lowercase()));
        if !["any", "all"].contains(&sanitized.condition.as_str()) {
            sanitized.condition = "any".into();
        }
        sanitized
    }

    /// Validate and sanitize in one step
    pub fn validate_and_sanitize(&self, rule: &SigmaRule) -> (SigmaRule, ValidationResult) {
        let validation = self.validate(rule);
        let sanitized = self.sanitize(rule);
        (sanitized, validation)
    }
}

impl Default for RuleValidator {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone)]
pub enum ValidationIssue {
    Error(String),
    Warning(String),
}

#[derive(Debug, Clone)]
pub struct ValidationResult {
    pub is_valid: bool,
    pub issues: Vec<ValidationIssue>,
}

impl ValidationResult {
    pub fn errors(&self) -> Vec<&str> {
        self.issues
            .iter()
            .filter_map(|i| match i {
                ValidationIssue::Error(msg) => Some(msg.as_str()),
                _ => None,
            })
            .collect()
    }

    pub fn warnings(&self) -> Vec<&str> {
        self.issues
            .iter()
            .filter_map(|i| match i {
                ValidationIssue::Warning(msg) => Some(msg.as_str()),
                _ => None,
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_rule(strings: Vec<&str>, condition: &str) -> SigmaRule {
        SigmaRule {
            title: "Test".into(),
            id: "test-001".into(),
            level: crate::behavior::sigma::SigmaLevel::Medium,
            description: "Test rule".into(),
            tactic: "execution".into(),
            technique: "T1059".into(),
            strings: strings.into_iter().map(|s| s.to_string()).collect(),
            condition: condition.into(),
        }
    }

    #[test]
    fn test_valid_rule() {
        let validator = RuleValidator::new();
        let rule = make_rule(vec!["Invoke-WebRequest"], "any");
        let result = validator.validate(&rule);
        assert!(result.is_valid);
        assert!(result.issues.is_empty());
    }

    #[test]
    fn test_empty_strings() {
        let validator = RuleValidator::new();
        let rule = make_rule(vec![], "any");
        let result = validator.validate(&rule);
        assert!(!result.is_valid);
    }

    #[test]
    fn test_sanitize_removes_duplicates() {
        let validator = RuleValidator::new();
        let rule = make_rule(vec!["Pattern", "pattern", "PATTERN"], "any");
        let sanitized = validator.sanitize(&rule);
        assert_eq!(sanitized.strings.len(), 1);
    }

    #[test]
    fn test_validate_and_sanitize() {
        let validator = RuleValidator::new();
        let rule = make_rule(vec!["test", "test", ""], "unknown");
        let (sanitized, validation) = validator.validate_and_sanitize(&rule);
        assert_eq!(sanitized.strings.len(), 1);
        assert_eq!(sanitized.condition, "any");
        assert!(validation.is_valid);
    }
}
