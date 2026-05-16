//! YARA rule integration for signature-based malware detection
//!
//! This module provides YARA rule scanning capabilities when the `yara` feature is enabled.
//! YARA is a tool used by malware researchers to identify and classify malware samples.
//!
//! When the `yara` feature is disabled, a stub implementation is provided that returns
//! an error indicating the feature is not available.

use std::path::Path;

/// Severity of a YARA match
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum YaraSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl std::fmt::Display for YaraSeverity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            YaraSeverity::Info => write!(f, "INFO"),
            YaraSeverity::Low => write!(f, "LOW"),
            YaraSeverity::Medium => write!(f, "MEDIUM"),
            YaraSeverity::High => write!(f, "HIGH"),
            YaraSeverity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// A single YARA rule match
#[derive(Debug, Clone)]
pub struct YaraMatch {
    /// Rule name that matched
    pub rule_name: String,
    /// Rule namespace
    pub namespace: Option<String>,
    /// Matched strings (patterns that triggered)
    pub matched_strings: Vec<String>,
    /// Meta key-value pairs from the rule
    pub metadata: Vec<(String, String)>,
    /// Tags associated with the rule
    pub tags: Vec<String>,
    /// Severity derived from metadata or default
    pub severity: YaraSeverity,
    /// Description from rule metadata
    pub description: String,
    /// Author from rule metadata
    pub author: Option<String>,
}

/// Summary of YARA scan results
#[derive(Debug, Clone)]
pub struct YaraSummary {
    /// Total files scanned
    pub files_scanned: usize,
    /// Total matches found
    pub total_matches: usize,
    /// Matches by severity
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    /// Individual matches
    pub matches: Vec<YaraMatch>,
}

impl YaraSummary {
    pub fn overall_severity(&self) -> YaraSeverity {
        if self.critical_count > 0 {
            YaraSeverity::Critical
        } else if self.high_count > 0 {
            YaraSeverity::High
        } else if self.medium_count > 0 {
            YaraSeverity::Medium
        } else if self.low_count > 0 {
            YaraSeverity::Low
        } else {
            YaraSeverity::Info
        }
    }

    pub fn is_clean(&self) -> bool {
        self.total_matches == 0
    }
}

/// YARA rule scanner
#[cfg(feature = "yara")]
pub struct YaraScanner {
    rules: Option<yara_x::Rules>,
    pending_rules: Vec<String>,
}

#[cfg(feature = "yara")]
impl YaraScanner {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            rules: None,
            pending_rules: Vec::new(),
        })
    }

    /// Add a YARA rule from a string
    pub fn add_rule_str(&mut self, rule: &str) -> Result<(), String> {
        self.pending_rules.push(rule.to_string());
        Ok(())
    }

    /// Add YARA rules from a file
    pub fn add_rule_file(&mut self, path: &Path) -> Result<(), String> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| format!("Failed to read rule file {:?}: {}", path, e))?;
        self.pending_rules.push(content);
        Ok(())
    }

    /// Add YARA rules from a directory (all .yar/.yara files)
    pub fn add_rule_dir(&mut self, dir: &Path) -> Result<usize, String> {
        let mut count = 0;
        let entries = std::fs::read_dir(dir)
            .map_err(|e| format!("Cannot read directory {:?}: {}", dir, e))?;

        for entry in entries {
            let entry = entry.map_err(|e| format!("Error reading entry: {}", e))?;
            let path = entry.path();
            if path.is_file() {
                if let Some(ext) = path.extension() {
                    if ext == "yar" || ext == "yara" {
                        self.add_rule_file(&path)?;
                        count += 1;
                    }
                }
            }
        }

        Ok(count)
    }

    /// Compile all added rules (must be called before scanning)
    pub fn compile(&mut self) -> Result<(), String> {
        let mut compiler = yara_x::Compiler::new();

        for rule_str in &self.pending_rules {
            compiler
                .add_source(rule_str.as_str())
                .map_err(|e| format!("Failed to add rule source: {}", e))?;
        }

        let rules = compiler.build();

        self.rules = Some(rules);
        self.pending_rules.clear();
        Ok(())
    }

    /// Scan a single file
    pub fn scan_file(&self, path: &Path) -> Result<YaraSummary, String> {
        let rules = self
            .rules
            .as_ref()
            .ok_or("Rules not compiled. Call compile() first.")?;

        let data =
            std::fs::read(path).map_err(|e| format!("Failed to read file {:?}: {}", path, e))?;

        let mut scanner = yara_x::Scanner::new(rules);
        let scan_results = scanner
            .scan(&data)
            .map_err(|e| format!("YARA scan failed: {}", e))?;

        let mut matches = Vec::new();

        for rule in scan_results.matching_rules() {
            let matched_strings: Vec<String> = rule
                .patterns()
                .filter_map(|p| {
                    p.matches().next().map(|m| {
                        let start = m.range().start;
                        let end = (m.range().end).min(start + 100);
                        String::from_utf8_lossy(&data[start..end]).to_string()
                    })
                })
                .collect();

            let metadata: Vec<(String, String)> = rule
                .metadata()
                .map(|(key, value)| {
                    let value_str = match value {
                        yara_x::MetaValue::Integer(i) => i.to_string(),
                        yara_x::MetaValue::Float(f) => f.to_string(),
                        yara_x::MetaValue::Bool(b) => b.to_string(),
                        yara_x::MetaValue::String(s) => s.to_string(),
                        yara_x::MetaValue::Bytes(b) => String::from_utf8_lossy(b).to_string(),
                    };
                    (key.to_string(), value_str)
                })
                .collect();

            let severity = metadata
                .iter()
                .find(|(k, _)| k == "severity" || k == "threat_level")
                .and_then(|(_, v)| match v.to_lowercase().as_str() {
                    "critical" => Some(YaraSeverity::Critical),
                    "high" => Some(YaraSeverity::High),
                    "medium" => Some(YaraSeverity::Medium),
                    "low" => Some(YaraSeverity::Low),
                    _ => None,
                })
                .unwrap_or(YaraSeverity::Medium);

            let description = metadata
                .iter()
                .find(|(k, _)| k == "description")
                .map(|(_, v)| v.clone())
                .unwrap_or_default();

            let author = metadata
                .iter()
                .find(|(k, _)| k == "author")
                .map(|(_, v)| v.clone());

            let tags: Vec<String> = rule.tags().map(|t| t.identifier().to_string()).collect();

            let ns = rule.namespace();
            let namespace = if ns.is_empty() {
                None
            } else {
                Some(ns.to_string())
            };

            matches.push(YaraMatch {
                rule_name: rule.identifier().to_string(),
                namespace,
                matched_strings,
                metadata,
                tags,
                severity,
                description,
                author,
            });
        }

        let mut summary = YaraSummary {
            files_scanned: 1,
            total_matches: matches.len(),
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            matches,
        };

        for m in &summary.matches {
            match m.severity {
                YaraSeverity::Critical => summary.critical_count += 1,
                YaraSeverity::High => summary.high_count += 1,
                YaraSeverity::Medium => summary.medium_count += 1,
                YaraSeverity::Low => summary.low_count += 1,
                YaraSeverity::Info => summary.info_count += 1,
            }
        }

        Ok(summary)
    }

    /// Scan a directory recursively
    pub fn scan_directory(&self, dir: &Path) -> Result<YaraSummary, String> {
        let mut overall = YaraSummary {
            files_scanned: 0,
            total_matches: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            matches: Vec::new(),
        };

        self._walk_and_scan(dir, &mut overall)?;
        Ok(overall)
    }

    fn _walk_and_scan(&self, dir: &Path, summary: &mut YaraSummary) -> Result<(), String> {
        let entries =
            std::fs::read_dir(dir).map_err(|e| format!("Cannot read {:?}: {}", dir, e))?;

        for entry in entries {
            let entry = entry.map_err(|e| format!("Error reading entry: {}", e))?;
            let path = entry.path();

            if path.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if matches!(
                        name,
                        ".git"
                            | "node_modules"
                            | "__pycache__"
                            | ".venv"
                            | "venv"
                            | "target"
                            | "dist"
                            | "build"
                            | ".cache"
                    ) {
                        continue;
                    }
                }
                self._walk_and_scan(&path, summary)?;
            } else if path.is_file() {
                let file_summary = self.scan_file(&path)?;
                summary.files_scanned += file_summary.files_scanned;
                summary.total_matches += file_summary.total_matches;
                summary.critical_count += file_summary.critical_count;
                summary.high_count += file_summary.high_count;
                summary.medium_count += file_summary.medium_count;
                summary.low_count += file_summary.low_count;
                summary.info_count += file_summary.info_count;
                summary.matches.extend(file_summary.matches);
            }
        }

        Ok(())
    }
}

#[cfg(feature = "yara")]
impl Default for YaraScanner {
    fn default() -> Self {
        Self::new().expect("Failed to initialize YARA scanner")
    }
}

/// Stub implementation when YARA feature is not enabled
#[cfg(not(feature = "yara"))]
pub struct YaraScanner;

#[cfg(not(feature = "yara"))]
impl YaraScanner {
    pub fn new() -> Result<Self, String> {
        Err("YARA feature is not enabled. Enable with --features yara".to_string())
    }

    pub fn add_rule_str(&mut self, _rule: &str) -> Result<(), String> {
        Err("YARA feature is not enabled".to_string())
    }

    pub fn add_rule_file(&mut self, _path: &Path) -> Result<(), String> {
        Err("YARA feature is not enabled".to_string())
    }

    pub fn add_rule_dir(&mut self, _dir: &Path) -> Result<usize, String> {
        Err("YARA feature is not enabled".to_string())
    }

    pub fn compile(&mut self) -> Result<(), String> {
        Err("YARA feature is not enabled".to_string())
    }

    pub fn scan_file(&self, _path: &Path) -> Result<YaraSummary, String> {
        Err("YARA feature is not enabled".to_string())
    }

    pub fn scan_directory(&self, _dir: &Path) -> Result<YaraSummary, String> {
        Err("YARA feature is not enabled".to_string())
    }
}

/// Built-in YARA rules for common malware families
pub fn get_builtin_rules() -> &'static str {
    r#"
rule SuspiciousPEHeader {
    meta:
        description = "Detects suspicious PE header characteristics"
        severity = "medium"
        author = "secure-scanner"
    strings:
        $mz = "MZ"
        $pe = "PE\x00\x00"
    condition:
        $mz at 0 and $pe in (0..512)
}

rule SuspiciousStrings {
    meta:
        description = "Detects common malware-related strings"
        severity = "high"
        author = "secure-scanner"
    strings:
        $cmd1 = "cmd.exe" nocase
        $cmd2 = "powershell" nocase
        $cmd3 = "WScript.Shell" nocase
        $cmd4 = "CreateRemoteThread" nocase
        $cmd5 = "VirtualAllocEx" nocase
    condition:
        2 of them
}

rule EncodedPayload {
    meta:
        description = "Detects base64 encoded payloads in scripts"
        severity = "medium"
        author = "secure-scanner"
    strings:
        $b64 = /[A-Za-z0-9+\/]{50,}={0,2}/
    condition:
        $b64
}

rule SuspiciousNetwork {
    meta:
        description = "Detects suspicious network-related API calls"
        severity = "high"
        author = "secure-scanner"
    strings:
        $url = "URLDownloadToFile" nocase
        $http = "InternetOpen" nocase
        $sock = "socket" nocase
        $conn = "connect" nocase
        $recv = "recv" nocase
    condition:
        2 of them
}

rule PersistenceMechanism {
    meta:
        description = "Detects common persistence mechanisms"
        severity = "critical"
        author = "secure-scanner"
    strings:
        $reg1 = "CurrentVersion\\Run" nocase
        $reg2 = "CurrentVersion\\RunOnce" nocase
        $sched = "schtasks" nocase
        $cron = "crontab" nocase
        $startup = "Startup" nocase
    condition:
        any of them
}
"#
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_yara_severity_display() {
        assert_eq!(YaraSeverity::Info.to_string(), "INFO");
        assert_eq!(YaraSeverity::Critical.to_string(), "CRITICAL");
    }

    #[test]
    fn test_yara_summary_overall_severity() {
        let mut summary = YaraSummary {
            files_scanned: 1,
            total_matches: 0,
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            matches: vec![],
        };
        assert_eq!(summary.overall_severity(), YaraSeverity::Info);
        assert!(summary.is_clean());

        summary.high_count = 1;
        summary.total_matches = 1;
        assert_eq!(summary.overall_severity(), YaraSeverity::High);
        assert!(!summary.is_clean());
    }

    #[test]
    fn test_builtin_rules_not_empty() {
        let rules = get_builtin_rules();
        assert!(!rules.is_empty());
        assert!(rules.contains("SuspiciousPEHeader"));
        assert!(rules.contains("SuspiciousStrings"));
        assert!(rules.contains("EncodedPayload"));
        assert!(rules.contains("SuspiciousNetwork"));
        assert!(rules.contains("PersistenceMechanism"));
    }

    #[test]
    fn test_stub_scanner_returns_error() {
        #[cfg(not(feature = "yara"))]
        {
            let result = YaraScanner::new();
            assert!(result.is_err());
        }
    }
}
