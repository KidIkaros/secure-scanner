//! Behavioral detection types and MITRE ATT&CK taxonomy

use std::fmt;

/// Severity levels for behavioral findings
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity {
    /// Informational - notable but not necessarily malicious
    Info,
    /// Low - potentially suspicious, needs context
    Low,
    /// Medium - likely suspicious, warrants investigation
    Medium,
    /// High - strong indicator of malicious behavior
    High,
    /// Critical - confirmed malicious pattern
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Severity::Info => write!(f, "INFO"),
            Severity::Low => write!(f, "LOW"),
            Severity::Medium => write!(f, "MEDIUM"),
            Severity::High => write!(f, "HIGH"),
            Severity::Critical => write!(f, "CRITICAL"),
        }
    }
}

impl From<u8> for Severity {
    fn from(level: u8) -> Self {
        match level {
            0..=19 => Severity::Info,
            20..=39 => Severity::Low,
            40..=59 => Severity::Medium,
            60..=79 => Severity::High,
            _ => Severity::Critical,
        }
    }
}

/// MITRE ATT&CK technique
#[derive(Debug, Clone)]
pub struct MitreTechnique {
    /// Technique ID (e.g., "T1059.001")
    pub id: String,
    /// Technique name (e.g., "Command and Scripting Interpreter: PowerShell")
    pub name: String,
    /// Tactic category (e.g., "Execution", "Persistence")
    pub tactic: String,
    /// URL to MITRE ATT&CK page
    pub url: String,
}

impl MitreTechnique {
    pub fn new(id: &str, name: &str, tactic: &str) -> Self {
        Self {
            id: id.to_string(),
            name: name.to_string(),
            tactic: tactic.to_string(),
            url: format!(
                "https://attack.mitre.org/techniques/{}/",
                id.replace('.', "/")
            ),
        }
    }

    /// Well-known ATT&CK techniques
    pub fn powershell() -> Self {
        Self::new(
            "T1059.001",
            "Command and Scripting Interpreter: PowerShell",
            "Execution",
        )
    }

    pub fn cmd_execution() -> Self {
        Self::new(
            "T1059.003",
            "Command and Scripting Interpreter: Windows Command Shell",
            "Execution",
        )
    }

    pub fn process_injection() -> Self {
        Self::new("T1055", "Process Injection", "Defense Evasion")
    }

    pub fn registry_run_keys() -> Self {
        Self::new(
            "T1547.001",
            "Boot or Logon Autostart Execution: Registry Run Keys",
            "Persistence",
        )
    }

    pub fn scheduled_task() -> Self {
        Self::new(
            "T1053.005",
            "Scheduled Task/Job: Scheduled Task",
            "Persistence",
        )
    }

    pub fn data_exfiltration() -> Self {
        Self::new("T1041", "Exfiltration Over C2 Channel", "Exfiltration")
    }

    pub fn credential_dumping() -> Self {
        Self::new("T1003", "OS Credential Dumping", "Credential Access")
    }

    pub fn obfuscated_files() -> Self {
        Self::new(
            "T1027",
            "Obfuscated Files or Information",
            "Defense Evasion",
        )
    }

    pub fn living_off_the_land() -> Self {
        Self::new("T1218", "System Binary Proxy Execution", "Defense Evasion")
    }

    pub fn network_scanning() -> Self {
        Self::new("T1046", "Network Service Discovery", "Discovery")
    }

    pub fn file_permissions_modification() -> Self {
        Self::new(
            "T1222",
            "File and Directory Permissions Modification",
            "Defense Evasion",
        )
    }

    pub fn masquerading() -> Self {
        Self::new("T1036", "Masquerading", "Defense Evasion")
    }
}

/// A behavioral finding from analysis
#[derive(Debug, Clone)]
pub struct BehaviorFinding {
    /// Description of the finding
    pub description: String,
    /// Severity level
    pub severity: Severity,
    /// MITRE ATT&CK techniques associated
    pub techniques: Vec<MitreTechnique>,
    /// Source of the finding (rule name, indicator type, etc.)
    pub source: String,
    /// Evidence (matched strings, patterns, etc.)
    pub evidence: Vec<String>,
    /// Confidence score (0-100)
    pub confidence: u8,
}

impl BehaviorFinding {
    pub fn new(description: &str, severity: Severity, source: &str) -> Self {
        Self {
            description: description.to_string(),
            severity,
            techniques: Vec::new(),
            source: source.to_string(),
            evidence: Vec::new(),
            confidence: 50,
        }
    }

    pub fn with_technique(mut self, technique: MitreTechnique) -> Self {
        self.techniques.push(technique);
        self
    }

    pub fn with_evidence(mut self, evidence: &str) -> Self {
        self.evidence.push(evidence.to_string());
        self
    }

    pub fn with_confidence(mut self, confidence: u8) -> Self {
        self.confidence = confidence;
        self
    }

    pub fn risk_score(&self) -> u8 {
        let severity_score = match self.severity {
            Severity::Info => 10,
            Severity::Low => 25,
            Severity::Medium => 50,
            Severity::High => 75,
            Severity::Critical => 95,
        };
        // Weight by confidence
        ((severity_score as u32 * self.confidence as u32) / 100) as u8
    }
}

/// Detection engine that produced a finding
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectionEngine {
    /// Sigma rule match
    SigmaRule,
    /// String indicator match
    Indicator,
    /// PE import analysis
    PeImport,
    /// Heuristic analysis
    Heuristic,
    /// Behavioral pattern
    Behavioral,
}
