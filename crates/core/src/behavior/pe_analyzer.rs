//! PE import/behavior analyzer

use crate::behavior::types::{BehaviorFinding, MitreTechnique, Severity};

type ImportEntry = (&'static str, &'static str, Severity, fn() -> MitreTechnique);

/// Suspicious Windows API imports grouped by behavior category
const SUSPICIOUS_IMPORTS: &[ImportEntry] = &[
    // Process Injection
    (
        "VirtualAllocEx",
        "Remote memory allocation",
        Severity::High,
        MitreTechnique::process_injection,
    ),
    (
        "WriteProcessMemory",
        "Remote process memory write",
        Severity::High,
        MitreTechnique::process_injection,
    ),
    (
        "CreateRemoteThread",
        "Remote thread creation",
        Severity::Critical,
        MitreTechnique::process_injection,
    ),
    (
        "NtCreateThreadEx",
        "Native thread creation",
        Severity::Critical,
        MitreTechnique::process_injection,
    ),
    (
        "RtlCreateUserThread",
        "RTL thread creation",
        Severity::High,
        MitreTechnique::process_injection,
    ),
    (
        "QueueUserAPC",
        "APC injection",
        Severity::High,
        MitreTechnique::process_injection,
    ),
    (
        "SetWindowsHookEx",
        "Windows hook injection",
        Severity::Medium,
        MitreTechnique::process_injection,
    ),
    // Credential Access
    (
        "LsaRetrievePrivateData",
        "LSA credential access",
        Severity::Critical,
        MitreTechnique::credential_dumping,
    ),
    (
        "SamIConnect",
        "SAM database access",
        Severity::Critical,
        MitreTechnique::credential_dumping,
    ),
    (
        "CredRead",
        "Credential read",
        Severity::High,
        MitreTechnique::credential_dumping,
    ),
    (
        "CredWrite",
        "Credential write",
        Severity::Medium,
        MitreTechnique::credential_dumping,
    ),
    // Persistence
    (
        "RegSetValueEx",
        "Registry value modification",
        Severity::Medium,
        MitreTechnique::registry_run_keys,
    ),
    (
        "RegCreateKeyEx",
        "Registry key creation",
        Severity::Low,
        MitreTechnique::registry_run_keys,
    ),
    // Evasion
    (
        "NtSetInformationProcess",
        "Process information manipulation",
        Severity::High,
        MitreTechnique::obfuscated_files,
    ),
    (
        "VirtualProtect",
        "Memory protection change",
        Severity::Medium,
        MitreTechnique::obfuscated_files,
    ),
    ("VirtualAlloc", "Memory allocation", Severity::Low, || {
        MitreTechnique::new(
            "T1027",
            "Obfuscated Files or Information",
            "Defense Evasion",
        )
    }),
    // Discovery
    (
        "NetShareEnum",
        "Network share enumeration",
        Severity::Medium,
        MitreTechnique::network_scanning,
    ),
    (
        "WNetOpenEnum",
        "Network resource enumeration",
        Severity::Medium,
        MitreTechnique::network_scanning,
    ),
    // Execution
    (
        "WinExec",
        "Legacy process execution",
        Severity::Medium,
        MitreTechnique::cmd_execution,
    ),
    (
        "ShellExecute",
        "Shell execution",
        Severity::Low,
        MitreTechnique::cmd_execution,
    ),
    (
        "CreateProcess",
        "Process creation",
        Severity::Low,
        MitreTechnique::cmd_execution,
    ),
];

/// Analyzes PE file content for suspicious import patterns
pub struct PeBehaviorAnalyzer;

impl PeBehaviorAnalyzer {
    pub fn new() -> Self {
        Self
    }

    /// Analyze PE content for suspicious imports
    /// Works on both raw PE data and extracted import strings
    pub fn analyze(&self, content: &str) -> Vec<BehaviorFinding> {
        let mut findings = Vec::new();
        let lower = content.to_lowercase();

        for (import, desc, severity, technique_fn) in SUSPICIOUS_IMPORTS {
            if lower.contains(&import.to_lowercase()) {
                let mut finding = BehaviorFinding::new(desc, *severity, "pe_import")
                    .with_technique(technique_fn())
                    .with_evidence(import)
                    .with_confidence(match severity {
                        Severity::Critical => 85,
                        Severity::High => 70,
                        Severity::Medium => 50,
                        Severity::Low => 30,
                        _ => 20,
                    });

                // Boost confidence if multiple suspicious imports found
                if findings.len() > 2 {
                    finding.confidence = finding.confidence.min(100).saturating_add(10);
                }

                findings.push(finding);
            }
        }

        findings
    }

    /// Analyze a list of import names directly
    pub fn analyze_imports(&self, imports: &[&str]) -> Vec<BehaviorFinding> {
        let content = imports.join("\n");
        self.analyze(&content)
    }
}

impl Default for PeBehaviorAnalyzer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_process_injection() {
        let analyzer = PeBehaviorAnalyzer::new();
        let content = "kernel32.dll: VirtualAllocEx, WriteProcessMemory, CreateRemoteThread";
        let findings = analyzer.analyze(content);
        assert!(!findings.is_empty());
        assert!(findings
            .iter()
            .any(|f| f.description.contains("Remote thread")));
    }

    #[test]
    fn test_detect_credential_access() {
        let analyzer = PeBehaviorAnalyzer::new();
        let content = "advapi32.dll: CredRead, LsaRetrievePrivateData";
        let findings = analyzer.analyze(content);
        assert!(!findings.is_empty());
        assert!(findings
            .iter()
            .any(|f| f.description.contains("credential")));
    }

    #[test]
    fn test_no_findings_for_clean_imports() {
        let analyzer = PeBehaviorAnalyzer::new();
        let content = "kernel32.dll: GetProcAddress, LoadLibraryA\nuser32.dll: MessageBoxA";
        let findings = analyzer.analyze(content);
        // LoadLibraryA and GetProcAddress are common, not flagged
        // MessageBoxA is not suspicious
        assert!(findings.is_empty());
    }
}
