//! Scan result types

use std::path::PathBuf;
use std::time::SystemTime;

/// Overall scan status for a single file
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanStatus {
    /// File is clean
    Clean,
    /// File matched a known threat
    Infected(ThreatInfo),
    /// File is suspicious but not confirmed
    Suspicious(String),
    /// Error during scanning
    Error(String),
    /// File was skipped (e.g., too large, excluded)
    Skipped(String),
}

/// Information about a detected threat
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ThreatInfo {
    /// Threat name/signature that matched
    pub name: String,
    /// Detection engine that found it
    pub engine: DetectionEngine,
    /// Severity level (0-100)
    pub severity: u8,
    /// MITRE ATT&CK technique ID (if applicable)
    pub technique_id: Option<String>,
}

/// Which engine detected the threat
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectionEngine {
    /// Hash-based detection
    HashMatch,
    /// Signature/pattern matching
    Signature,
    /// Heuristic analysis
    Heuristic,
    /// Behavioral analysis
    Behavioral,
    /// YARA rule match
    Yara,
}

/// Full scan result for a file
#[derive(Debug, Clone)]
pub struct ScanResult {
    pub path: PathBuf,
    pub file_type: Option<String>,
    pub file_size: u64,
    pub status: ScanStatus,
    pub scan_time_ms: u64,
    pub timestamp: SystemTime,
    /// Hashes computed during scan
    pub sha256: Option<String>,
    pub sha3_256: Option<String>,
}

impl ScanResult {
    pub fn clean(path: PathBuf, file_size: u64, scan_time_ms: u64) -> Self {
        Self {
            path,
            file_type: None,
            file_size,
            status: ScanStatus::Clean,
            scan_time_ms,
            timestamp: SystemTime::now(),
            sha256: None,
            sha3_256: None,
        }
    }

    pub fn infected(path: PathBuf, file_size: u64, scan_time_ms: u64, threat: ThreatInfo) -> Self {
        Self {
            path,
            file_type: None,
            file_size,
            status: ScanStatus::Infected(threat),
            scan_time_ms,
            timestamp: SystemTime::now(),
            sha256: None,
            sha3_256: None,
        }
    }

    pub fn error(path: PathBuf, message: String) -> Self {
        Self {
            path,
            file_type: None,
            file_size: 0,
            status: ScanStatus::Error(message),
            scan_time_ms: 0,
            timestamp: SystemTime::now(),
            sha256: None,
            sha3_256: None,
        }
    }

    pub fn is_clean(&self) -> bool {
        matches!(self.status, ScanStatus::Clean)
    }

    pub fn is_infected(&self) -> bool {
        matches!(self.status, ScanStatus::Infected(_))
    }
}

/// Summary of a full directory scan
#[derive(Debug, Clone, Default)]
pub struct ScanSummary {
    pub total_files: usize,
    pub clean_files: usize,
    pub infected_files: usize,
    pub suspicious_files: usize,
    pub error_files: usize,
    pub skipped_files: usize,
    pub total_bytes_scanned: u64,
    pub total_scan_time_ms: u64,
    pub threats: Vec<(PathBuf, ThreatInfo)>,
}

impl ScanSummary {
    pub fn add(&mut self, result: &ScanResult) {
        self.total_files += 1;
        self.total_bytes_scanned += result.file_size;
        self.total_scan_time_ms += result.scan_time_ms;

        match &result.status {
            ScanStatus::Clean => self.clean_files += 1,
            ScanStatus::Infected(threat) => {
                self.infected_files += 1;
                self.threats.push((result.path.clone(), threat.clone()));
            }
            ScanStatus::Suspicious(_) => self.suspicious_files += 1,
            ScanStatus::Error(_) => self.error_files += 1,
            ScanStatus::Skipped(_) => self.skipped_files += 1,
        }
    }

    pub fn is_clean(&self) -> bool {
        self.infected_files == 0 && self.suspicious_files == 0
    }
}
