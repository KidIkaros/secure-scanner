//! Core types for threat intelligence

use std::fmt;

/// Severity of a threat intelligence finding
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize,
)]
pub enum IntelSeverity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for IntelSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IntelSeverity::Info => write!(f, "INFO"),
            IntelSeverity::Low => write!(f, "LOW"),
            IntelSeverity::Medium => write!(f, "MEDIUM"),
            IntelSeverity::High => write!(f, "HIGH"),
            IntelSeverity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Type of Indicator of Compromise
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum IocType {
    /// IPv4 or IPv6 address
    IpAddress,
    /// Domain name
    Domain,
    /// URL
    Url,
    /// File hash (SHA256, MD5, etc.)
    FileHash,
    /// File path pattern
    FilePath,
    /// Email address
    Email,
    /// Registry key (Windows)
    RegistryKey,
    /// Mutex name
    Mutex,
    /// User agent string
    UserAgent,
    /// Filename pattern
    Filename,
}

impl fmt::Display for IocType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            IocType::IpAddress => write!(f, "IP"),
            IocType::Domain => write!(f, "DOMAIN"),
            IocType::Url => write!(f, "URL"),
            IocType::FileHash => write!(f, "HASH"),
            IocType::FilePath => write!(f, "PATH"),
            IocType::Email => write!(f, "EMAIL"),
            IocType::RegistryKey => write!(f, "REGISTRY"),
            IocType::Mutex => write!(f, "MUTEX"),
            IocType::UserAgent => write!(f, "USER_AGENT"),
            IocType::Filename => write!(f, "FILENAME"),
        }
    }
}

/// Reputation score (0-100, 100 = most malicious)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReputationScore(pub u8);

impl ReputationScore {
    pub fn is_malicious(&self) -> bool {
        self.0 >= 70
    }

    pub fn is_suspicious(&self) -> bool {
        self.0 >= 40 && self.0 < 70
    }

    pub fn is_clean(&self) -> bool {
        self.0 < 40
    }

    pub fn severity(&self) -> IntelSeverity {
        match self.0 {
            0..=20 => IntelSeverity::Info,
            21..=40 => IntelSeverity::Low,
            41..=60 => IntelSeverity::Medium,
            61..=80 => IntelSeverity::High,
            _ => IntelSeverity::Critical,
        }
    }
}

/// A single IOC entry
#[derive(Debug, Clone)]
pub struct IocEntry {
    pub value: String,
    pub ioc_type: IocType,
    pub severity: IntelSeverity,
    pub reputation: ReputationScore,
    pub description: String,
    /// Associated threat actor name
    pub threat_actor: Option<String>,
    /// Associated campaign name
    pub campaign: Option<String>,
    /// MITRE ATT&CK technique IDs
    pub techniques: Vec<String>,
    /// Tags for categorization
    pub tags: Vec<String>,
    /// First seen date (Unix timestamp)
    pub first_seen: Option<u64>,
    /// Last seen date (Unix timestamp)
    pub last_seen: Option<u64>,
    /// Source feed name
    pub source: String,
}

/// Threat actor information
#[derive(Debug, Clone)]
pub struct ThreatActor {
    pub name: String,
    pub aliases: Vec<String>,
    pub description: String,
    pub country: Option<String>,
    pub motivation: Option<String>,
    pub associated_campaigns: Vec<String>,
    pub known_ttps: Vec<String>,
}

/// Campaign information
#[derive(Debug, Clone)]
pub struct Campaign {
    pub name: String,
    pub description: String,
    pub threat_actor: Option<String>,
    pub first_seen: Option<u64>,
    pub targets: Vec<String>,
    pub associated_iocs: Vec<String>,
}

/// Threat feed metadata
#[derive(Debug, Clone)]
pub struct ThreatFeed {
    pub name: String,
    pub description: String,
    pub url: Option<String>,
    pub last_updated: Option<u64>,
    pub ioc_count: usize,
}

/// A single intelligence match result
#[derive(Debug, Clone)]
pub struct IntelResult {
    pub matched_value: String,
    pub ioc_type: IocType,
    pub severity: IntelSeverity,
    pub reputation: ReputationScore,
    pub description: String,
    pub threat_actor: Option<String>,
    pub campaign: Option<String>,
    pub techniques: Vec<String>,
    pub tags: Vec<String>,
    pub source: String,
    pub context: String, // Where it was found
}

/// Summary of threat intelligence scan
#[derive(Debug, Clone)]
pub struct IntelSummary {
    pub total_indicators_scanned: usize,
    pub total_matches: usize,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub info_count: usize,
    pub results: Vec<IntelResult>,
    pub unique_threat_actors: Vec<String>,
    pub unique_campaigns: Vec<String>,
}

impl IntelSummary {
    pub fn overall_severity(&self) -> IntelSeverity {
        self.results
            .iter()
            .map(|r| r.severity)
            .max()
            .unwrap_or(IntelSeverity::Info)
    }

    pub fn is_clean(&self) -> bool {
        self.results.is_empty()
    }

    pub fn has_critical(&self) -> bool {
        self.critical_count > 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_severity_display() {
        assert_eq!(IntelSeverity::Info.to_string(), "INFO");
        assert_eq!(IntelSeverity::Critical.to_string(), "CRITICAL");
    }

    #[test]
    fn test_ioc_type_display() {
        assert_eq!(IocType::IpAddress.to_string(), "IP");
        assert_eq!(IocType::Domain.to_string(), "DOMAIN");
        assert_eq!(IocType::FileHash.to_string(), "HASH");
    }

    #[test]
    fn test_reputation_score() {
        assert!(ReputationScore(0).is_clean());
        assert!(ReputationScore(30).is_clean());
        assert!(ReputationScore(50).is_suspicious());
        assert!(ReputationScore(80).is_malicious());
        assert!(ReputationScore(100).is_malicious());
    }

    #[test]
    fn test_reputation_severity() {
        assert_eq!(ReputationScore(10).severity(), IntelSeverity::Info);
        assert_eq!(ReputationScore(30).severity(), IntelSeverity::Low);
        assert_eq!(ReputationScore(50).severity(), IntelSeverity::Medium);
        assert_eq!(ReputationScore(70).severity(), IntelSeverity::High);
        assert_eq!(ReputationScore(90).severity(), IntelSeverity::Critical);
    }

    #[test]
    fn test_summary_overall_severity() {
        let summary = IntelSummary {
            total_indicators_scanned: 10,
            total_matches: 1,
            critical_count: 0,
            high_count: 1,
            medium_count: 0,
            low_count: 0,
            info_count: 0,
            results: vec![IntelResult {
                matched_value: "test".into(),
                ioc_type: IocType::Domain,
                severity: IntelSeverity::High,
                reputation: ReputationScore(75),
                description: "test".into(),
                threat_actor: None,
                campaign: None,
                techniques: vec![],
                tags: vec![],
                source: "test".into(),
                context: "test".into(),
            }],
            unique_threat_actors: vec![],
            unique_campaigns: vec![],
        };
        assert_eq!(summary.overall_severity(), IntelSeverity::High);
        assert!(!summary.is_clean());
    }
}
