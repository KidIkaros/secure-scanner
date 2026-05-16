//! Core types for supply chain scanning

use std::fmt;

/// Package ecosystem / registry
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Ecosystem {
    Cargo,    // crates.io
    Npm,      // npm registry
    Pip,      // PyPI
    Go,       // proxy.golang.org
    Maven,    // Maven Central
    NuGet,    // nuget.org
    RubyGems, // rubygems.org
    Unknown,
}

impl fmt::Display for Ecosystem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ecosystem::Cargo => write!(f, "cargo"),
            Ecosystem::Npm => write!(f, "npm"),
            Ecosystem::Pip => write!(f, "pip"),
            Ecosystem::Go => write!(f, "go"),
            Ecosystem::Maven => write!(f, "maven"),
            Ecosystem::NuGet => write!(f, "nuget"),
            Ecosystem::RubyGems => write!(f, "rubygems"),
            Ecosystem::Unknown => write!(f, "unknown"),
        }
    }
}

/// A single dependency extracted from a manifest
#[derive(Debug, Clone)]
pub struct Dependency {
    pub name: String,
    pub version: String,
    pub ecosystem: Ecosystem,
    pub is_direct: bool,             // direct vs transitive
    pub is_dev: bool,                // dev/test dependency
    pub source_path: Option<String>, // which manifest file
}

/// Risk level for a finding
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for RiskLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RiskLevel::Low => write!(f, "LOW"),
            RiskLevel::Medium => write!(f, "MEDIUM"),
            RiskLevel::High => write!(f, "HIGH"),
            RiskLevel::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Risk assessment for a single dependency
#[derive(Debug, Clone)]
pub struct DependencyRisk {
    pub dependency: Dependency,
    pub level: RiskLevel,
    pub reasons: Vec<String>,
}

/// A supply chain finding (vulnerability, typosquat, etc.)
#[derive(Debug, Clone)]
pub struct SupplyChainFinding {
    pub title: String,
    pub description: String,
    pub level: RiskLevel,
    pub dependency_name: String,
    pub ecosystem: Ecosystem,
    pub cve_id: Option<String>, // if known vulnerability
    pub advisory_url: Option<String>,
    pub recommendation: String,
}

/// Summary of supply chain scan results
#[derive(Debug, Clone)]
pub struct SupplyChainSummary {
    pub total_dependencies: usize,
    pub ecosystems: Vec<Ecosystem>,
    pub critical_count: usize,
    pub high_count: usize,
    pub medium_count: usize,
    pub low_count: usize,
    pub findings: Vec<SupplyChainFinding>,
    pub risk_scores: Vec<DependencyRisk>,
}

impl SupplyChainSummary {
    pub fn overall_risk(&self) -> RiskLevel {
        if self.critical_count > 0 {
            RiskLevel::Critical
        } else if self.high_count > 0 {
            RiskLevel::High
        } else if self.medium_count > 0 {
            RiskLevel::Medium
        } else {
            RiskLevel::Low
        }
    }

    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ecosystem_display() {
        assert_eq!(Ecosystem::Cargo.to_string(), "cargo");
        assert_eq!(Ecosystem::Npm.to_string(), "npm");
        assert_eq!(Ecosystem::Pip.to_string(), "pip");
        assert_eq!(Ecosystem::Go.to_string(), "go");
        assert_eq!(Ecosystem::Unknown.to_string(), "unknown");
    }

    #[test]
    fn test_risk_level_ordering() {
        assert!(RiskLevel::Critical > RiskLevel::High);
        assert!(RiskLevel::High > RiskLevel::Medium);
        assert!(RiskLevel::Medium > RiskLevel::Low);
    }

    #[test]
    fn test_summary_overall_risk() {
        let summary = SupplyChainSummary {
            total_dependencies: 5,
            ecosystems: vec![Ecosystem::Cargo],
            critical_count: 0,
            high_count: 2,
            medium_count: 1,
            low_count: 0,
            findings: vec![],
            risk_scores: vec![],
        };
        assert_eq!(summary.overall_risk(), RiskLevel::High);
    }

    #[test]
    fn test_summary_is_clean() {
        let clean = SupplyChainSummary {
            total_dependencies: 3,
            ecosystems: vec![Ecosystem::Cargo],
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            findings: vec![],
            risk_scores: vec![],
        };
        assert!(clean.is_clean());

        let dirty = SupplyChainSummary {
            total_dependencies: 3,
            ecosystems: vec![Ecosystem::Cargo],
            critical_count: 0,
            high_count: 0,
            medium_count: 0,
            low_count: 0,
            findings: vec![SupplyChainFinding {
                title: "test".into(),
                description: "test".into(),
                level: RiskLevel::Low,
                dependency_name: "test".into(),
                ecosystem: Ecosystem::Cargo,
                cve_id: None,
                advisory_url: None,
                recommendation: "test".into(),
            }],
            risk_scores: vec![],
        };
        assert!(!dirty.is_clean());
    }
}
