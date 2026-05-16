//! Supply chain scanning - manifest parsing, vulnerability lookup, typosquatting detection

pub mod manifest;
pub mod sbom;
pub mod scanner;
pub mod types;
pub mod typosquat;
pub mod vuln_db;

pub use manifest::{detect_manifest_type, parse_manifest, ManifestParser, ManifestType};
pub use sbom::{SbomConfig, SbomFormat, SbomGenerator};
pub use scanner::SupplyChainScanner;
pub use types::{
    Dependency, DependencyRisk, Ecosystem, RiskLevel, SupplyChainFinding, SupplyChainSummary,
};
pub use typosquat::TyposquatDetector;
pub use vuln_db::VulnerabilityDatabase;
