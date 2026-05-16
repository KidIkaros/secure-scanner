//! Supply chain scanner - orchestrates manifest discovery, parsing, vulnerability lookup,
//! and typosquatting detection into a unified scanning pipeline.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::supply_chain::manifest::{detect_manifest_type, parse_manifest, ManifestType};
use crate::supply_chain::types::{
    Dependency, DependencyRisk, Ecosystem, RiskLevel, SupplyChainFinding, SupplyChainSummary,
};
use crate::supply_chain::typosquat::TyposquatDetector;
use crate::supply_chain::vuln_db::VulnerabilityDatabase;

/// Configuration for supply chain scanning
#[derive(Debug, Clone)]
pub struct SupplyChainConfig {
    /// Whether to check for known vulnerabilities
    pub check_vulnerabilities: bool,
    /// Whether to check for typosquatting
    pub check_typosquatting: bool,
    /// Whether to include dev dependencies in the scan
    pub include_dev_deps: bool,
    /// Maximum directory depth for manifest discovery
    pub max_depth: usize,
}

impl Default for SupplyChainConfig {
    fn default() -> Self {
        Self {
            check_vulnerabilities: true,
            check_typosquatting: true,
            include_dev_deps: true,
            max_depth: 10,
        }
    }
}

/// Main supply chain scanner
pub struct SupplyChainScanner {
    vuln_db: VulnerabilityDatabase,
    typosquat: TyposquatDetector,
    config: SupplyChainConfig,
}

impl SupplyChainScanner {
    pub fn new(config: SupplyChainConfig) -> Self {
        Self {
            vuln_db: VulnerabilityDatabase::default(),
            typosquat: TyposquatDetector::new(),
            config,
        }
    }

    /// Create a scanner with a custom vulnerability database
    pub fn with_vuln_db(mut self, db: VulnerabilityDatabase) -> Self {
        self.vuln_db = db;
        self
    }

    /// Create a scanner with a custom typosquat detector
    pub fn with_typosquat(mut self, detector: TyposquatDetector) -> Self {
        self.typosquat = detector;
        self
    }

    /// Scan a single manifest file
    pub fn scan_manifest(&self, path: &Path, content: &str) -> Result<SupplyChainSummary, String> {
        let mut deps = parse_manifest(path, content)?;

        // Filter dev dependencies if configured
        if !self.config.include_dev_deps {
            deps.retain(|d| !d.is_dev);
        }

        // Set source path
        for dep in &mut deps {
            dep.source_path = Some(path.display().to_string());
        }

        self.analyze_dependencies(&deps)
    }

    /// Scan a directory for manifest files
    pub fn scan_directory(&self, root: &Path) -> Result<SupplyChainSummary, String> {
        let manifests = self.discover_manifests(root)?;
        let mut all_deps: Vec<Dependency> = Vec::new();

        for (path, content) in manifests {
            match parse_manifest(&path, &content) {
                Ok(mut deps) => {
                    if !self.config.include_dev_deps {
                        deps.retain(|d| !d.is_dev);
                    }
                    for dep in &mut deps {
                        dep.source_path = Some(path.display().to_string());
                    }
                    all_deps.extend(deps);
                }
                Err(e) => {
                    // Log but continue scanning other manifests
                    eprintln!("Warning: failed to parse {:?}: {}", path, e);
                }
            }
        }

        if all_deps.is_empty() {
            return Ok(SupplyChainSummary {
                total_dependencies: 0,
                ecosystems: vec![],
                critical_count: 0,
                high_count: 0,
                medium_count: 0,
                low_count: 0,
                findings: vec![],
                risk_scores: vec![],
            });
        }

        self.analyze_dependencies(&all_deps)
    }

    /// Analyze a list of dependencies
    pub fn analyze_dependencies(&self, deps: &[Dependency]) -> Result<SupplyChainSummary, String> {
        let mut findings: Vec<SupplyChainFinding> = Vec::new();
        let mut risk_scores: Vec<DependencyRisk> = Vec::new();

        // Collect unique ecosystems
        let ecosystems: Vec<Ecosystem> = deps
            .iter()
            .map(|d| d.ecosystem.clone())
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();

        // Check vulnerabilities
        if self.config.check_vulnerabilities {
            findings.extend(self.vuln_db.scan_dependencies(deps));
        }

        // Check typosquatting
        if self.config.check_typosquatting {
            findings.extend(self.typosquat.scan_dependencies(deps));
        }

        // Calculate per-dependency risk scores
        for dep in deps {
            let mut reasons = Vec::new();
            let mut max_risk = RiskLevel::Low;

            // Check for vulnerability findings
            let dep_vulns: Vec<_> = findings
                .iter()
                .filter(|f| f.dependency_name == dep.name && f.cve_id.is_some())
                .collect();

            for v in &dep_vulns {
                reasons.push(format!("Vulnerability: {} ({})", v.title, v.level));
                if v.level > max_risk {
                    max_risk = v.level;
                }
            }

            // Check for typosquat findings
            let dep_typosquats: Vec<_> = findings
                .iter()
                .filter(|f| f.dependency_name == dep.name && f.cve_id.is_none())
                .collect();

            for t in &dep_typosquats {
                reasons.push(format!("Typosquat suspicion: {}", t.title));
                if t.level > max_risk {
                    max_risk = t.level;
                }
            }

            // Dev dependencies get a slight risk bump
            if dep.is_dev {
                reasons.push("Development dependency (may contain less-audited code)".into());
            }

            if !reasons.is_empty() {
                risk_scores.push(DependencyRisk {
                    dependency: dep.clone(),
                    level: max_risk,
                    reasons,
                });
            }
        }

        // Count findings by severity
        let mut critical_count = 0;
        let mut high_count = 0;
        let mut medium_count = 0;
        let mut low_count = 0;

        for finding in &findings {
            match finding.level {
                RiskLevel::Critical => critical_count += 1,
                RiskLevel::High => high_count += 1,
                RiskLevel::Medium => medium_count += 1,
                RiskLevel::Low => low_count += 1,
            }
        }

        Ok(SupplyChainSummary {
            total_dependencies: deps.len(),
            ecosystems,
            critical_count,
            high_count,
            medium_count,
            low_count,
            findings,
            risk_scores,
        })
    }

    /// Discover manifest files in a directory tree
    fn discover_manifests(&self, root: &Path) -> Result<Vec<(PathBuf, String)>, String> {
        let mut manifests = Vec::new();
        self._discover_manifests(root, 0, &mut manifests)?;
        Ok(manifests)
    }

    fn _discover_manifests(
        &self,
        dir: &Path,
        depth: usize,
        manifests: &mut Vec<(PathBuf, String)>,
    ) -> Result<(), String> {
        if depth > self.config.max_depth {
            return Ok(());
        }

        let entries = std::fs::read_dir(dir)
            .map_err(|e| format!("Cannot read directory {:?}: {}", dir, e))?;

        for entry in entries {
            let entry = entry.map_err(|e| format!("Error reading entry: {}", e))?;
            let path = entry.path();

            if path.is_dir() {
                // Skip common non-project directories
                let dir_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if matches!(
                    dir_name,
                    "node_modules"
                        | ".git"
                        | "target"
                        | "__pycache__"
                        | ".venv"
                        | "venv"
                        | "dist"
                        | "build"
                ) {
                    continue;
                }
                self._discover_manifests(&path, depth + 1, manifests)?;
            } else if path.is_file() {
                let manifest_type = detect_manifest_type(&path);
                if manifest_type != ManifestType::Unknown {
                    if let Ok(content) = std::fs::read_to_string(&path) {
                        manifests.push((path, content));
                    }
                }
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn setup_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "secure_scanner_test_{}_{}",
            name,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_scan_single_manifest_cargo() {
        let config = SupplyChainConfig::default();
        let scanner = SupplyChainScanner::new(config);

        let content = r#"
[package]
name = "test-app"
version = "0.1.0"

[dependencies]
serde = "1.0"

[dev-dependencies]
criterion = "0.5"
"#;

        let result = scanner
            .scan_manifest(Path::new("Cargo.toml"), content)
            .unwrap();
        assert_eq!(result.total_dependencies, 2);
        assert!(result.ecosystems.contains(&Ecosystem::Cargo));
    }

    #[test]
    fn test_scan_single_manifest_npm() {
        let config = SupplyChainConfig::default();
        let scanner = SupplyChainScanner::new(config);

        let content = r#"{
  "dependencies": {
    "1odash": "4.17.20"
  }
}"#;

        let result = scanner
            .scan_manifest(Path::new("package.json"), content)
            .unwrap();
        assert_eq!(result.total_dependencies, 1);
        // Should detect typosquat
        assert!(!result.findings.is_empty());
    }

    #[test]
    fn test_scan_directory() {
        let dir = setup_test_dir("scan_directory");

        // Create a Cargo.toml
        fs::write(
            dir.join("Cargo.toml"),
            r#"
[package]
name = "test"
version = "0.1.0"

[dependencies]
serde = "1.0"
"#,
        )
        .unwrap();

        // Create a requirements.txt
        fs::write(
            dir.join("requirements.txt"),
            "requests==2.31.0\nflask>=2.3.0\n",
        )
        .unwrap();

        let config = SupplyChainConfig::default();
        let scanner = SupplyChainScanner::new(config);

        let result = scanner.scan_directory(&dir).unwrap();
        assert_eq!(result.total_dependencies, 3);
        assert_eq!(result.ecosystems.len(), 2);

        // Cleanup
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_exclude_dev_deps() {
        let config = SupplyChainConfig {
            include_dev_deps: false,
            ..SupplyChainConfig::default()
        };
        let scanner = SupplyChainScanner::new(config);

        let content = r#"
[package]
name = "test"
version = "0.1.0"

[dependencies]
serde = "1.0"

[dev-dependencies]
criterion = "0.5"
"#;

        let result = scanner
            .scan_manifest(Path::new("Cargo.toml"), content)
            .unwrap();
        assert_eq!(result.total_dependencies, 1);
        assert_eq!(
            result
                .findings
                .iter()
                .filter(|f| f.dependency_name == "criterion")
                .count(),
            0
        );
    }

    #[test]
    fn test_vulnerability_detection_in_scan() {
        let config = SupplyChainConfig::default();
        let scanner = SupplyChainScanner::new(config);

        let content = r#"
[dependencies]
serde = "1.0"
"#;

        let result = scanner
            .scan_manifest(Path::new("Cargo.toml"), content)
            .unwrap();
        // No known vulns for serde in our built-in DB
        assert!(result.is_clean() || result.findings.iter().all(|f| f.dependency_name != "serde"));
    }

    #[test]
    fn test_risk_scoring() {
        let config = SupplyChainConfig::default();
        let scanner = SupplyChainScanner::new(config);

        let content = r#"{
  "dependencies": {
    "1odash": "4.17.20"
  }
}"#;

        let result = scanner
            .scan_manifest(Path::new("package.json"), content)
            .unwrap();
        assert!(!result.risk_scores.is_empty());
        let risk = result
            .risk_scores
            .iter()
            .find(|r| r.dependency.name == "1odash");
        assert!(risk.is_some());
    }

    #[test]
    fn test_empty_directory() {
        let dir = setup_test_dir("empty_directory");

        let config = SupplyChainConfig::default();
        let scanner = SupplyChainScanner::new(config);

        let result = scanner.scan_directory(&dir).unwrap();
        assert_eq!(result.total_dependencies, 0);
        assert!(result.is_clean());

        let _ = fs::remove_dir_all(&dir);
    }
}
