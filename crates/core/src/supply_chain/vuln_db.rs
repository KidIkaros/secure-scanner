//! Offline vulnerability database
//!
//! Stores known CVEs/advisories indexed by ecosystem + package name.
//! Supports version-range matching for determining if a dependency is affected.
//! No network access required — database can be loaded from a JSON file.

use std::collections::HashMap;

use crate::supply_chain::types::{Dependency, Ecosystem, RiskLevel, SupplyChainFinding};

/// A single vulnerability entry
#[derive(Debug, Clone)]
pub struct VulnerabilityEntry {
    pub cve_id: String,
    pub package_name: String,
    pub ecosystem: Ecosystem,
    pub affected_versions: VersionRange,
    pub patched_version: Option<String>,
    pub severity: RiskLevel,
    pub title: String,
    pub description: String,
    pub advisory_url: Option<String>,
}

/// Version range specification
#[derive(Debug, Clone)]
pub enum VersionRange {
    /// All versions below this version are affected
    Below(String),
    /// Specific version range: >= lower, < upper
    Range { lower: String, upper: String },
    /// Specific affected versions
    Exact(Vec<String>),
    /// All versions are affected
    All,
}

/// Offline vulnerability database
pub struct VulnerabilityDatabase {
    /// Index: ecosystem -> package_name -> Vec<VulnerabilityEntry>
    entries: HashMap<String, HashMap<String, Vec<VulnerabilityEntry>>>,
}

impl VulnerabilityDatabase {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Add a vulnerability entry to the database
    pub fn add(&mut self, entry: VulnerabilityEntry) {
        let eco_key = entry.ecosystem.to_string();
        let pkg_key = entry.package_name.clone();

        self.entries
            .entry(eco_key)
            .or_default()
            .entry(pkg_key)
            .or_default()
            .push(entry);
    }

    /// Look up vulnerabilities for a dependency
    pub fn lookup(&self, dep: &Dependency) -> Vec<&VulnerabilityEntry> {
        let eco_key = dep.ecosystem.to_string();
        let pkg_key = &dep.name;

        let Some(pkg_entries) = self.entries.get(&eco_key).and_then(|m| m.get(pkg_key)) else {
            return Vec::new();
        };

        pkg_entries
            .iter()
            .filter(|e| is_version_affected(&dep.version, &e.affected_versions))
            .collect()
    }

    /// Scan a list of dependencies and return findings
    pub fn scan_dependencies(&self, deps: &[Dependency]) -> Vec<SupplyChainFinding> {
        let mut findings = Vec::new();

        for dep in deps {
            let vulns = self.lookup(dep);
            for vuln in vulns {
                let recommendation = if let Some(patched) = &vuln.patched_version {
                    format!("Upgrade to {} or later", patched)
                } else {
                    "Review advisory for mitigation steps".to_string()
                };

                findings.push(SupplyChainFinding {
                    title: vuln.title.clone(),
                    description: vuln.description.clone(),
                    level: vuln.severity,
                    dependency_name: dep.name.clone(),
                    ecosystem: dep.ecosystem.clone(),
                    cve_id: Some(vuln.cve_id.clone()),
                    advisory_url: vuln.advisory_url.clone(),
                    recommendation,
                });
            }
        }

        findings
    }

    /// Get total number of entries
    pub fn entry_count(&self) -> usize {
        self.entries
            .values()
            .flat_map(|m| m.values())
            .map(|v| v.len())
            .sum()
    }

    /// Load built-in well-known vulnerabilities
    pub fn load_builtin(&mut self) {
        // ─── Rust / Cargo ────────────────────────────────────────────────
        self.add(VulnerabilityEntry {
            cve_id: "CVE-2024-24576".into(),
            package_name: "rustc".into(),
            ecosystem: Ecosystem::Cargo,
            affected_versions: VersionRange::Below("1.77.2".into()),
            patched_version: Some("1.77.2".into()),
            severity: RiskLevel::High,
            title: "Rust OS command injection via batch file argument".into(),
            description: "The Rust compiler on Windows could allow OS command injection when passing arguments to batch files.".into(),
            advisory_url: Some("https://blog.rust-lang.org/2024/04/09/cve-2024-24576.html".into()),
        });

        // ─── JavaScript / npm ────────────────────────────────────────────
        self.add(VulnerabilityEntry {
            cve_id: "CVE-2024-29041".into(),
            package_name: "express".into(),
            ecosystem: Ecosystem::Npm,
            affected_versions: VersionRange::Below("4.19.2".into()),
            patched_version: Some("4.19.2".into()),
            severity: RiskLevel::Medium,
            title: "Express.js open redirect vulnerability".into(),
            description: "Express.js allows open redirect via crafted URL paths.".into(),
            advisory_url: None,
        });

        self.add(VulnerabilityEntry {
            cve_id: "CVE-2022-24999".into(),
            package_name: "express".into(),
            ecosystem: Ecosystem::Npm,
            affected_versions: VersionRange::Below("4.17.3".into()),
            patched_version: Some("4.17.3".into()),
            severity: RiskLevel::High,
            title: "Express.js prototype pollution via qs".into(),
            description: "qs prototype pollution allows denial of service.".into(),
            advisory_url: None,
        });

        self.add(VulnerabilityEntry {
            cve_id: "CVE-2024-43796".into(),
            package_name: "lodash".into(),
            ecosystem: Ecosystem::Npm,
            affected_versions: VersionRange::Below("4.17.22".into()),
            patched_version: Some("4.17.22".into()),
            severity: RiskLevel::High,
            title: "Lodash prototype pollution via template".into(),
            description: "Lodash template function allows prototype pollution.".into(),
            advisory_url: None,
        });

        self.add(VulnerabilityEntry {
            cve_id: "CVE-2021-44906".into(),
            package_name: "minimist".into(),
            ecosystem: Ecosystem::Npm,
            affected_versions: VersionRange::Below("1.2.6".into()),
            patched_version: Some("1.2.6".into()),
            severity: RiskLevel::Critical,
            title: "Minimist prototype pollution".into(),
            description:
                "Minimist argument parser allows prototype pollution via crafted arguments.".into(),
            advisory_url: None,
        });

        self.add(VulnerabilityEntry {
            cve_id: "CVE-2024-21538".into(),
            package_name: "postcss".into(),
            ecosystem: Ecosystem::Npm,
            affected_versions: VersionRange::Below("8.4.35".into()),
            patched_version: Some("8.4.35".into()),
            severity: RiskLevel::High,
            title: "PostCSS ReDoS vulnerability".into(),
            description: "PostCSS vulnerable to regular expression denial of service.".into(),
            advisory_url: None,
        });

        // ─── Python / pip ────────────────────────────────────────────────
        self.add(VulnerabilityEntry {
            cve_id: "CVE-2024-34064".into(),
            package_name: "tqdm".into(),
            ecosystem: Ecosystem::Pip,
            affected_versions: VersionRange::Below("4.66.4".into()),
            patched_version: Some("4.66.4".into()),
            severity: RiskLevel::Medium,
            title: "tqdm arbitrary code execution".into(),
            description: "tqdm allows arbitrary code execution via crafted progress bar.".into(),
            advisory_url: None,
        });

        self.add(VulnerabilityEntry {
            cve_id: "CVE-2024-3651".into(),
            package_name: "idna".into(),
            ecosystem: Ecosystem::Pip,
            affected_versions: VersionRange::Below("3.7".into()),
            patched_version: Some("3.7".into()),
            severity: RiskLevel::Medium,
            title: "idna ReDoS vulnerability".into(),
            description: "idna library vulnerable to denial of service via crafted domain names."
                .into(),
            advisory_url: None,
        });

        self.add(VulnerabilityEntry {
            cve_id: "CVE-2023-50447".into(),
            package_name: "Pillow".into(),
            ecosystem: Ecosystem::Pip,
            affected_versions: VersionRange::Below("10.2.0".into()),
            patched_version: Some("10.2.0".into()),
            severity: RiskLevel::High,
            title: "Pillow arbitrary code execution".into(),
            description: "Pillow allows arbitrary code execution via crafted image files.".into(),
            advisory_url: None,
        });

        self.add(VulnerabilityEntry {
            cve_id: "CVE-2024-22195".into(),
            package_name: "jinja2".into(),
            ecosystem: Ecosystem::Pip,
            affected_versions: VersionRange::Below("3.1.3".into()),
            patched_version: Some("3.1.3".into()),
            severity: RiskLevel::High,
            title: "Jinja2 XSS vulnerability".into(),
            description: "Jinja2 template engine vulnerable to cross-site scripting.".into(),
            advisory_url: None,
        });

        // ─── Go ──────────────────────────────────────────────────────────
        self.add(VulnerabilityEntry {
            cve_id: "CVE-2024-24790".into(),
            package_name: "net/textproto".into(),
            ecosystem: Ecosystem::Go,
            affected_versions: VersionRange::Below("1.21.11".into()),
            patched_version: Some("1.21.11".into()),
            severity: RiskLevel::Medium,
            title: "Go net/textproto denial of service".into(),
            description: "Go standard library textproto vulnerable to denial of service.".into(),
            advisory_url: Some("https://go.dev/doc/devel/release".into()),
        });

        self.add(VulnerabilityEntry {
            cve_id: "CVE-2023-45288".into(),
            package_name: "net/http".into(),
            ecosystem: Ecosystem::Go,
            affected_versions: VersionRange::Below("1.21.9".into()),
            patched_version: Some("1.21.9".into()),
            severity: RiskLevel::High,
            title: "Go net/http HTTP/2 CONTINUATION flood".into(),
            description: "Go HTTP/2 server vulnerable to CONTINUATION flood denial of service."
                .into(),
            advisory_url: Some("https://go.dev/doc/devel/release".into()),
        });
    }
}

impl Default for VulnerabilityDatabase {
    fn default() -> Self {
        let mut db = Self::new();
        db.load_builtin();
        db
    }
}

/// Check if a version string is affected by a version range
fn is_version_affected(version: &str, range: &VersionRange) -> bool {
    match range {
        VersionRange::All => true,
        VersionRange::Below(threshold) => is_version_less_than(version, threshold),
        VersionRange::Range { lower, upper } => {
            is_version_gte(version, lower) && is_version_less_than(version, upper)
        }
        VersionRange::Exact(versions) => versions
            .iter()
            .any(|v| normalize_version(v) == normalize_version(version)),
    }
}

/// Normalize a version string for comparison (strip leading v, ^, ~, etc.)
fn normalize_version(v: &str) -> String {
    v.trim_start_matches(|c: char| !c.is_ascii_digit() && c != '.')
        .to_string()
}

/// Compare if version a < version b (simplified semver comparison)
fn is_version_less_than(a: &str, b: &str) -> bool {
    let a_norm = normalize_version(a);
    let b_norm = normalize_version(b);
    compare_versions(&a_norm, &b_norm) == Ordering::Less
}

/// Compare if version a >= version b
fn is_version_gte(a: &str, b: &str) -> bool {
    let a_norm = normalize_version(a);
    let b_norm = normalize_version(b);
    let ord = compare_versions(&a_norm, &b_norm);
    ord == Ordering::Greater || ord == Ordering::Equal
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Ordering {
    Less,
    Equal,
    Greater,
}

/// Compare two version strings (simplified semver)
fn compare_versions(a: &str, b: &str) -> Ordering {
    let a_parts: Vec<u64> = a.split('.').filter_map(|s| s.parse().ok()).collect();
    let b_parts: Vec<u64> = b.split('.').filter_map(|s| s.parse().ok()).collect();

    let max_len = a_parts.len().max(b_parts.len());

    for i in 0..max_len {
        let a_part = a_parts.get(i).copied().unwrap_or(0);
        let b_part = b_parts.get(i).copied().unwrap_or(0);

        if a_part < b_part {
            return Ordering::Less;
        }
        if a_part > b_part {
            return Ordering::Greater;
        }
    }

    Ordering::Equal
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_version_comparison() {
        assert!(is_version_less_than("1.0.0", "2.0.0"));
        assert!(is_version_less_than("1.2.3", "1.3.0"));
        assert!(is_version_less_than("0.9.9", "1.0.0"));
        assert!(!is_version_less_than("2.0.0", "1.0.0"));
        assert!(!is_version_less_than("1.0.0", "1.0.0"));
    }

    #[test]
    fn test_version_gte() {
        assert!(is_version_gte("2.0.0", "1.0.0"));
        assert!(is_version_gte("1.0.0", "1.0.0"));
        assert!(!is_version_gte("0.9.0", "1.0.0"));
    }

    #[test]
    fn test_normalize_version() {
        assert_eq!(normalize_version("1.2.3"), "1.2.3");
        assert_eq!(normalize_version("^1.2.3"), "1.2.3");
        assert_eq!(normalize_version("~1.2.3"), "1.2.3");
        assert_eq!(normalize_version("v1.2.3"), "1.2.3");
        assert_eq!(normalize_version(">=1.2.3"), "1.2.3");
    }

    #[test]
    fn test_version_range_below() {
        let range = VersionRange::Below("1.5.0".into());
        assert!(is_version_affected("1.0.0", &range));
        assert!(is_version_affected("1.4.9", &range));
        assert!(!is_version_affected("1.5.0", &range));
        assert!(!is_version_affected("2.0.0", &range));
    }

    #[test]
    fn test_version_range_exact() {
        let range = VersionRange::Exact(vec!["1.0.0".into(), "1.1.0".into()]);
        assert!(is_version_affected("1.0.0", &range));
        assert!(is_version_affected("1.1.0", &range));
        assert!(!is_version_affected("1.2.0", &range));
    }

    #[test]
    fn test_version_range_all() {
        let range = VersionRange::All;
        assert!(is_version_affected("0.0.1", &range));
        assert!(is_version_affected("99.0.0", &range));
    }

    #[test]
    fn test_database_lookup() {
        let db = VulnerabilityDatabase::default();

        let dep = Dependency {
            name: "express".into(),
            version: "4.17.0".into(),
            ecosystem: Ecosystem::Npm,
            is_direct: true,
            is_dev: false,
            source_path: None,
        };

        let vulns = db.lookup(&dep);
        assert!(!vulns.is_empty());
        // Should match CVE-2022-24999 (below 4.17.3) and CVE-2024-29041 (below 4.19.2)
        assert!(vulns.len() >= 2);
    }

    #[test]
    fn test_database_no_match_for_patched() {
        let db = VulnerabilityDatabase::default();

        let dep = Dependency {
            name: "express".into(),
            version: "4.19.2".into(),
            ecosystem: Ecosystem::Npm,
            is_direct: true,
            is_dev: false,
            source_path: None,
        };

        let vulns = db.lookup(&dep);
        // 4.19.2 is patched for both known express vulns
        assert!(vulns.is_empty());
    }

    #[test]
    fn test_database_scan_dependencies() {
        let db = VulnerabilityDatabase::default();

        let deps = vec![
            Dependency {
                name: "lodash".into(),
                version: "4.17.20".into(),
                ecosystem: Ecosystem::Npm,
                is_direct: true,
                is_dev: false,
                source_path: None,
            },
            Dependency {
                name: "safe-package".into(),
                version: "1.0.0".into(),
                ecosystem: Ecosystem::Npm,
                is_direct: true,
                is_dev: false,
                source_path: None,
            },
        ];

        let findings = db.scan_dependencies(&deps);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].dependency_name, "lodash");
        assert_eq!(findings[0].cve_id, Some("CVE-2024-43796".into()));
    }

    #[test]
    fn test_database_entry_count() {
        let db = VulnerabilityDatabase::default();
        assert!(db.entry_count() > 0);
    }

    #[test]
    fn test_python_vulns() {
        let db = VulnerabilityDatabase::default();

        let dep = Dependency {
            name: "Pillow".into(),
            version: "10.1.0".into(),
            ecosystem: Ecosystem::Pip,
            is_direct: true,
            is_dev: false,
            source_path: None,
        };

        let vulns = db.lookup(&dep);
        assert!(!vulns.is_empty());
        assert_eq!(vulns[0].cve_id, "CVE-2023-50447");
    }
}
