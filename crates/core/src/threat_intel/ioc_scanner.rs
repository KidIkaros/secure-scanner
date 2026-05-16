//! IOC scanner - scans file content and metadata for threat intelligence matches

use std::collections::HashSet;
use std::path::Path;

use crate::threat_intel::feed::ThreatFeedManager;
use crate::threat_intel::types::{IntelResult, IntelSeverity, IntelSummary, IocEntry};

/// Scanner for Indicators of Compromise in files and content
pub struct IocScanner {
    feed_manager: ThreatFeedManager,
}

impl IocScanner {
    pub fn new() -> Self {
        Self {
            feed_manager: ThreatFeedManager::default(),
        }
    }

    /// Use a custom feed manager
    pub fn with_feeds(mut self, manager: ThreatFeedManager) -> Self {
        self.feed_manager = manager;
        self
    }

    /// Scan file content for IOCs
    pub fn scan_content(&self, content: &str, source_path: &str) -> Vec<IntelResult> {
        let mut results = Vec::new();
        let mut seen_values: HashSet<String> = HashSet::new();

        // Extract and check IPs
        for ip in extract_ips(content) {
            if let Some(entry) = self.feed_manager.lookup(&ip) {
                if seen_values.insert(ip.clone()) {
                    results.push(intel_result_from_entry(entry, ip, source_path));
                }
            }
        }

        // Extract and check domains
        for domain in extract_domains(content) {
            if let Some(entry) = self.feed_manager.lookup(&domain) {
                if seen_values.insert(domain.clone()) {
                    results.push(intel_result_from_entry(entry, domain, source_path));
                }
            }
        }

        // Extract and check URLs
        for url in extract_urls(content) {
            if let Some(entry) = self.feed_manager.lookup(&url) {
                if seen_values.insert(url.clone()) {
                    results.push(intel_result_from_entry(entry, url, source_path));
                }
            }
        }

        // Extract and check hashes (SHA256)
        for hash in extract_sha256_hashes(content) {
            if let Some(entry) = self.feed_manager.lookup(&hash) {
                if seen_values.insert(hash.clone()) {
                    results.push(intel_result_from_entry(entry, hash, source_path));
                }
            }
        }

        // Extract and check emails
        for email in extract_emails(content) {
            if let Some(entry) = self.feed_manager.lookup(&email) {
                if seen_values.insert(email.clone()) {
                    results.push(intel_result_from_entry(entry, email, source_path));
                }
            }
        }

        results
    }

    /// Scan a file for IOCs
    pub fn scan_file(&self, path: &Path) -> Vec<IntelResult> {
        let mut results = Vec::new();
        let source = path.display().to_string();

        // Check file path against known suspicious paths
        let path_str = path.to_string_lossy();
        if let Some(entry) = self.feed_manager.lookup(&path_str) {
            results.push(intel_result_from_entry(
                entry,
                path_str.to_string(),
                &source,
            ));
        }

        // Check filename against known suspicious filenames
        if let Some(filename) = path.file_name().and_then(|n| n.to_str()) {
            if let Some(entry) = self.feed_manager.lookup(filename) {
                results.push(intel_result_from_entry(
                    entry,
                    filename.to_string(),
                    &source,
                ));
            }
        }

        // Scan file content if it's text
        if let Ok(content) = std::fs::read_to_string(path) {
            results.extend(self.scan_content(&content, &source));
        }

        results
    }

    /// Scan a directory recursively for IOCs
    pub fn scan_directory(&self, root: &Path) -> Result<IntelSummary, String> {
        let mut all_results = Vec::new();
        let mut total_files = 0;

        let skip_dirs = [
            ".git",
            "node_modules",
            "__pycache__",
            ".venv",
            "venv",
            "target",
            "dist",
            "build",
            ".cache",
        ];

        fn walk_dir(dir: &Path, skip: &[&str], count: &mut usize) -> Result<(), String> {
            let entries =
                std::fs::read_dir(dir).map_err(|e| format!("Cannot read {:?}: {}", dir, e))?;

            for entry in entries {
                let entry = entry.map_err(|e| format!("Error: {}", e))?;
                let path = entry.path();

                if path.is_dir() {
                    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if skip.contains(&name) {
                        continue;
                    }
                    walk_dir(&path, skip, count)?;
                } else if path.is_file() {
                    *count += 1;
                }
            }

            Ok(())
        }

        walk_dir(root, &skip_dirs, &mut total_files)?;

        // Now actually scan each file
        fn scan_dir_recursive(
            dir: &Path,
            skip: &[&str],
            scanner: &IocScanner,
            results: &mut Vec<IntelResult>,
        ) -> Result<(), String> {
            let entries =
                std::fs::read_dir(dir).map_err(|e| format!("Cannot read {:?}: {}", dir, e))?;

            for entry in entries {
                let entry = entry.map_err(|e| format!("Error: {}", e))?;
                let path = entry.path();

                if path.is_dir() {
                    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if skip.contains(&name) {
                        continue;
                    }
                    scan_dir_recursive(&path, skip, scanner, results)?;
                } else if path.is_file() {
                    results.extend(scanner.scan_file(&path));
                }
            }

            Ok(())
        }

        scan_dir_recursive(root, &skip_dirs, self, &mut all_results)?;

        // Build summary
        let mut critical_count = 0;
        let mut high_count = 0;
        let mut medium_count = 0;
        let mut low_count = 0;
        let mut info_count = 0;
        let mut threat_actors: HashSet<String> = HashSet::new();
        let mut campaigns: HashSet<String> = HashSet::new();

        for result in &all_results {
            match result.severity {
                IntelSeverity::Critical => critical_count += 1,
                IntelSeverity::High => high_count += 1,
                IntelSeverity::Medium => medium_count += 1,
                IntelSeverity::Low => low_count += 1,
                IntelSeverity::Info => info_count += 1,
            }
            if let Some(actor) = &result.threat_actor {
                threat_actors.insert(actor.clone());
            }
            if let Some(camp) = &result.campaign {
                campaigns.insert(camp.clone());
            }
        }

        Ok(IntelSummary {
            total_indicators_scanned: total_files,
            total_matches: all_results.len(),
            critical_count,
            high_count,
            medium_count,
            low_count,
            info_count,
            results: all_results,
            unique_threat_actors: threat_actors.into_iter().collect(),
            unique_campaigns: campaigns.into_iter().collect(),
        })
    }

    /// Check a single value against all feeds
    pub fn check_value(&self, value: &str) -> Option<IntelResult> {
        self.feed_manager
            .lookup(value)
            .map(|entry| intel_result_from_entry(entry, value.to_string(), "manual-check"))
    }
}

impl Default for IocScanner {
    fn default() -> Self {
        Self::new()
    }
}

/// Build an IntelResult from an IocEntry
fn intel_result_from_entry(entry: &IocEntry, matched: String, context: &str) -> IntelResult {
    IntelResult {
        matched_value: matched,
        ioc_type: entry.ioc_type.clone(),
        severity: entry.severity,
        reputation: entry.reputation,
        description: entry.description.clone(),
        threat_actor: entry.threat_actor.clone(),
        campaign: entry.campaign.clone(),
        techniques: entry.techniques.clone(),
        tags: entry.tags.clone(),
        source: entry.source.clone(),
        context: context.into(),
    }
}

// ─── Content Extractors ──────────────────────────────────────────────────

/// Extract IPv4 addresses from text
fn extract_ips(content: &str) -> Vec<String> {
    let mut ips = Vec::new();
    let re = regex_lite::Regex::new(
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
    )
    .unwrap();

    for mat in re.find_iter(content) {
        ips.push(mat.as_str().to_string());
    }

    ips
}

/// Extract domain names from text
fn extract_domains(content: &str) -> Vec<String> {
    let mut domains = Vec::new();
    let re = regex_lite::Regex::new(
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:com|net|org|io|xyz|ru|cn|tk|ml|ga|cf|info|biz|co|dev|app|xyz|onion)\b",
    )
    .unwrap();

    for mat in re.find_iter(content) {
        let domain = mat.as_str().to_lowercase();
        // Skip common legitimate domains to reduce noise
        if !is_common_legitimate_domain(&domain) {
            domains.push(domain);
        }
    }

    domains
}

/// Extract URLs from text
fn extract_urls(content: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let re = regex_lite::Regex::new(r#"https?://[^\s<>"']+"#).unwrap();

    for mat in re.find_iter(content) {
        let url = mat.as_str();
        // Strip trailing punctuation
        let url = url.trim_end_matches(['.', ',', ')', '>', ']']);
        urls.push(url.to_string());
    }

    urls
}

/// Extract SHA256 hashes from text
fn extract_sha256_hashes(content: &str) -> Vec<String> {
    let mut hashes = Vec::new();
    let re = regex_lite::Regex::new(r#"\b[a-fA-F0-9]{64}\b"#).unwrap();

    for mat in re.find_iter(content) {
        hashes.push(mat.as_str().to_lowercase());
    }

    hashes
}

/// Extract email addresses from text
fn extract_emails(content: &str) -> Vec<String> {
    let mut emails = Vec::new();
    let re =
        regex_lite::Regex::new(r#"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"#).unwrap();

    for mat in re.find_iter(content) {
        emails.push(mat.as_str().to_lowercase());
    }

    emails
}

/// Check if a domain is a common legitimate domain (to reduce false positives)
fn is_common_legitimate_domain(domain: &str) -> bool {
    let common = [
        "google.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "facebook.com",
        "twitter.com",
        "github.com",
        "stackoverflow.com",
        "wikipedia.org",
        "youtube.com",
        "cloudflare.com",
        "akamai.net",
        "fastly.net",
        "azure.com",
        "aws.amazon.com",
        "microsoftonline.com",
        "office.com",
        "outlook.com",
        "gmail.com",
        "yahoo.com",
        "docker.com",
        "npmjs.com",
        "pypi.org",
        "crates.io",
        "rubygems.org",
        "maven.org",
        "nuget.org",
        "golang.org",
        "rust-lang.org",
    ];
    common.contains(&domain)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threat_intel::types::{IocType, ReputationScore};

    #[test]
    fn test_extract_ips() {
        let content = "Connect to 185.220.101.1 on port 443. Also try 91.219.236.174.";
        let ips = extract_ips(content);
        assert!(ips.contains(&"185.220.101.1".to_string()));
        assert!(ips.contains(&"91.219.236.174".to_string()));
        assert_eq!(ips.len(), 2);
    }

    #[test]
    fn test_extract_domains() {
        let content = "Visit evil-update.com for updates. Also check login-secure-verify.net.";
        let domains = extract_domains(content);
        assert!(domains.contains(&"evil-update.com".to_string()));
        assert!(domains.contains(&"login-secure-verify.net".to_string()));
    }

    #[test]
    fn test_extract_urls() {
        let content = "Download from http://evil-update.com/payload.exe or https://login-secure-verify.net/auth.";
        let urls = extract_urls(content);
        assert!(urls.iter().any(|u| u.contains("evil-update.com")));
        assert!(urls.iter().any(|u| u.contains("login-secure-verify.net")));
    }

    #[test]
    fn test_extract_sha256_hashes() {
        let content = "Hash: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let hashes = extract_sha256_hashes(content);
        assert_eq!(hashes.len(), 1);
        assert_eq!(
            hashes[0],
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_extract_emails() {
        let content = "Contact admin@evil-update.com or support@malware.org for help.";
        let emails = extract_emails(content);
        assert!(emails.contains(&"admin@evil-update.com".to_string()));
        assert!(emails.contains(&"support@malware.org".to_string()));
    }

    #[test]
    fn test_scan_content_with_malicious_ip() {
        let scanner = IocScanner::new();
        let content = "Server callback to 185.220.101.1:443 for updates.";
        let results = scanner.scan_content(content, "test.txt");
        assert!(!results.is_empty());
        assert_eq!(results[0].ioc_type, IocType::IpAddress);
        assert_eq!(results[0].severity, IntelSeverity::Critical);
    }

    #[test]
    fn test_scan_content_with_malicious_domain() {
        let scanner = IocScanner::new();
        let content = "C2 domain: evil-update.com";
        let results = scanner.scan_content(content, "test.txt");
        assert!(!results.is_empty());
        assert_eq!(results[0].ioc_type, IocType::Domain);
    }

    #[test]
    fn test_scan_content_clean() {
        let scanner = IocScanner::new();
        let content = "Hello world, this is a clean file with no threats.";
        let results = scanner.scan_content(content, "test.txt");
        assert!(results.is_empty());
    }

    #[test]
    fn test_check_value() {
        let scanner = IocScanner::new();
        let result = scanner.check_value("185.220.101.1");
        assert!(result.is_some());
        assert_eq!(result.unwrap().severity, IntelSeverity::Critical);

        let result = scanner.check_value("8.8.8.8");
        assert!(result.is_none());
    }

    #[test]
    fn test_common_domain_filtering() {
        assert!(is_common_legitimate_domain("google.com"));
        assert!(is_common_legitimate_domain("github.com"));
        assert!(!is_common_legitimate_domain("evil-update.com"));
        assert!(!is_common_legitimate_domain("c2-beacon-controller.xyz"));
    }
}
