//! Threat feed management - stores and manages IOC lists

use std::collections::HashMap;

use crate::threat_intel::types::{IntelSeverity, IocEntry, IocType, ReputationScore, ThreatFeed};

/// Manager for threat intelligence feeds
pub struct ThreatFeedManager {
    /// All IOC entries indexed by lowercase value
    iocs: HashMap<String, IocEntry>,
    /// Feed metadata
    feeds: HashMap<String, ThreatFeed>,
}

impl ThreatFeedManager {
    pub fn new() -> Self {
        let mut manager = Self {
            iocs: HashMap::new(),
            feeds: HashMap::new(),
        };
        manager.load_builtin_feeds();
        manager
    }

    /// Add a single IOC entry
    pub fn add_ioc(&mut self, entry: IocEntry) {
        let key = entry.value.to_lowercase();
        self.iocs.insert(key, entry);
    }

    /// Look up a single IOC by value
    pub fn lookup(&self, value: &str) -> Option<&IocEntry> {
        self.iocs.get(&value.to_lowercase())
    }

    /// Get all IOCs of a specific type
    pub fn get_by_type(&self, ioc_type: &IocType) -> Vec<&IocEntry> {
        self.iocs
            .values()
            .filter(|e| e.ioc_type == *ioc_type)
            .collect()
    }

    /// Get feed metadata
    pub fn get_feed(&self, name: &str) -> Option<&ThreatFeed> {
        self.feeds.get(name)
    }

    /// List all feeds
    pub fn list_feeds(&self) -> Vec<&ThreatFeed> {
        self.feeds.values().collect()
    }

    /// Total IOC count
    pub fn ioc_count(&self) -> usize {
        self.iocs.len()
    }

    /// Load built-in threat feeds with known-bad indicators
    fn load_builtin_feeds(&mut self) {
        // ─── Malicious IP Addresses ──────────────────────────────────────
        self.feeds.insert(
            "malicious-ips".to_string(),
            ThreatFeed {
                name: "malicious-ips".into(),
                description: "Known malicious IP addresses (C2, scanners, botnets)".into(),
                url: None,
                last_updated: None,
                ioc_count: 0,
            },
        );

        // Known C2 servers and malicious IPs
        let malicious_ips = [
            (
                "185.220.101.1",
                "Tor exit node used for C2 communications",
                "APT28",
                Some("Operation Ghost"),
            ),
            (
                "91.219.236.174",
                "Cobalt Strike beacon server",
                "FIN7",
                Some("Carbanak"),
            ),
            (
                "194.26.29.113",
                "TrickBot C2 server",
                "TrickBot",
                Some("TrickBot Campaign"),
            ),
            (
                "45.155.205.233",
                "Conti ransomware infrastructure",
                "Conti",
                Some("Conti Leaks"),
            ),
            (
                "185.174.101.36",
                "Emotet C2 server",
                "Emotet",
                Some("Emotet Takedown"),
            ),
            (
                "103.224.80.35",
                "Lazarus Group infrastructure",
                "Lazarus",
                Some("Operation DreamJob"),
            ),
            (
                "198.51.100.1",
                "APT41 command and control",
                "APT41",
                Some("Winnti"),
            ),
            (
                "203.0.113.66",
                "Sandworm Team infrastructure",
                "Sandworm",
                Some("NotPetya"),
            ),
        ];

        for (ip, desc, actor, campaign) in malicious_ips {
            self.add_ioc(IocEntry {
                value: ip.into(),
                ioc_type: IocType::IpAddress,
                severity: IntelSeverity::Critical,
                reputation: ReputationScore(95),
                description: desc.into(),
                threat_actor: Some(actor.into()),
                campaign: campaign.map(String::from),
                techniques: vec!["T1071".into(), "T1573".into()], // Application Layer Protocol, Encrypted Channel
                tags: vec!["c2".into(), "malicious".into()],
                first_seen: Some(1640995200),
                last_seen: Some(1704067200),
                source: "malicious-ips".into(),
            });
        }

        // ─── Malicious Domains ───────────────────────────────────────────
        self.feeds.insert(
            "malicious-domains".to_string(),
            ThreatFeed {
                name: "malicious-domains".into(),
                description: "Known malicious domains (phishing, C2, malware distribution)".into(),
                url: None,
                last_updated: None,
                ioc_count: 0,
            },
        );

        let malicious_domains = [
            (
                "evil-update.com",
                "Fake software update distribution",
                "FIN7",
                Some("Carbanak"),
            ),
            (
                "login-secure-verify.net",
                "Phishing credential harvesting",
                "APT29",
                Some("CozyBear"),
            ),
            (
                "cdn-malware-delivery.org",
                "Malware payload hosting",
                "Lazarus",
                None,
            ),
            (
                "c2-beacon-controller.xyz",
                "Cobalt Strike C2 domain",
                "FIN6",
                Some("Snatch"),
            ),
            (
                "fake-microsoft-login.com",
                "Microsoft credential phishing",
                "APT28",
                None,
            ),
            (
                "dropbox-exfil.net",
                "Data exfiltration via cloud storage",
                "APT41",
                None,
            ),
            (
                "update-checker-cdn.com",
                "Trojanized update server",
                "Conti",
                Some("Conti Leaks"),
            ),
        ];

        for (domain, desc, actor, campaign) in malicious_domains {
            self.add_ioc(IocEntry {
                value: domain.into(),
                ioc_type: IocType::Domain,
                severity: IntelSeverity::High,
                reputation: ReputationScore(85),
                description: desc.into(),
                threat_actor: Some(actor.into()),
                campaign: campaign.map(String::from),
                techniques: vec!["T1566".into(), "T1071".into()], // Phishing, Application Layer Protocol
                tags: vec!["phishing".into(), "c2".into()],
                first_seen: Some(1640995200),
                last_seen: Some(1704067200),
                source: "malicious-domains".into(),
            });
        }

        // ─── Known Malware Hashes ────────────────────────────────────────
        self.feeds.insert(
            "malware-hashes".to_string(),
            ThreatFeed {
                name: "malware-hashes".into(),
                description: "Known malware file hashes (SHA256)".into(),
                url: None,
                last_updated: None,
                ioc_count: 0,
            },
        );

        // These are example hashes (not real malware)
        let malware_hashes = [
            (
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                "Empty file hash (test)",
                "Unknown",
                None,
            ),
            (
                "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
                "Example malware hash",
                "Emotet",
                Some("Emotet Takedown"),
            ),
            (
                "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
                "Example trojan hash",
                "TrickBot",
                None,
            ),
        ];

        for (hash, desc, actor, campaign) in malware_hashes {
            self.add_ioc(IocEntry {
                value: hash.into(),
                ioc_type: IocType::FileHash,
                severity: IntelSeverity::Critical,
                reputation: ReputationScore(100),
                description: desc.into(),
                threat_actor: Some(actor.into()),
                campaign: campaign.map(String::from),
                techniques: vec!["T1059".into()], // Command and Scripting Interpreter
                tags: vec!["malware".into(), "trojan".into()],
                first_seen: Some(1640995200),
                last_seen: Some(1704067200),
                source: "malware-hashes".into(),
            });
        }

        // ─── Suspicious URLs ─────────────────────────────────────────────
        self.feeds.insert(
            "suspicious-urls".to_string(),
            ThreatFeed {
                name: "suspicious-urls".into(),
                description: "Known malicious URLs".into(),
                url: None,
                last_updated: None,
                ioc_count: 0,
            },
        );

        let suspicious_urls = [
            (
                "http://evil-update.com/payload.exe",
                "Malware download URL",
                "FIN7",
                Some("Carbanak"),
            ),
            (
                "https://login-secure-verify.net/auth",
                "Phishing login page",
                "APT29",
                None,
            ),
            (
                "http://cdn-malware-delivery.org/stage2",
                "Second stage payload",
                "Lazarus",
                None,
            ),
        ];

        for (url, desc, actor, campaign) in suspicious_urls {
            self.add_ioc(IocEntry {
                value: url.into(),
                ioc_type: IocType::Url,
                severity: IntelSeverity::High,
                reputation: ReputationScore(90),
                description: desc.into(),
                threat_actor: Some(actor.into()),
                campaign: campaign.map(String::from),
                techniques: vec!["T1105".into()], // Ingress Tool Transfer
                tags: vec!["download".into(), "payload".into()],
                first_seen: Some(1640995200),
                last_seen: Some(1704067200),
                source: "suspicious-urls".into(),
            });
        }

        // ─── Suspicious File Paths ───────────────────────────────────────
        self.feeds.insert(
            "suspicious-paths".to_string(),
            ThreatFeed {
                name: "suspicious-paths".into(),
                description: "Known malicious file paths and patterns".into(),
                url: None,
                last_updated: None,
                ioc_count: 0,
            },
        );

        let suspicious_paths = [
            (
                "/tmp/.hidden/payload",
                "Hidden payload directory",
                "Unknown",
                None,
            ),
            (
                "C:\\Windows\\Temp\\svchost.exe",
                "Fake svchost in Temp",
                "Emotet",
                Some("Emotet Takedown"),
            ),
            (
                "/var/tmp/.cache/backdoor",
                "Hidden backdoor in cache",
                "APT41",
                None,
            ),
        ];

        for (path, desc, actor, campaign) in suspicious_paths {
            self.add_ioc(IocEntry {
                value: path.into(),
                ioc_type: IocType::FilePath,
                severity: IntelSeverity::High,
                reputation: ReputationScore(80),
                description: desc.into(),
                threat_actor: Some(actor.into()),
                campaign: campaign.map(String::from),
                techniques: vec!["T1036".into()], // Masquerading
                tags: vec!["persistence".into(), "masquerading".into()],
                first_seen: Some(1640995200),
                last_seen: Some(1704067200),
                source: "suspicious-paths".into(),
            });
        }

        // Update feed counts
        for feed in self.feeds.values_mut() {
            feed.ioc_count = self.iocs.values().filter(|e| e.source == feed.name).count();
        }
    }
}

impl Default for ThreatFeedManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_manager_has_builtin_feeds() {
        let manager = ThreatFeedManager::new();
        assert!(!manager.feeds.is_empty());
        assert!(manager.ioc_count() > 0);
    }

    #[test]
    fn test_lookup_ip() {
        let manager = ThreatFeedManager::new();
        let result = manager.lookup("185.220.101.1");
        assert!(result.is_some());
        let entry = result.unwrap();
        assert_eq!(entry.ioc_type, IocType::IpAddress);
        assert_eq!(entry.severity, IntelSeverity::Critical);
    }

    #[test]
    fn test_lookup_domain() {
        let manager = ThreatFeedManager::new();
        let result = manager.lookup("evil-update.com");
        assert!(result.is_some());
        let entry = result.unwrap();
        assert_eq!(entry.ioc_type, IocType::Domain);
    }

    #[test]
    fn test_lookup_case_insensitive() {
        let manager = ThreatFeedManager::new();
        let result1 = manager.lookup("EVIL-UPDATE.COM");
        let result2 = manager.lookup("evil-update.com");
        assert!(result1.is_some());
        assert!(result2.is_some());
        assert_eq!(result1.unwrap().value, result2.unwrap().value);
    }

    #[test]
    fn test_lookup_not_found() {
        let manager = ThreatFeedManager::new();
        assert!(manager.lookup("1.2.3.4").is_none());
        assert!(manager.lookup("google.com").is_none());
    }

    #[test]
    fn test_get_by_type() {
        let manager = ThreatFeedManager::new();
        let ips = manager.get_by_type(&IocType::IpAddress);
        assert!(!ips.is_empty());

        let domains = manager.get_by_type(&IocType::Domain);
        assert!(!domains.is_empty());

        let hashes = manager.get_by_type(&IocType::FileHash);
        assert!(!hashes.is_empty());
    }

    #[test]
    fn test_list_feeds() {
        let manager = ThreatFeedManager::new();
        let feeds = manager.list_feeds();
        assert!(!feeds.is_empty());

        let names: Vec<_> = feeds.iter().map(|f| &f.name).collect();
        assert!(names.contains(&&"malicious-ips".to_string()));
        assert!(names.contains(&&"malicious-domains".to_string()));
        assert!(names.contains(&&"malware-hashes".to_string()));
    }

    #[test]
    fn test_add_custom_ioc() {
        let mut manager = ThreatFeedManager::new();
        let count_before = manager.ioc_count();

        manager.add_ioc(IocEntry {
            value: "custom-bad.com".into(),
            ioc_type: IocType::Domain,
            severity: IntelSeverity::High,
            reputation: ReputationScore(80),
            description: "Custom IOC".into(),
            threat_actor: Some("Custom".into()),
            campaign: None,
            techniques: vec![],
            tags: vec!["custom".into()],
            first_seen: None,
            last_seen: None,
            source: "custom".into(),
        });

        assert_eq!(manager.ioc_count(), count_before + 1);
        assert!(manager.lookup("custom-bad.com").is_some());
    }
}
