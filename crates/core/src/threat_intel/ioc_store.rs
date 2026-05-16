//! Persistent IOC store with feed caching and deduplication
//!
//! Provides:
//! - JSON-based persistent storage for IOCs
//! - Feed cache metadata (ETag, Last-Modified, TTL)
//! - IOC deduplication across multiple feeds
//! - Merge and load operations

use std::collections::HashMap;
use std::path::Path;
#[cfg(test)]
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::threat_intel::types::{IntelSeverity, IocEntry, IocType, ReputationScore};

/// Cache metadata for a single feed
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct FeedCacheEntry {
    /// Feed name
    pub name: String,
    /// URL of the feed
    pub url: String,
    /// ETag from last response
    pub etag: Option<String>,
    /// Last-Modified header from last response
    pub last_modified: Option<String>,
    /// When the feed was last fetched (Unix timestamp)
    pub last_fetched: u64,
    /// Cache TTL in seconds
    pub ttl_secs: u64,
    /// Number of IOCs from this feed
    pub ioc_count: usize,
    /// Number of fetch errors
    pub error_count: u32,
    /// Last error message
    pub last_error: Option<String>,
}

impl FeedCacheEntry {
    pub fn is_expired(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        now >= self.last_fetched + self.ttl_secs
    }

    pub fn should_retry(&self) -> bool {
        // Exponential backoff: wait 2^error_count minutes before retrying
        if self.error_count == 0 {
            return true;
        }
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let backoff_secs = 60u64.saturating_pow(self.error_count.min(10));
        now >= self.last_fetched + backoff_secs
    }
}

/// Persistent IOC store
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IocStore {
    /// All IOCs indexed by lowercase value
    iocs: HashMap<String, IocData>,
    /// Feed cache metadata
    feed_cache: HashMap<String, FeedCacheEntry>,
    /// When the store was last updated
    pub last_updated: u64,
    /// Store version (for future migrations)
    pub version: u32,
}

/// IOC data with source tracking for deduplication
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct IocData {
    /// The IOC value
    pub value: String,
    /// IOC type
    pub ioc_type: IocType,
    /// Severity (highest across all sources)
    pub severity: IntelSeverity,
    /// Reputation (highest across all sources)
    pub reputation: u8,
    /// Description
    pub description: String,
    /// Source feeds that reported this IOC
    pub sources: Vec<String>,
    /// Tags (merged from all sources)
    pub tags: Vec<String>,
    /// Threat actor
    pub threat_actor: Option<String>,
    /// Campaign
    pub campaign: Option<String>,
    /// MITRE ATT&CK techniques (merged)
    pub techniques: Vec<String>,
}

impl IocStore {
    pub fn new() -> Self {
        Self {
            iocs: HashMap::new(),
            feed_cache: HashMap::new(),
            last_updated: 0,
            version: 1,
        }
    }

    /// Load store from a JSON file
    pub fn load(path: &Path) -> Result<Self, String> {
        let content =
            std::fs::read_to_string(path).map_err(|e| format!("Failed to read store: {}", e))?;
        let store: IocStore =
            serde_json::from_str(&content).map_err(|e| format!("Failed to parse store: {}", e))?;
        Ok(store)
    }

    /// Save store to a JSON file
    pub fn save(&self, path: &Path) -> Result<(), String> {
        let content = serde_json::to_string_pretty(self)
            .map_err(|e| format!("Failed to serialize: {}", e))?;
        std::fs::write(path, content).map_err(|e| format!("Failed to write store: {}", e))?;
        Ok(())
    }

    /// Add or merge an IOC entry into the store
    pub fn add_ioc(&mut self, entry: IocEntry) {
        let key = entry.value.to_lowercase();

        if let Some(existing) = self.iocs.get_mut(&key) {
            // Merge: take highest severity
            if entry.severity > existing.severity {
                existing.severity = entry.severity;
            }
            // Take highest reputation
            if entry.reputation.0 > existing.reputation {
                existing.reputation = entry.reputation.0;
            }
            // Add source if not already present
            if !existing.sources.contains(&entry.source) {
                existing.sources.push(entry.source.clone());
            }
            // Merge tags
            for tag in &entry.tags {
                if !existing.tags.contains(tag) {
                    existing.tags.push(tag.clone());
                }
            }
            // Merge techniques
            for tech in &entry.techniques {
                if !existing.techniques.contains(tech) {
                    existing.techniques.push(tech.clone());
                }
            }
            // Fill in missing fields
            if existing.description.is_empty() && !entry.description.is_empty() {
                existing.description = entry.description;
            }
            if existing.threat_actor.is_none() && entry.threat_actor.is_some() {
                existing.threat_actor = entry.threat_actor;
            }
            if existing.campaign.is_none() && entry.campaign.is_some() {
                existing.campaign = entry.campaign;
            }
        } else {
            self.iocs.insert(
                key.clone(),
                IocData {
                    value: entry.value,
                    ioc_type: entry.ioc_type,
                    severity: entry.severity,
                    reputation: entry.reputation.0,
                    description: entry.description,
                    sources: vec![entry.source],
                    tags: entry.tags,
                    threat_actor: entry.threat_actor,
                    campaign: entry.campaign,
                    techniques: entry.techniques,
                },
            );
        }

        self.last_updated = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
    }

    /// Bulk add IOC entries with deduplication
    pub fn add_entries(&mut self, entries: Vec<IocEntry>) -> usize {
        let count = entries.len();
        for entry in entries {
            self.add_ioc(entry);
        }
        count
    }

    /// Look up an IOC by value
    pub fn lookup(&self, value: &str) -> Option<&IocData> {
        self.iocs.get(&value.to_lowercase())
    }

    /// Get all IOCs of a specific type
    pub fn get_by_type(&self, ioc_type: &IocType) -> Vec<&IocData> {
        self.iocs
            .values()
            .filter(|e| e.ioc_type == *ioc_type)
            .collect()
    }

    /// Get all IOCs
    pub fn all_entries(&self) -> Vec<&IocData> {
        self.iocs.values().collect()
    }

    /// Total IOC count
    pub fn ioc_count(&self) -> usize {
        self.iocs.len()
    }

    /// Get feed cache entry
    pub fn get_feed_cache(&self, name: &str) -> Option<&FeedCacheEntry> {
        self.feed_cache.get(name)
    }

    /// Update feed cache metadata
    pub fn update_feed_cache(&mut self, entry: FeedCacheEntry) {
        self.feed_cache.insert(entry.name.clone(), entry);
    }

    /// Check if a feed cache entry is expired
    pub fn is_feed_expired(&self, name: &str) -> bool {
        self.feed_cache
            .get(name)
            .map(|e| e.is_expired())
            .unwrap_or(true)
    }

    /// Get IOCs by source feed
    pub fn get_by_source(&self, source: &str) -> Vec<&IocData> {
        self.iocs
            .values()
            .filter(|e| e.sources.iter().any(|s| s == source))
            .collect()
    }

    /// Get summary statistics
    pub fn summary(&self) -> StoreSummary {
        let mut by_type: HashMap<String, usize> = HashMap::new();
        let mut by_severity: HashMap<String, usize> = HashMap::new();
        let mut multi_source_count = 0;

        for ioc in self.iocs.values() {
            let type_key = format!("{:?}", ioc.ioc_type);
            *by_type.entry(type_key).or_insert(0) += 1;

            let sev_key = format!("{:?}", ioc.severity);
            *by_severity.entry(sev_key).or_insert(0) += 1;

            if ioc.sources.len() > 1 {
                multi_source_count += 1;
            }
        }

        StoreSummary {
            total_iocs: self.iocs.len(),
            feed_count: self.feed_cache.len(),
            by_type,
            by_severity,
            multi_source_count,
            last_updated: self.last_updated,
        }
    }

    /// Convert store entries back to IocEntry format for compatibility
    pub fn to_ioc_entries(&self) -> Vec<IocEntry> {
        self.iocs
            .values()
            .map(|data| IocEntry {
                value: data.value.clone(),
                ioc_type: data.ioc_type.clone(),
                severity: data.severity,
                reputation: ReputationScore(data.reputation),
                description: data.description.clone(),
                threat_actor: data.threat_actor.clone(),
                campaign: data.campaign.clone(),
                techniques: data.techniques.clone(),
                tags: data.tags.clone(),
                first_seen: None,
                last_seen: None,
                source: data.sources.join(", "),
            })
            .collect()
    }
}

impl Default for IocStore {
    fn default() -> Self {
        Self::new()
    }
}

/// Summary statistics for the IOC store
#[derive(Debug, Clone)]
pub struct StoreSummary {
    pub total_iocs: usize,
    pub feed_count: usize,
    pub by_type: HashMap<String, usize>,
    pub by_severity: HashMap<String, usize>,
    pub multi_source_count: usize,
    pub last_updated: u64,
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn setup_temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("ioc_store_test_{}_{}", name, std::process::id()))
    }

    #[test]
    fn test_add_and_lookup() {
        let mut store = IocStore::new();
        let entry = IocEntry {
            value: "192.168.1.1".into(),
            ioc_type: IocType::IpAddress,
            severity: IntelSeverity::Critical,
            reputation: ReputationScore(95),
            description: "Bad IP".into(),
            threat_actor: Some("APT28".into()),
            campaign: None,
            techniques: vec!["T1071".into()],
            tags: vec!["c2".into()],
            first_seen: None,
            last_seen: None,
            source: "test-feed".into(),
        };

        store.add_ioc(entry);
        assert_eq!(store.ioc_count(), 1);

        let found = store.lookup("192.168.1.1").unwrap();
        assert_eq!(found.value, "192.168.1.1");
        assert_eq!(found.sources.len(), 1);
    }

    #[test]
    fn test_deduplication() {
        let mut store = IocStore::new();

        // Add same IOC from two sources
        let entry1 = IocEntry {
            value: "evil.com".into(),
            ioc_type: IocType::Domain,
            severity: IntelSeverity::High,
            reputation: ReputationScore(80),
            description: "Phishing".into(),
            threat_actor: None,
            campaign: None,
            techniques: vec![],
            tags: vec!["phishing".into()],
            first_seen: None,
            last_seen: None,
            source: "feed-a".into(),
        };

        let entry2 = IocEntry {
            value: "evil.com".into(),
            ioc_type: IocType::Domain,
            severity: IntelSeverity::Critical,
            reputation: ReputationScore(95),
            description: "C2 server".into(),
            threat_actor: Some("FIN7".into()),
            campaign: None,
            techniques: vec!["T1573".into()],
            tags: vec!["c2".into()],
            first_seen: None,
            last_seen: None,
            source: "feed-b".into(),
        };

        store.add_ioc(entry1);
        store.add_ioc(entry2);

        // Should still be one entry
        assert_eq!(store.ioc_count(), 1);

        let found = store.lookup("evil.com").unwrap();
        // Should have both sources
        assert_eq!(found.sources.len(), 2);
        // Should have highest severity
        assert_eq!(found.severity, IntelSeverity::Critical);
        // Should have highest reputation
        assert_eq!(found.reputation, 95);
        // Should have merged tags
        assert!(found.tags.contains(&"phishing".to_string()));
        assert!(found.tags.contains(&"c2".to_string()));
        // Should have threat actor from second entry
        assert_eq!(found.threat_actor, Some("FIN7".into()));
    }

    #[test]
    fn test_save_and_load() {
        let path = setup_temp_path("save_load");
        let _ = fs::remove_file(&path);

        let mut store = IocStore::new();
        store.add_ioc(IocEntry {
            value: "test.com".into(),
            ioc_type: IocType::Domain,
            severity: IntelSeverity::Medium,
            reputation: ReputationScore(60),
            description: "Test".into(),
            threat_actor: None,
            campaign: None,
            techniques: vec![],
            tags: vec![],
            first_seen: None,
            last_seen: None,
            source: "test".into(),
        });

        store.save(&path).unwrap();
        let loaded = IocStore::load(&path).unwrap();

        assert_eq!(loaded.ioc_count(), 1);
        assert!(loaded.lookup("test.com").is_some());

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn test_feed_cache_expiry() {
        let mut entry = FeedCacheEntry {
            name: "test-feed".into(),
            url: "https://example.com".into(),
            etag: Some("abc123".into()),
            last_modified: None,
            last_fetched: 0,
            ttl_secs: 3600,
            ioc_count: 100,
            error_count: 0,
            last_error: None,
        };

        assert!(entry.is_expired());

        // Set to recent time
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        entry.last_fetched = now;
        assert!(!entry.is_expired());
    }

    #[test]
    fn test_feed_cache_retry_backoff() {
        let mut entry = FeedCacheEntry {
            name: "test-feed".into(),
            url: "https://example.com".into(),
            etag: None,
            last_modified: None,
            last_fetched: 0,
            ttl_secs: 3600,
            ioc_count: 0,
            error_count: 0,
            last_error: None,
        };

        // No errors: should retry
        assert!(entry.should_retry());

        // 1 error: wait 60 seconds
        entry.error_count = 1;
        entry.last_fetched = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            - 30; // 30 seconds ago
        assert!(!entry.should_retry());

        // After 60 seconds: should retry
        entry.last_fetched = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            - 120;
        assert!(entry.should_retry());
    }

    #[test]
    fn test_store_summary() {
        let mut store = IocStore::new();

        store.add_ioc(IocEntry {
            value: "1.2.3.4".into(),
            ioc_type: IocType::IpAddress,
            severity: IntelSeverity::High,
            reputation: ReputationScore(80),
            description: "Bad IP".into(),
            threat_actor: None,
            campaign: None,
            techniques: vec![],
            tags: vec![],
            first_seen: None,
            last_seen: None,
            source: "feed-a".into(),
        });

        store.add_ioc(IocEntry {
            value: "evil.com".into(),
            ioc_type: IocType::Domain,
            severity: IntelSeverity::Critical,
            reputation: ReputationScore(95),
            description: "Bad domain".into(),
            threat_actor: None,
            campaign: None,
            techniques: vec![],
            tags: vec![],
            first_seen: None,
            last_seen: None,
            source: "feed-a".into(),
        });

        // Same domain from different source (triggers multi-source)
        store.add_ioc(IocEntry {
            value: "evil.com".into(),
            ioc_type: IocType::Domain,
            severity: IntelSeverity::High,
            reputation: ReputationScore(85),
            description: "Also bad".into(),
            threat_actor: None,
            campaign: None,
            techniques: vec![],
            tags: vec![],
            first_seen: None,
            last_seen: None,
            source: "feed-b".into(),
        });

        let summary = store.summary();
        assert_eq!(summary.total_iocs, 2);
        assert_eq!(summary.multi_source_count, 1);
    }

    #[test]
    fn test_get_by_source() {
        let mut store = IocStore::new();

        store.add_ioc(IocEntry {
            value: "a.com".into(),
            ioc_type: IocType::Domain,
            severity: IntelSeverity::High,
            reputation: ReputationScore(80),
            description: "".into(),
            threat_actor: None,
            campaign: None,
            techniques: vec![],
            tags: vec![],
            first_seen: None,
            last_seen: None,
            source: "feed-a".into(),
        });

        store.add_ioc(IocEntry {
            value: "b.com".into(),
            ioc_type: IocType::Domain,
            severity: IntelSeverity::High,
            reputation: ReputationScore(80),
            description: "".into(),
            threat_actor: None,
            campaign: None,
            techniques: vec![],
            tags: vec![],
            first_seen: None,
            last_seen: None,
            source: "feed-b".into(),
        });

        let from_a = store.get_by_source("feed-a");
        assert_eq!(from_a.len(), 1);
        assert_eq!(from_a[0].value, "a.com");

        let from_b = store.get_by_source("feed-b");
        assert_eq!(from_b.len(), 1);
        assert_eq!(from_b[0].value, "b.com");
    }
}
