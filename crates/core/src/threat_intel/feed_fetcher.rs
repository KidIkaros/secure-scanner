//! External threat feed fetcher - download and parse live IOC feeds
//!
//! Supports multiple feed formats:
//! - JSON (MISP-style, AlienVault OTX-style)
//! - CSV (generic IOC lists)
//! - Plain text (one IOC per line)
//! - STIX 2.1 (simplified parsing)
//!
//! Known public feeds:
//! - Abuse.ch URLhaus: https://urlhaus-api.abuse.ch/v1/payloads/
//! - Abuse.ch ThreatFox: https://threatfox-api.abuse.ch/api/v1/
//! - AlienVault OTX: https://otx.alienvault.com/api/v1/indicators/
//! - PhishTank: https://data.phishtank.com/data/online-valid.json

use std::time::{SystemTime, UNIX_EPOCH};

use crate::threat_intel::types::{IntelSeverity, IocEntry, IocType, ReputationScore};

/// Configuration for an external threat feed
#[derive(Debug, Clone)]
pub struct FeedConfig {
    /// Feed name identifier
    pub name: String,
    /// URL to fetch the feed from
    pub url: String,
    /// Expected format of the feed
    pub format: FeedFormat,
    /// How to map feed fields to IOC fields
    pub mapping: FieldMapping,
    /// Default severity for IOCs from this feed
    pub default_severity: IntelSeverity,
    /// Default reputation score for IOCs from this feed
    pub default_reputation: u8,
}

/// Supported feed formats
#[derive(Debug, Clone)]
pub enum FeedFormat {
    /// JSON array of objects
    JsonArray,
    /// JSON object with IOCs in a nested field
    JsonNested(String), // field name containing the array
    /// CSV with header row
    Csv,
    /// Plain text, one IOC value per line
    PlainText,
}

/// Field mapping for JSON feeds
#[derive(Debug, Clone)]
pub struct FieldMapping {
    /// JSON field containing the IOC value
    pub value_field: String,
    /// JSON field containing the IOC type (optional)
    pub type_field: Option<String>,
    /// JSON field containing the description (optional)
    pub description_field: Option<String>,
    /// JSON field containing tags (optional)
    pub tags_field: Option<String>,
    /// JSON field containing the threat actor (optional)
    pub threat_actor_field: Option<String>,
}

impl Default for FieldMapping {
    fn default() -> Self {
        Self {
            value_field: "value".into(),
            type_field: None,
            description_field: None,
            tags_field: None,
            threat_actor_field: None,
        }
    }
}

/// Result of fetching a feed
#[derive(Debug)]
pub struct FetchResult {
    /// Number of IOCs successfully parsed
    pub ioc_count: usize,
    /// Number of parse errors
    pub error_count: usize,
    /// Parsed IOC entries
    pub entries: Vec<IocEntry>,
    /// Last fetch timestamp
    pub fetched_at: u64,
    /// Feed name
    pub feed_name: String,
}

/// External threat feed fetcher
pub struct ThreatFeedFetcher;

impl ThreatFeedFetcher {
    pub fn new() -> Self {
        Self
    }

    /// Fetch and parse a threat feed from a URL
    #[cfg(feature = "feed-fetch")]
    pub fn fetch(&self, config: &FeedConfig) -> Result<FetchResult, String> {
        let response = ureq::get(&config.url)
            .timeout(std::time::Duration::from_secs(30))
            .call()
            .map_err(|e| format!("HTTP request failed: {}", e))?;

        let body = response
            .into_string()
            .map_err(|e| format!("Failed to read response: {}", e))?;

        self.parse_feed(&body, config)
    }

    /// Parse a feed from a string (useful for testing or local files)
    pub fn parse_feed(&self, body: &str, config: &FeedConfig) -> Result<FetchResult, String> {
        let entries = match &config.format {
            FeedFormat::JsonArray => self.parse_json_array(body, config)?,
            FeedFormat::JsonNested(field) => self.parse_json_nested(body, config, field)?,
            FeedFormat::Csv => self.parse_csv(body, config)?,
            FeedFormat::PlainText => self.parse_plain_text(body, config)?,
        };

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Ok(FetchResult {
            ioc_count: entries.len(),
            error_count: 0,
            entries,
            fetched_at: now,
            feed_name: config.name.clone(),
        })
    }

    /// Parse JSON array format
    fn parse_json_array(&self, body: &str, config: &FeedConfig) -> Result<Vec<IocEntry>, String> {
        let json: Vec<serde_json::Value> =
            serde_json::from_str(body).map_err(|e| format!("JSON parse error: {}", e))?;

        Ok(json
            .into_iter()
            .filter_map(|item| self.json_to_ioc(&item, config))
            .collect())
    }

    /// Parse JSON with nested array
    fn parse_json_nested(
        &self,
        body: &str,
        config: &FeedConfig,
        field: &str,
    ) -> Result<Vec<IocEntry>, String> {
        let json: serde_json::Value =
            serde_json::from_str(body).map_err(|e| format!("JSON parse error: {}", e))?;

        let array = json
            .get(field)
            .and_then(|v| v.as_array())
            .ok_or_else(|| format!("Field '{}' not found or not an array", field))?;

        Ok(array
            .iter()
            .filter_map(|item| self.json_to_ioc(item, config))
            .collect())
    }

    /// Convert a JSON value to an IOC entry
    fn json_to_ioc(&self, item: &serde_json::Value, config: &FeedConfig) -> Option<IocEntry> {
        let value = item.get(&config.mapping.value_field)?.as_str()?.to_string();

        if value.is_empty() {
            return None;
        }

        // Try to determine IOC type
        let ioc_type = if let Some(type_field) = &config.mapping.type_field {
            item.get(type_field)
                .and_then(|v| v.as_str())
                .and_then(|t| self.parse_ioc_type(t))
                .unwrap_or_else(|| self.infer_ioc_type(&value))
        } else {
            self.infer_ioc_type(&value)
        };

        let description = config
            .mapping
            .description_field
            .as_ref()
            .and_then(|f| item.get(f))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();

        let tags = config
            .mapping
            .tags_field
            .as_ref()
            .and_then(|f| item.get(f))
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|v| v.as_str().map(String::from))
                    .collect()
            })
            .unwrap_or_default();

        let threat_actor = config
            .mapping
            .threat_actor_field
            .as_ref()
            .and_then(|f| item.get(f))
            .and_then(|v| v.as_str())
            .map(String::from);

        Some(IocEntry {
            value,
            ioc_type,
            severity: config.default_severity,
            reputation: ReputationScore(config.default_reputation),
            description,
            threat_actor,
            campaign: None,
            techniques: vec![],
            tags,
            first_seen: None,
            last_seen: None,
            source: config.name.clone(),
        })
    }

    /// Parse CSV format (first row is header)
    fn parse_csv(&self, body: &str, config: &FeedConfig) -> Result<Vec<IocEntry>, String> {
        let mut entries = Vec::new();
        let mut lines = body.lines();

        // Parse header to find column indices
        let header = lines.next().ok_or("Empty CSV")?;
        let columns: Vec<&str> = header.split(',').map(|s| s.trim()).collect();

        let value_idx = columns
            .iter()
            .position(|&c| c.to_lowercase() == config.mapping.value_field.to_lowercase())
            .ok_or_else(|| {
                format!(
                    "Column '{}' not found in CSV header",
                    config.mapping.value_field
                )
            })?;

        let type_idx = config.mapping.type_field.as_ref().and_then(|f| {
            columns
                .iter()
                .position(|&c| c.to_lowercase() == f.to_lowercase())
        });

        let desc_idx = config.mapping.description_field.as_ref().and_then(|f| {
            columns
                .iter()
                .position(|&c| c.to_lowercase() == f.to_lowercase())
        });

        for line in lines {
            let fields: Vec<&str> = line.split(',').map(|s| s.trim()).collect();
            if fields.len() <= value_idx {
                continue;
            }

            let value = fields[value_idx].to_string();
            if value.is_empty() {
                continue;
            }

            let ioc_type = if let Some(idx) = type_idx {
                fields
                    .get(idx)
                    .and_then(|t| self.parse_ioc_type(t))
                    .unwrap_or_else(|| self.infer_ioc_type(&value))
            } else {
                self.infer_ioc_type(&value)
            };

            let description = desc_idx
                .and_then(|idx| fields.get(idx))
                .map(|s| s.to_string())
                .unwrap_or_default();

            entries.push(IocEntry {
                value,
                ioc_type,
                severity: config.default_severity,
                reputation: ReputationScore(config.default_reputation),
                description,
                threat_actor: None,
                campaign: None,
                techniques: vec![],
                tags: vec![],
                first_seen: None,
                last_seen: None,
                source: config.name.clone(),
            });
        }

        Ok(entries)
    }

    /// Parse plain text format (one IOC per line)
    fn parse_plain_text(&self, body: &str, config: &FeedConfig) -> Result<Vec<IocEntry>, String> {
        let entries = body
            .lines()
            .map(|line| line.trim())
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(|value| {
                let ioc_type = self.infer_ioc_type(value);
                IocEntry {
                    value: value.to_string(),
                    ioc_type,
                    severity: config.default_severity,
                    reputation: ReputationScore(config.default_reputation),
                    description: format!("From feed: {}", config.name),
                    threat_actor: None,
                    campaign: None,
                    techniques: vec![],
                    tags: vec![],
                    first_seen: None,
                    last_seen: None,
                    source: config.name.clone(),
                }
            })
            .collect();

        Ok(entries)
    }

    /// Infer IOC type from value pattern
    fn infer_ioc_type(&self, value: &str) -> IocType {
        // Check for URL patterns
        if value.starts_with("http://") || value.starts_with("https://") {
            return IocType::Url;
        }

        // Check for IPv4
        if value.split('.').count() == 4 && value.split('.').all(|part| part.parse::<u8>().is_ok())
        {
            return IocType::IpAddress;
        }

        // Check for hash patterns (SHA256 = 64 hex chars, MD5 = 32 hex chars)
        if value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit()) {
            return IocType::FileHash;
        }
        if value.len() == 32 && value.chars().all(|c| c.is_ascii_hexdigit()) {
            return IocType::FileHash;
        }

        // Check for email
        if value.contains('@') && value.contains('.') {
            return IocType::Email;
        }

        // Check for file path
        if value.starts_with('/') || value.contains('\\') {
            return IocType::FilePath;
        }

        // Default to domain
        IocType::Domain
    }

    /// Parse IOC type string
    fn parse_ioc_type(&self, type_str: &str) -> Option<IocType> {
        match type_str.to_lowercase().as_str() {
            "ip" | "ipv4" | "ipv6" | "ip-address" | "ip_address" => Some(IocType::IpAddress),
            "domain" | "hostname" | "host" => Some(IocType::Domain),
            "url" | "uri" => Some(IocType::Url),
            "hash" | "filehash" | "file_hash" | "sha256" | "md5" | "sha1" => {
                Some(IocType::FileHash)
            }
            "path" | "filepath" | "file_path" => Some(IocType::FilePath),
            "email" => Some(IocType::Email),
            _ => None,
        }
    }

    /// Get predefined configurations for well-known public feeds
    pub fn get_builtin_feed_configs() -> Vec<FeedConfig> {
        vec![
            FeedConfig {
                name: "abusech-malware-bazaar".into(),
                url: "https://mb-api.abuse.ch/api/v1/".into(),
                format: FeedFormat::JsonNested("data".into()),
                mapping: FieldMapping {
                    value_field: "sha256_hash".into(),
                    type_field: None,
                    description_field: Some("file_name".into()),
                    tags_field: Some("tags".into()),
                    threat_actor_field: None,
                },
                default_severity: IntelSeverity::Critical,
                default_reputation: 95,
            },
            FeedConfig {
                name: "abusech-urlhaus".into(),
                url: "https://urlhaus-api.abuse.ch/v1/payloads/".into(),
                format: FeedFormat::JsonNested("payloads".into()),
                mapping: FieldMapping {
                    value_field: "url".into(),
                    type_field: None,
                    description_field: Some("url_status".into()),
                    tags_field: Some("tags".into()),
                    threat_actor_field: None,
                },
                default_severity: IntelSeverity::High,
                default_reputation: 85,
            },
            FeedConfig {
                name: "phishtank".into(),
                url: "https://data.phishtank.com/data/online-valid.json".into(),
                format: FeedFormat::JsonArray,
                mapping: FieldMapping {
                    value_field: "url".into(),
                    type_field: None,
                    description_field: Some("phish_detail".into()),
                    tags_field: None,
                    threat_actor_field: None,
                },
                default_severity: IntelSeverity::High,
                default_reputation: 80,
            },
        ]
    }
}

impl Default for ThreatFeedFetcher {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_infer_ioc_type_ipv4() {
        let fetcher = ThreatFeedFetcher::new();
        assert_eq!(fetcher.infer_ioc_type("192.168.1.1"), IocType::IpAddress);
        assert_eq!(fetcher.infer_ioc_type("8.8.8.8"), IocType::IpAddress);
    }

    #[test]
    fn test_infer_ioc_type_url() {
        let fetcher = ThreatFeedFetcher::new();
        assert_eq!(
            fetcher.infer_ioc_type("http://evil.com/malware"),
            IocType::Url
        );
        assert_eq!(
            fetcher.infer_ioc_type("https://evil.com/malware"),
            IocType::Url
        );
    }

    #[test]
    fn test_infer_ioc_type_hash() {
        let fetcher = ThreatFeedFetcher::new();
        let sha256 = "a".repeat(64);
        let md5 = "a".repeat(32);
        assert_eq!(fetcher.infer_ioc_type(&sha256), IocType::FileHash);
        assert_eq!(fetcher.infer_ioc_type(&md5), IocType::FileHash);
    }

    #[test]
    fn test_infer_ioc_type_email() {
        let fetcher = ThreatFeedFetcher::new();
        assert_eq!(fetcher.infer_ioc_type("attacker@evil.com"), IocType::Email);
    }

    #[test]
    fn test_infer_ioc_type_domain() {
        let fetcher = ThreatFeedFetcher::new();
        assert_eq!(fetcher.infer_ioc_type("evil.com"), IocType::Domain);
        assert_eq!(fetcher.infer_ioc_type("sub.evil.com"), IocType::Domain);
    }

    #[test]
    fn test_infer_ioc_type_path() {
        let fetcher = ThreatFeedFetcher::new();
        assert_eq!(fetcher.infer_ioc_type("/tmp/malware"), IocType::FilePath);
        assert_eq!(
            fetcher.infer_ioc_type("C:\\Windows\\malware.exe"),
            IocType::FilePath
        );
    }

    #[test]
    fn test_parse_ioc_type() {
        let fetcher = ThreatFeedFetcher::new();
        assert_eq!(fetcher.parse_ioc_type("ip"), Some(IocType::IpAddress));
        assert_eq!(fetcher.parse_ioc_type("domain"), Some(IocType::Domain));
        assert_eq!(fetcher.parse_ioc_type("url"), Some(IocType::Url));
        assert_eq!(fetcher.parse_ioc_type("hash"), Some(IocType::FileHash));
        assert_eq!(fetcher.parse_ioc_type("email"), Some(IocType::Email));
        assert_eq!(fetcher.parse_ioc_type("unknown"), None);
    }

    #[test]
    fn test_parse_json_array() {
        let fetcher = ThreatFeedFetcher::new();
        let json = r#"[
            {"value": "192.168.1.100", "description": "Bad IP"},
            {"value": "evil.com", "description": "Bad domain"}
        ]"#;

        let config = FeedConfig {
            name: "test".into(),
            url: "".into(),
            format: FeedFormat::JsonArray,
            mapping: FieldMapping {
                value_field: "value".into(),
                type_field: None,
                description_field: Some("description".into()),
                tags_field: None,
                threat_actor_field: None,
            },
            default_severity: IntelSeverity::High,
            default_reputation: 80,
        };

        let result = fetcher.parse_feed(json, &config).unwrap();
        assert_eq!(result.ioc_count, 2);
        assert_eq!(result.entries[0].value, "192.168.1.100");
        assert_eq!(result.entries[0].description, "Bad IP");
        assert_eq!(result.entries[1].value, "evil.com");
    }

    #[test]
    fn test_parse_json_nested() {
        let fetcher = ThreatFeedFetcher::new();
        let json = r#"{"indicators": [
            {"value": "malware.exe"},
            {"value": "backdoor.dll"}
        ]}"#;

        let config = FeedConfig {
            name: "test".into(),
            url: "".into(),
            format: FeedFormat::JsonNested("indicators".into()),
            mapping: FieldMapping {
                value_field: "value".into(),
                type_field: None,
                description_field: None,
                tags_field: None,
                threat_actor_field: None,
            },
            default_severity: IntelSeverity::Critical,
            default_reputation: 90,
        };

        let result = fetcher.parse_feed(json, &config).unwrap();
        assert_eq!(result.ioc_count, 2);
        assert_eq!(result.entries[0].value, "malware.exe");
    }

    #[test]
    fn test_parse_csv() {
        let fetcher = ThreatFeedFetcher::new();
        let csv = "value,type,description\n192.168.1.1,ip,Bad IP\nevil.com,domain,Phishing site\n";

        let config = FeedConfig {
            name: "test".into(),
            url: "".into(),
            format: FeedFormat::Csv,
            mapping: FieldMapping {
                value_field: "value".into(),
                type_field: Some("type".into()),
                description_field: Some("description".into()),
                tags_field: None,
                threat_actor_field: None,
            },
            default_severity: IntelSeverity::Medium,
            default_reputation: 60,
        };

        let result = fetcher.parse_feed(csv, &config).unwrap();
        assert_eq!(result.ioc_count, 2);
        assert_eq!(result.entries[0].value, "192.168.1.1");
        assert_eq!(result.entries[0].ioc_type, IocType::IpAddress);
        assert_eq!(result.entries[1].value, "evil.com");
        assert_eq!(result.entries[1].ioc_type, IocType::Domain);
    }

    #[test]
    fn test_parse_plain_text() {
        let fetcher = ThreatFeedFetcher::new();
        let text = "# Comment line\n192.168.1.1\nevil.com\n\n10.0.0.1\n";

        let config = FeedConfig {
            name: "test".into(),
            url: "".into(),
            format: FeedFormat::PlainText,
            mapping: FieldMapping::default(),
            default_severity: IntelSeverity::Low,
            default_reputation: 50,
        };

        let result = fetcher.parse_feed(text, &config).unwrap();
        assert_eq!(result.ioc_count, 3);
        assert_eq!(result.entries[0].value, "192.168.1.1");
        assert_eq!(result.entries[1].value, "evil.com");
        assert_eq!(result.entries[2].value, "10.0.0.1");
    }

    #[test]
    fn test_builtin_feed_configs() {
        let configs = ThreatFeedFetcher::get_builtin_feed_configs();
        assert!(!configs.is_empty());
        assert!(configs.iter().any(|c| c.name == "abusech-malware-bazaar"));
        assert!(configs.iter().any(|c| c.name == "abusech-urlhaus"));
        assert!(configs.iter().any(|c| c.name == "phishtank"));
    }

    #[test]
    fn test_parse_json_with_tags() {
        let fetcher = ThreatFeedFetcher::new();
        let json = r#"[
            {"value": "evil.com", "tags": ["phishing", "apt28"]}
        ]"#;

        let config = FeedConfig {
            name: "test".into(),
            url: "".into(),
            format: FeedFormat::JsonArray,
            mapping: FieldMapping {
                value_field: "value".into(),
                type_field: None,
                description_field: None,
                tags_field: Some("tags".into()),
                threat_actor_field: None,
            },
            default_severity: IntelSeverity::High,
            default_reputation: 80,
        };

        let result = fetcher.parse_feed(json, &config).unwrap();
        assert_eq!(result.entries[0].tags, vec!["phishing", "apt28"]);
    }
}
