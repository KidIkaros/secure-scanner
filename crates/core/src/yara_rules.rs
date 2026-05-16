//! YARA rules management - download, bundle, and update real-world YARA rules
//!
//! Supports downloading rules from:
//! - Neo23x0/signature-base (general malware detection)
//! - Custom rule repositories
//!
//! When the `feed-fetch` feature is enabled, rules can be downloaded from GitHub.
//! Otherwise, only bundled rules are available.

use std::path::{Path, PathBuf};

/// Known YARA rule sources that can be downloaded
#[derive(Debug, Clone)]
pub struct YaraRuleSource {
    /// Source name
    pub name: String,
    /// Base URL for the rules repository
    pub url: String,
    /// Subdirectory containing .yar/.yara files
    pub subdirectory: String,
    /// Description of the rule set
    pub description: String,
}

impl YaraRuleSource {
    /// Neo23x0 signature-base rules (general malware detection)
    pub fn neo23x0_signature_base() -> Self {
        Self {
            name: "neo23x0-signature-base".into(),
            url: "https://raw.githubusercontent.com/Neo23x0/signature-base/master".into(),
            subdirectory: "yara".into(),
            description: "Neo23x0 signature-base YARA rules for malware detection".into(),
        }
    }

    /// Get all built-in rule sources
    pub fn builtin_sources() -> Vec<Self> {
        vec![Self::neo23x0_signature_base()]
    }
}

/// Result of a rules download operation
#[derive(Debug, Clone)]
pub struct YaraRulesDownloadResult {
    /// Source name
    pub source: String,
    /// Number of rules downloaded
    pub rules_downloaded: usize,
    /// Number of rules that failed to parse
    pub rules_failed: usize,
    /// Total bytes downloaded
    pub total_bytes: usize,
    /// Path where rules were saved
    pub output_path: PathBuf,
}

/// YARA rules bundle manager
pub struct YaraRulesBundle {
    /// Directory containing downloaded rules
    rules_dir: PathBuf,
}

impl YaraRulesBundle {
    /// Create a new rules bundle manager
    pub fn new(rules_dir: PathBuf) -> Self {
        Self { rules_dir }
    }

    /// Get the rules directory
    pub fn rules_dir(&self) -> &Path {
        &self.rules_dir
    }

    /// Check if rules have been downloaded
    pub fn has_rules(&self) -> bool {
        self.rules_dir.exists()
            && std::fs::read_dir(&self.rules_dir)
                .map(|mut entries| entries.next().is_some())
                .unwrap_or(false)
    }

    /// Count the number of rule files
    pub fn rule_count(&self) -> usize {
        if !self.rules_dir.exists() {
            return 0;
        }
        std::fs::read_dir(&self.rules_dir)
            .map(|entries| {
                entries
                    .filter_map(|e| e.ok())
                    .filter(|e| {
                        e.path()
                            .extension()
                            .map(|ext| ext == "yar" || ext == "yara")
                            .unwrap_or(false)
                    })
                    .count()
            })
            .unwrap_or(0)
    }

    /// Download rules from a source
    #[cfg(feature = "feed-fetch")]
    pub fn download(&self, source: &YaraRuleSource) -> Result<YaraRulesDownloadResult, String> {
        // Create rules directory
        let source_dir = self.rules_dir.join(&source.name);
        std::fs::create_dir_all(&source_dir)
            .map_err(|e| format!("Failed to create rules directory: {}", e))?;

        tracing::info!(source = %source.name, url = %source.url, "Downloading YARA rules");

        // List of known rule files from Neo23x0 signature-base
        let rule_files = self.list_remote_rules(source)?;

        let mut downloaded = 0;
        let mut failed = 0;
        let mut total_bytes = 0;

        for file in &rule_files {
            let url = format!("{}/{}/{}", source.url, source.subdirectory, file);
            let dest = source_dir.join(file);

            // Skip if already downloaded
            if dest.exists() {
                downloaded += 1;
                continue;
            }

            match self.fetch_file(&url) {
                Ok(content) => {
                    // Validate it looks like a YARA rule
                    if content.contains("rule ") || content.contains("Rule ") {
                        std::fs::write(&dest, &content)
                            .map_err(|e| format!("Failed to write rule file: {}", e))?;
                        total_bytes += content.len();
                        downloaded += 1;
                        tracing::debug!(file = %file, "Downloaded YARA rule");
                    } else {
                        tracing::debug!(file = %file, "Skipping non-YARA file");
                        failed += 1;
                    }
                }
                Err(e) => {
                    tracing::warn!(file = %file, error = %e, "Failed to download rule");
                    failed += 1;
                }
            }
        }

        tracing::info!(
            source = %source.name,
            downloaded,
            failed,
            total_bytes,
            "YARA rules download complete"
        );

        Ok(YaraRulesDownloadResult {
            source: source.name.clone(),
            rules_downloaded: downloaded,
            rules_failed: failed,
            total_bytes,
            output_path: source_dir,
        })
    }

    /// Fetch a single file from a URL
    #[cfg(feature = "feed-fetch")]
    fn fetch_file(&self, url: &str) -> Result<String, String> {
        let client = ureq::builder()
            .timeout(std::time::Duration::from_secs(30))
            .build();

        let response = client
            .get(url)
            .call()
            .map_err(|e| format!("HTTP request failed: {}", e))?;

        let body = response
            .into_string()
            .map_err(|e| format!("Failed to read response: {}", e))?;

        Ok(body)
    }

    /// List YARA rule files from Neo23x0 signature-base
    /// Tries GitHub API first, falls back to curated list if API fails
    #[cfg(feature = "feed-fetch")]
    fn list_remote_rules(&self, source: &YaraRuleSource) -> Result<Vec<String>, String> {
        // Try GitHub API first
        match self.fetch_github_file_list(source) {
            Ok(files) => {
                tracing::info!(count = files.len(), "Fetched YARA rule list from GitHub API");
                return Ok(files);
            }
            Err(e) => {
                tracing::warn!(error = %e, "GitHub API fetch failed, using fallback list");
            }
        }

        // Fallback: curated list of the most useful rules
        Ok(Self::fallback_rule_list())
    }

    /// Fetch file list from GitHub Contents API
    #[cfg(feature = "feed-fetch")]
    fn fetch_github_file_list(&self, source: &YaraRuleSource) -> Result<Vec<String>, String> {
        // GitHub API URL for listing directory contents
        let api_url = format!(
            "https://api.github.com/repos{}/contents/{}",
            source.url
                .strip_prefix("https://raw.githubusercontent.com")
                .unwrap_or(&source.url),
            source.subdirectory
        );

        let client = ureq::builder()
            .timeout(std::time::Duration::from_secs(15))
            .build();

        let response = client
            .get(&api_url)
            .set("Accept", "application/vnd.github.v3+json")
            .set("User-Agent", "secure-scanner/0.1.0")
            .call()
            .map_err(|e| format!("GitHub API request failed: {}", e))?;

        let body = response
            .into_string()
            .map_err(|e| format!("Failed to read API response: {}", e))?;

        // Parse JSON array of file objects
        let items: Vec<serde_json::Value> =
            serde_json::from_str(&body).map_err(|e| format!("Failed to parse API response: {}", e))?;

        // Extract .yar and .yara filenames
        let files: Vec<String> = items
            .into_iter()
            .filter_map(|item| {
                let name = item.get("name")?.as_str()?;
                let file_type = item.get("type")?.as_str()?;
                if file_type == "file" && (name.ends_with(".yar") || name.ends_with(".yara")) {
                    Some(name.to_string())
                } else {
                    None
                }
            })
            .collect();

        if files.is_empty() {
            Err("No YARA rule files found in GitHub API response".into())
        } else {
            Ok(files)
        }
    }

    /// Fallback curated list of YARA rules (used when GitHub API is unavailable)
    #[cfg(feature = "feed-fetch")]
    fn fallback_rule_list() -> Vec<String> {
        vec![
            "gen_bazarloader.yar",
            "gen_cobaltstrike.yar",
            "gen_conti_leak.yar",
            "gen_darktrace.yar",
            "gen_emotet.yar",
            "gen_icedid.yar",
            "gen_lockbit.yar",
            "gen_mimikatz.yar",
            "gen_qakbot.yar",
            "gen_ransomware.yar",
            "gen_remcos.yar",
            "gen_revil.yar",
            "gen_trickbot.yar",
            "gen_apt_intrusions.yar",
            "gen_suspicious_strings.yar",
            "gen_webshells.yar",
            "gen_mal_aptnormal.yar",
            "gen_mal_backdoor.yar",
            "gen_mal_dropper.yar",
            "gen_mal_exploit.yar",
            "gen_mal_keylogger.yar",
            "gen_mal_loader.yar",
            "gen_mal_rat.yar",
            "gen_mal_stealer.yar",
            "gen_mal_wiper.yar",
            "threatfox.yar",
            "mal_thor_inverse_supplements.yar",
        ]
        .into_iter()
        .map(String::from)
        .collect()
    }

    /// Load all rules from the bundle as a single string (for YaraScanner)
    pub fn load_all_rules(&self) -> Result<String, String> {
        if !self.rules_dir.exists() {
            return Err("Rules directory does not exist. Download rules first.".into());
        }

        let mut all_rules = String::new();

        for entry in std::fs::read_dir(&self.rules_dir)
            .map_err(|e| format!("Failed to read rules directory: {}", e))?
        {
            let entry = entry.map_err(|e| format!("Failed to read entry: {}", e))?;
            let path = entry.path();

            if path.is_dir() {
                // Recurse into subdirectories
                all_rules.push_str(&self.load_rules_from_dir(&path)?);
            } else if path
                .extension()
                .map(|e| e == "yar" || e == "yara")
                .unwrap_or(false)
            {
                match std::fs::read_to_string(&path) {
                    Ok(content) => {
                        all_rules.push_str(&content);
                        all_rules.push_str("\n\n");
                    }
                    Err(e) => {
                        tracing::warn!(path = %path.display(), error = %e, "Failed to read rule file");
                    }
                }
            }
        }

        if all_rules.is_empty() {
            Err("No YARA rules found in bundle".into())
        } else {
            Ok(all_rules)
        }
    }

    /// Load rules from a directory recursively
    fn load_rules_from_dir(&self, dir: &Path) -> Result<String, String> {
        let mut all_rules = String::new();

        for entry in
            std::fs::read_dir(dir).map_err(|e| format!("Failed to read directory: {}", e))?
        {
            let entry = entry.map_err(|e| format!("Failed to read entry: {}", e))?;
            let path = entry.path();

            if path.is_dir() {
                all_rules.push_str(&self.load_rules_from_dir(&path)?);
            } else if path
                .extension()
                .map(|e| e == "yar" || e == "yara")
                .unwrap_or(false)
            {
                match std::fs::read_to_string(&path) {
                    Ok(content) => {
                        all_rules.push_str(&content);
                        all_rules.push_str("\n\n");
                    }
                    Err(e) => {
                        tracing::warn!(path = %path.display(), error = %e, "Failed to read rule file");
                    }
                }
            }
        }

        Ok(all_rules)
    }

    /// Initialize the bundle with built-in rules (no network required)
    pub fn init_builtin(&self) -> Result<usize, String> {
        let builtin = crate::yara_scanner::get_builtin_rules();
        let output = self.rules_dir.join("builtin_rules.yar");

        std::fs::create_dir_all(&self.rules_dir)
            .map_err(|e| format!("Failed to create rules directory: {}", e))?;

        std::fs::write(&output, builtin)
            .map_err(|e| format!("Failed to write builtin rules: {}", e))?;

        tracing::info!(path = %output.display(), "Initialized YARA rules with built-in rules");

        Ok(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rule_source_neo23x0() {
        let source = YaraRuleSource::neo23x0_signature_base();
        assert_eq!(source.name, "neo23x0-signature-base");
        assert!(source.url.contains("Neo23x0"));
        assert_eq!(source.subdirectory, "yara");
    }

    #[test]
    fn test_builtin_sources_not_empty() {
        let sources = YaraRuleSource::builtin_sources();
        assert!(!sources.is_empty());
    }

    #[test]
    fn test_bundle_init_builtin() {
        let temp_dir = std::env::temp_dir().join("yara_bundle_test_init");
        let _ = std::fs::remove_dir_all(&temp_dir);

        let bundle = YaraRulesBundle::new(temp_dir.clone());
        let result = bundle.init_builtin();
        assert!(result.is_ok());
        assert_eq!(result.unwrap(), 1);
        assert!(bundle.has_rules());
        assert_eq!(bundle.rule_count(), 1);

        let _ = std::fs::remove_dir_all(&temp_dir);
    }

    #[test]
    fn test_bundle_no_rules_dir() {
        let temp_dir = std::env::temp_dir().join("yara_bundle_test_no_dir");
        let _ = std::fs::remove_dir_all(&temp_dir);

        let bundle = YaraRulesBundle::new(temp_dir);
        assert!(!bundle.has_rules());
        assert_eq!(bundle.rule_count(), 0);
    }

    #[test]
    fn test_load_all_rules_empty() {
        let temp_dir = std::env::temp_dir().join("yara_bundle_test_empty");
        let _ = std::fs::remove_dir_all(&temp_dir);

        let bundle = YaraRulesBundle::new(temp_dir.clone());
        let result = bundle.load_all_rules();
        assert!(result.is_err());

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
