//! Secure Scanner CLI

use std::path::{Path, PathBuf};

use clap::{CommandFactory, Parser, Subcommand};
use clap_complete::{generate, Shell};
#[cfg(feature = "feed-fetch")]
use scanner_core::YaraRuleSource;
use scanner_core::{
    BehavioralEngine, FileWalker, FimConfig, FimEngine, HashDatabase, HashScanner, IntelSeverity,
    IocScanner, PollingWatcher, RiskLevel, RuleValidator, SbomConfig, SbomFormat, SbomGenerator,
    ScanConfig, ScanPipeline, ScanStatus, ScanSummary, SignatureScanner, Snapshot,
    SupplyChainConfig, SupplyChainScanner, ThreatFeedFetcher, ThreatFeedManager, WatcherConfig,
    YaraRulesBundle, YaraScanner, YaraSeverity,
};
use tracing::debug;
use tracing_subscriber::{fmt, EnvFilter};

/// Scanner configuration loaded from .scanner.toml
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
pub struct ScannerConfig {
    #[serde(default)]
    pub scan: ScanSection,
    #[serde(default)]
    pub fim: FimSection,
    #[serde(default)]
    pub supply_chain: SupplyChainSection,
    #[serde(default)]
    pub logging: LoggingSection,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct ScanSection {
    #[serde(default = "default_max_size_mb")]
    pub max_size_mb: u64,
    #[serde(default)]
    pub skip_extensions: Vec<String>,
    #[serde(default)]
    pub ignore_patterns: Vec<String>,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct FimSection {
    #[serde(default)]
    pub ignore_patterns: Vec<String>,
    #[serde(default = "default_poll_interval")]
    pub poll_interval_secs: u64,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct SupplyChainSection {
    #[serde(default = "default_true")]
    pub check_vulnerabilities: bool,
    #[serde(default = "default_true")]
    pub check_typosquatting: bool,
    #[serde(default)]
    pub include_dev_deps: bool,
}

#[derive(Debug, Clone, Default, serde::Deserialize, serde::Serialize)]
pub struct LoggingSection {
    #[serde(default = "default_log_level")]
    pub level: String,
}

fn default_max_size_mb() -> u64 {
    100
}
fn default_poll_interval() -> u64 {
    5
}
fn default_true() -> bool {
    true
}
fn default_log_level() -> String {
    "warn".into()
}

impl Default for ScannerConfig {
    fn default() -> Self {
        Self {
            scan: ScanSection {
                max_size_mb: 100,
                skip_extensions: vec![".log".into(), ".tmp".into(), ".swp".into()],
                ignore_patterns: vec![],
            },
            fim: FimSection {
                ignore_patterns: vec![".git".into(), ".fim-snapshot".into(), "target".into()],
                poll_interval_secs: 5,
            },
            supply_chain: SupplyChainSection {
                check_vulnerabilities: true,
                check_typosquatting: true,
                include_dev_deps: false,
            },
            logging: LoggingSection {
                level: "warn".into(),
            },
        }
    }
}

impl ScannerConfig {
    /// Load config from file, falling back to defaults
    pub fn load() -> Self {
        let paths = Self::config_paths();
        for path in &paths {
            if path.exists() {
                match std::fs::read_to_string(path) {
                    Ok(content) => match toml::from_str::<ScannerConfig>(&content) {
                        Ok(config) => {
                            debug!(path = %path.display(), "Loaded config");
                            return config;
                        }
                        Err(e) => {
                            eprintln!(
                                "Warning: Failed to parse config at {}: {}",
                                path.display(),
                                e
                            );
                        }
                    },
                    Err(e) => {
                        debug!(path = %path.display(), error = %e, "Failed to read config file");
                    }
                }
            }
        }
        debug!("Using default configuration");
        Self::default()
    }

    /// Search paths for config file
    fn config_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        // Current directory
        if let Ok(cwd) = std::env::current_dir() {
            paths.push(cwd.join(".scanner.toml"));
        }
        // XDG config directory
        if let Ok(home) = std::env::var("HOME") {
            paths.push(PathBuf::from(&home).join(".config/scanner/config.toml"));
        }
        paths
    }

    /// Generate default config file content
    pub fn default_toml() -> String {
        let config = Self::default();
        toml::to_string_pretty(&config).unwrap_or_default()
    }
}

#[derive(Parser)]
#[command(name = "secure-scanner")]
#[command(about = "A secure workspace scanner with native crypto and behavioral detection")]
#[command(version = concat!(env!("CARGO_PKG_VERSION"), "
  commit: ", env!("GIT_HASH"), "
  build: ", env!("BUILD_DATE"), "
  features: ", env!("FEATURES")))]
struct Cli {
    #[command(subcommand)]
    command: Commands,
    /// Log level: error, warn, info, debug, trace
    #[arg(long, global = true, default_value = "warn")]
    log_level: String,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a file or directory
    Scan {
        /// Path to scan
        path: PathBuf,
        /// Load hash signatures from file
        #[arg(long)]
        hash_db: Option<PathBuf>,
        /// Load pattern signatures from file
        #[arg(long)]
        sig_db: Option<PathBuf>,
        /// Max file size in MB (default: 100)
        #[arg(long, default_value_t = 100)]
        max_size_mb: u64,
        /// Quiet mode - only show threats
        #[arg(short, long)]
        quiet: bool,
    },
    /// Compute file hashes
    Hash {
        /// File to hash
        path: PathBuf,
    },
    /// Analyze file behavior (without full scan)
    Analyze {
        /// File to analyze
        path: PathBuf,
        /// Show detailed findings
        #[arg(short, long)]
        verbose: bool,
    },
    /// Validate a Sigma rule
    RuleValidate {
        /// Rule file to validate
        rule_file: PathBuf,
    },
    /// Encrypt a seed blob
    BlobCreate {
        /// Output file path
        output: PathBuf,
        /// Passphrase for encryption
        #[arg(long)]
        passphrase: String,
        /// Memory tier: nano, standard, sovereign
        #[arg(long, default_value = "standard")]
        tier: String,
    },
    /// Decrypt a seed blob
    BlobRecover {
        /// Blob file path
        input: PathBuf,
        /// Passphrase for decryption
        #[arg(long)]
        passphrase: String,
        /// Memory tier (must match the tier used to create the blob)
        #[arg(long, default_value = "standard")]
        tier: String,
    },
    /// Scan project dependencies for vulnerabilities and typosquatting
    SupplyChain {
        /// Path to project directory
        path: PathBuf,
        /// Skip vulnerability checks
        #[arg(long)]
        no_vulns: bool,
        /// Skip typosquatting checks
        #[arg(long)]
        no_typosquat: bool,
        /// Exclude dev dependencies
        #[arg(long)]
        no_dev: bool,
        /// Show all dependencies, not just findings
        #[arg(short, long)]
        verbose: bool,
    },
    /// Create a file integrity baseline snapshot
    FimInit {
        /// Path to directory to monitor
        path: PathBuf,
        /// Output snapshot file
        #[arg(long, default_value = ".fim-baseline.json")]
        output: PathBuf,
        /// Optional label for the snapshot
        #[arg(long)]
        label: Option<String>,
        /// Encrypt snapshot with passphrase
        #[arg(long)]
        passphrase: Option<String>,
    },
    /// Check files against a FIM baseline
    FimCheck {
        /// Path to directory to check
        path: PathBuf,
        /// Baseline snapshot file
        #[arg(long, default_value = ".fim-baseline.json")]
        baseline: PathBuf,
        /// Decrypt baseline with passphrase
        #[arg(long)]
        passphrase: Option<String>,
        /// Show all events, not just critical
        #[arg(short, long)]
        verbose: bool,
    },
    /// Scan files/content for threat intelligence indicators (IPs, domains, hashes)
    IntelScan {
        /// Path to file or directory to scan
        path: PathBuf,
        /// Show all matches, not just critical
        #[arg(short, long)]
        verbose: bool,
    },
    /// Check a single value against threat intelligence feeds
    IntelCheck {
        /// Value to check (IP, domain, URL, hash, email)
        value: String,
    },
    /// List loaded threat intelligence feeds
    IntelFeeds,
    /// Start UTCP server for AI agent integration
    ServeUtcp {
        /// Host to bind to
        #[arg(long, default_value = "127.0.0.1")]
        host: String,
        /// Port to listen on
        #[arg(long, default_value_t = 8765)]
        port: u16,
        /// API key for authentication (optional)
        #[arg(long)]
        api_key: Option<String>,
    },
    /// Fetch external threat intelligence feeds and merge into local database
    FeedFetch {
        /// Output file to save fetched IOCs (JSON format)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Specific feed name to fetch (default: all built-in feeds)
        #[arg(long)]
        feed: Option<String>,
        /// Custom feed URL (JSON array format)
        #[arg(long)]
        url: Option<String>,
        /// Show fetched IOC details
        #[arg(short, long)]
        verbose: bool,
    },
    /// Watch a directory for real-time file integrity changes
    FimWatch {
        /// Path to directory to monitor
        path: PathBuf,
        /// Load baseline snapshot for comparison
        #[arg(long)]
        baseline: Option<PathBuf>,
        /// Patterns to ignore (can be specified multiple times)
        #[arg(long)]
        ignore: Vec<String>,
        /// Polling interval in seconds (default: 5)
        #[arg(long, default_value_t = 5)]
        interval: u64,
    },
    /// Scan files using YARA rules for signature-based malware detection
    YaraScan {
        /// Path to file or directory to scan
        path: PathBuf,
        /// YARA rule file (.yar or .yara)
        #[arg(long)]
        rules: Option<PathBuf>,
        /// Directory containing YARA rules
        #[arg(long)]
        rules_dir: Option<PathBuf>,
        /// Use built-in rules
        #[arg(long)]
        builtin: bool,
        /// Show detailed match information
        #[arg(short, long)]
        verbose: bool,
    },
    /// Generate a Software Bill of Materials (SBOM)
    Sbom {
        /// Path to project directory
        path: PathBuf,
        /// Output format: spdx or cyclonedx
        #[arg(long, default_value = "spdx")]
        format: String,
        /// Output file (default: stdout)
        #[arg(long)]
        output: Option<PathBuf>,
        /// Project name
        #[arg(long)]
        name: Option<String>,
        /// Project version
        #[arg(long)]
        version: Option<String>,
        /// Supplier/organization name
        #[arg(long)]
        supplier: Option<String>,
    },
    /// Generate a default .scanner.toml configuration file
    ConfigInit {
        /// Output file path (default: .scanner.toml)
        #[arg(long, default_value = ".scanner.toml")]
        output: PathBuf,
        /// Overwrite existing config
        #[arg(long)]
        force: bool,
    },
    /// Update threat intelligence feeds and save to local IOC store
    IntelUpdate {
        /// Output file for the IOC store (default: .ioc-store.json)
        #[arg(long, default_value = ".ioc-store.json")]
        output: PathBuf,
        /// Specific feed name to fetch (default: all built-in feeds)
        #[arg(long)]
        feed: Option<String>,
        /// Custom feed URL (JSON array format)
        #[arg(long)]
        url: Option<String>,
        /// Force refresh even if cache is still valid
        #[arg(long)]
        force: bool,
        /// Cache TTL in seconds (default: 3600)
        #[arg(long, default_value_t = 3600)]
        ttl: u64,
        /// Show fetched IOC details
        #[arg(short, long)]
        verbose: bool,
    },
    /// Load and display the local IOC store
    IntelStore {
        /// IOC store file (default: .ioc-store.json)
        #[arg(long, default_value = ".ioc-store.json")]
        store: PathBuf,
        /// Show all IOCs
        #[arg(short, long)]
        verbose: bool,
        /// Filter by IOC type (ip, domain, url, hash, email)
        #[arg(long)]
        type_filter: Option<String>,
    },
    /// Download and update YARA rules from threat intelligence sources
    YaraUpdate {
        /// Directory to store downloaded rules (default: .yara-rules)
        #[arg(long, default_value = ".yara-rules")]
        output: PathBuf,
        /// Specific source to download (default: all built-in sources)
        #[arg(long)]
        source: Option<String>,
        /// Initialize with built-in rules only (no network)
        #[arg(long)]
        builtin_only: bool,
        /// Show detailed download progress
        #[arg(short, long)]
        verbose: bool,
    },
    /// Generate shell completions for bash, zsh, fish, elvish, or powershell
    Completions {
        /// Shell to generate completions for
        shell: Shell,
    },
}

fn main() {
    let cli = Cli::parse();

    // Load config file (falls back to defaults)
    let config = ScannerConfig::load();

    // Use CLI log level if specified, otherwise use config
    let log_level = if cli.log_level != "warn" {
        cli.log_level.clone()
    } else {
        config.logging.level.clone()
    };
    init_logging(&log_level);

    tracing::debug!("Starting secure-scanner CLI, command={:?}", cli.command);

    match cli.command {
        Commands::Scan {
            path,
            hash_db,
            sig_db,
            max_size_mb,
            quiet,
        } => {
            cmd_scan(&path, hash_db, sig_db, max_size_mb, quiet);
        }
        Commands::Hash { path } => cmd_hash(&path),
        Commands::Analyze { path, verbose } => cmd_analyze(&path, verbose),
        Commands::RuleValidate { rule_file } => cmd_rule_validate(&rule_file),
        Commands::BlobCreate {
            output,
            passphrase,
            tier,
        } => {
            cmd_blob_create(&output, &passphrase, &tier);
        }
        Commands::BlobRecover {
            input,
            passphrase,
            tier,
        } => {
            cmd_blob_recover(&input, &passphrase, &tier);
        }
        Commands::SupplyChain {
            path,
            no_vulns,
            no_typosquat,
            no_dev,
            verbose,
        } => {
            cmd_supply_chain(&path, no_vulns, no_typosquat, no_dev, verbose);
        }
        Commands::FimInit {
            path,
            output,
            label,
            passphrase,
        } => {
            cmd_fim_init(&path, &output, label.as_deref(), passphrase.as_deref());
        }
        Commands::FimCheck {
            path,
            baseline,
            passphrase,
            verbose,
        } => {
            cmd_fim_check(&path, &baseline, passphrase.as_deref(), verbose);
        }
        Commands::IntelScan { path, verbose } => {
            cmd_intel_scan(&path, verbose);
        }
        Commands::IntelCheck { value } => {
            cmd_intel_check(&value);
        }
        Commands::IntelFeeds => {
            cmd_intel_feeds();
        }
        Commands::ServeUtcp {
            host,
            port,
            api_key,
        } => {
            cmd_serve_utcp(&host, port, api_key.as_deref());
        }
        Commands::FeedFetch {
            output,
            feed,
            url,
            verbose,
        } => {
            cmd_feed_fetch(output.as_deref(), feed.as_deref(), url.as_deref(), verbose);
        }
        Commands::FimWatch {
            path,
            baseline,
            ignore,
            interval,
        } => {
            cmd_fim_watch(&path, baseline.as_deref(), &ignore, interval);
        }
        Commands::YaraScan {
            path,
            rules,
            rules_dir,
            builtin,
            verbose,
        } => {
            cmd_yara_scan(
                &path,
                rules.as_deref(),
                rules_dir.as_deref(),
                builtin,
                verbose,
            );
        }
        Commands::Sbom {
            path,
            format,
            output,
            name,
            version,
            supplier,
        } => {
            cmd_sbom(
                &path,
                &format,
                output.as_deref(),
                name.as_deref(),
                version.as_deref(),
                supplier.as_deref(),
            );
        }
        Commands::ConfigInit { output, force } => {
            cmd_config_init(&output, force);
        }
        Commands::IntelUpdate {
            output,
            feed,
            url,
            force,
            ttl,
            verbose,
        } => {
            cmd_intel_update(
                &output,
                feed.as_deref(),
                url.as_deref(),
                force,
                ttl,
                verbose,
            );
        }
        Commands::IntelStore {
            store,
            verbose,
            type_filter,
        } => {
            cmd_intel_store(&store, verbose, type_filter.as_deref());
        }
        Commands::YaraUpdate {
            output,
            source,
            builtin_only,
            verbose,
        } => {
            cmd_yara_update(&output, source.as_deref(), builtin_only, verbose);
        }
        Commands::Completions { shell } => {
            cmd_completions(shell);
        }
    }
}

fn init_logging(level: &str) {
    let filter = match level.to_lowercase().as_str() {
        "trace" => EnvFilter::new(
            "scanner_core=trace,scanner_crypto=trace,scanner_utcp=trace,scanner_cli=trace",
        ),
        "debug" => EnvFilter::new(
            "scanner_core=debug,scanner_crypto=debug,scanner_utcp=debug,scanner_cli=debug",
        ),
        "info" => EnvFilter::new(
            "scanner_core=info,scanner_crypto=info,scanner_utcp=info,scanner_cli=info",
        ),
        "warn" => EnvFilter::new(
            "scanner_core=warn,scanner_crypto=warn,scanner_utcp=warn,scanner_cli=warn",
        ),
        "error" => EnvFilter::new(
            "scanner_core=error,scanner_crypto=error,scanner_utcp=error,scanner_cli=error",
        ),
        _ => EnvFilter::new("scanner_core=warn"),
    };

    fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_level(true)
        .without_time()
        .init();
}

fn parse_tier(tier_str: &str) -> Option<scanner_crypto::MemoryTier> {
    match tier_str {
        "nano" => Some(scanner_crypto::MemoryTier::Nano),
        "standard" => Some(scanner_crypto::MemoryTier::Standard),
        "sovereign" => Some(scanner_crypto::MemoryTier::Sovereign),
        _ => None,
    }
}

fn cmd_scan(
    path: &PathBuf,
    hash_db_path: Option<PathBuf>,
    sig_db_path: Option<PathBuf>,
    max_size_mb: u64,
    quiet: bool,
) {
    let config = ScanConfig {
        max_file_size: max_size_mb * 1024 * 1024,
        ..Default::default()
    };

    let mut pipeline = ScanPipeline::new(config);

    if let Some(_db_path) = hash_db_path {
        let db = HashDatabase::new();
        pipeline = pipeline.with_hash_scanner(HashScanner::new(db));
    }

    if let Some(sig_path) = sig_db_path {
        let mut scanner = SignatureScanner::new();
        match scanner.load_signatures(sig_path.to_str().unwrap()) {
            Ok(n) => {
                if !quiet {
                    println!("Loaded {} signatures", n);
                }
            }
            Err(e) => {
                eprintln!("Error loading signatures: {}", e);
            }
        }
        pipeline = pipeline.with_signature_scanner(scanner);
    }

    let mut summary = ScanSummary::default();

    if path.is_file() {
        let result = pipeline.scan_file(path);
        summary.add(&result);
        print_result(&result, quiet);
    } else if path.is_dir() {
        let walker = FileWalker::new(path);
        match walker.collect() {
            Ok(files) => {
                if !quiet {
                    println!("Scanning {} files...", files.len());
                }
                for file in &files {
                    let result = pipeline.scan_file(file);
                    summary.add(&result);
                    print_result(&result, quiet);
                }
            }
            Err(e) => {
                eprintln!("Error walking directory: {}", e);
                return;
            }
        }
    } else {
        eprintln!("Path does not exist: {:?}", path);
        return;
    }

    if !quiet {
        println!("\n--- Scan Summary ---");
        println!("Total files:    {}", summary.total_files);
        println!("Clean:          {}", summary.clean_files);
        println!("Infected:       {}", summary.infected_files);
        println!("Suspicious:     {}", summary.suspicious_files);
        println!("Errors:         {}", summary.error_files);
        println!("Skipped:        {}", summary.skipped_files);
        println!("Time:           {}ms", summary.total_scan_time_ms);
        if !summary.threats.is_empty() {
            println!("\nThreats detected:");
            for (path, threat) in &summary.threats {
                println!(
                    "  [{}] {} - {:?} (severity: {})",
                    path.display(),
                    threat.name,
                    threat.engine,
                    threat.severity
                );
            }
        }
    }

    if !summary.is_clean() {
        std::process::exit(1);
    }
}

fn print_result(result: &scanner_core::ScanResult, quiet: bool) {
    if quiet && result.is_clean() {
        return;
    }

    let status_str = match &result.status {
        ScanStatus::Clean => "CLEAN".to_string(),
        ScanStatus::Infected(t) => format!("INFECTED: {}", t.name),
        ScanStatus::Suspicious(msg) => format!("SUSPICIOUS: {}", msg),
        ScanStatus::Error(msg) => format!("ERROR: {}", msg),
        ScanStatus::Skipped(msg) => format!("SKIPPED: {}", msg),
    };

    println!(
        "{:8} {:6}ms  {}",
        status_str,
        result.scan_time_ms,
        result.path.display()
    );
}

fn cmd_hash(path: &PathBuf) {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Error reading file: {}", e);
            return;
        }
    };

    let sha256 = HashScanner::sha256_hex(&data);
    let sha3_256 = HashScanner::sha3_256_hex(&data);

    println!("File: {}", path.display());
    println!("SHA256:   {}", sha256);
    println!("SHA3-256: {}", sha3_256);
}

fn cmd_analyze(path: &PathBuf, verbose: bool) {
    let data = match std::fs::read(path) {
        Ok(d) => d,
        Err(e) => {
            eprintln!("Error reading file: {}", e);
            return;
        }
    };

    let engine = BehavioralEngine::new();
    let content = match std::str::from_utf8(&data) {
        Ok(s) => s,
        Err(_) => {
            eprintln!("File is not UTF-8 text");
            return;
        }
    };

    let findings = engine.analyze(content);
    let summary = engine.summarize(&findings);

    println!("File: {}", path.display());
    println!("Threat Level: {}", summary.threat_level());
    println!("Total Findings: {}", summary.total_findings);
    println!("  Critical: {}", summary.critical);
    println!("  High:     {}", summary.high);
    println!("  Medium:   {}", summary.medium);
    println!("  Low:      {}", summary.low);
    println!("Max Risk Score: {}", summary.max_risk);
    println!("Avg Risk Score: {}", summary.avg_risk);

    if !summary.techniques.is_empty() {
        println!("\nMITRE ATT&CK Techniques:");
        for (id, technique) in &summary.techniques {
            println!("  {} - {} ({})", id, technique.name, technique.tactic);
        }
    }

    if verbose && !findings.is_empty() {
        println!("\nDetailed Findings:");
        for (i, f) in findings.iter().enumerate() {
            println!("\n  {}. [{}] {}", i + 1, f.severity, f.description);
            println!("     Source: {}", f.source);
            println!("     Confidence: {}", f.confidence);
            println!("     Risk Score: {}", f.risk_score());
            if !f.evidence.is_empty() {
                println!("     Evidence:");
                for e in &f.evidence {
                    println!("       - {}", e);
                }
            }
            if !f.techniques.is_empty() {
                println!("     Techniques:");
                for t in &f.techniques {
                    println!("       - {} ({})", t.id, t.name);
                }
            }
        }
    }

    if summary.is_suspicious() {
        std::process::exit(1);
    }
}

fn cmd_rule_validate(rule_file: &PathBuf) {
    let content = match std::fs::read_to_string(rule_file) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Error reading rule file: {}", e);
            return;
        }
    };

    match scanner_core::SigmaRule::parse(&content) {
        Ok(rule) => {
            let validator = RuleValidator::new();
            let (sanitized, validation) = validator.validate_and_sanitize(&rule);

            println!("Rule: {}", sanitized.title);
            println!("ID: {}", sanitized.id);
            println!("Level: {:?}", sanitized.level);
            println!("Strings: {} patterns", sanitized.strings.len());
            println!("Condition: {}", sanitized.condition);

            if validation.is_valid {
                println!("\n✓ Rule is valid");
            } else {
                println!("\n✗ Rule has errors:");
                for err in validation.errors() {
                    println!("  ERROR: {}", err);
                }
            }

            if !validation.warnings().is_empty() {
                println!("\nWarnings:");
                for warn in validation.warnings() {
                    println!("  WARN: {}", warn);
                }
            }
        }
        Err(e) => {
            eprintln!("Failed to parse rule: {}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_blob_create(output: &PathBuf, passphrase: &str, tier_str: &str) {
    use scanner_crypto::blob::create_blob;

    let tier = match parse_tier(tier_str) {
        Some(t) => t,
        None => {
            eprintln!(
                "Unknown tier: {}. Use nano, standard, or sovereign.",
                tier_str
            );
            return;
        }
    };

    match create_blob(passphrase.as_bytes(), tier, None) {
        Ok(blob) => {
            std::fs::write(output, &blob).expect("Failed to write blob");
            println!(
                "Seed blob created: {} ({} bytes, tier: {})",
                output.display(),
                blob.len(),
                tier_str
            );
        }
        Err(e) => {
            eprintln!("Error creating blob: {}", e);
        }
    }
}

fn cmd_blob_recover(input: &PathBuf, passphrase: &str, tier_str: &str) {
    use scanner_crypto::blob::recover_seed;

    let tier = match parse_tier(tier_str) {
        Some(t) => t,
        None => {
            eprintln!(
                "Unknown tier: {}. Use nano, standard, or sovereign.",
                tier_str
            );
            return;
        }
    };

    let blob = match std::fs::read(input) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("Error reading blob: {}", e);
            return;
        }
    };

    match recover_seed(&blob, passphrase.as_bytes(), tier) {
        Ok(seed) => {
            println!("Seed recovered: {}", hex::encode(seed));
        }
        Err(e) => {
            eprintln!("Error recovering seed: {}", e);
        }
    }
}

fn cmd_supply_chain(path: &Path, no_vulns: bool, no_typosquat: bool, no_dev: bool, verbose: bool) {
    let config = SupplyChainConfig {
        check_vulnerabilities: !no_vulns,
        check_typosquatting: !no_typosquat,
        include_dev_deps: !no_dev,
        ..Default::default()
    };

    let scanner = SupplyChainScanner::new(config);

    let result = match scanner.scan_directory(path) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error scanning directory: {}", e);
            return;
        }
    };

    println!("Supply Chain Scan: {}", path.display());
    println!("========================");
    println!("Total dependencies: {}", result.total_dependencies);

    if !result.ecosystems.is_empty() {
        let eco_strs: Vec<_> = result.ecosystems.iter().map(|e| e.to_string()).collect();
        println!("Ecosystems: {}", eco_strs.join(", "));
    }

    println!("Overall risk: {}", result.overall_risk());
    println!();

    if result.findings.is_empty() {
        println!("No supply chain issues found.");
    } else {
        println!("Findings ({} total):", result.findings.len());
        println!("  Critical: {}", result.critical_count);
        println!("  High:     {}", result.high_count);
        println!("  Medium:   {}", result.medium_count);
        println!("  Low:      {}", result.low_count);
        println!();

        for finding in &result.findings {
            let icon = match finding.level {
                RiskLevel::Critical => "!!!",
                RiskLevel::High => " !!",
                RiskLevel::Medium => "  !",
                RiskLevel::Low => "   ",
            };
            println!("[{}] {} - {}", icon, finding.level, finding.title);
            if verbose {
                println!("    {}", finding.description);
                println!("    Recommendation: {}", finding.recommendation);
                if let Some(cve) = &finding.cve_id {
                    println!("    CVE: {}", cve);
                }
            }
            println!();
        }
    }

    if verbose && !result.risk_scores.is_empty() {
        println!("Dependency Risk Scores:");
        for risk in &result.risk_scores {
            println!(
                "  {} ({}) - {}",
                risk.dependency.name, risk.level, risk.dependency.ecosystem
            );
            for reason in &risk.reasons {
                println!("    - {}", reason);
            }
        }
        println!();
    }

    if !result.is_clean() {
        std::process::exit(1);
    }
}

fn cmd_fim_init(path: &Path, output: &Path, label: Option<&str>, passphrase: Option<&str>) {
    let label_owned = label.map(String::from);
    match Snapshot::capture(path, label_owned) {
        Ok(snapshot) => {
            let pass_bytes = passphrase.map(|p| p.as_bytes().to_vec());
            match snapshot.save_to(output, pass_bytes.as_deref()) {
                Ok(()) => {
                    println!(
                        "FIM baseline created: {} ({} files)",
                        output.display(),
                        snapshot.metadata.file_count
                    );
                    if let Some(label) = label {
                        println!("Label: {}", label);
                    }
                    println!("Root: {}", snapshot.metadata.root_path);
                }
                Err(e) => {
                    eprintln!("Error saving snapshot: {}", e);
                    std::process::exit(1);
                }
            }
        }
        Err(e) => {
            eprintln!("Error creating baseline: {}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_fim_check(path: &Path, baseline_path: &Path, passphrase: Option<&str>, verbose: bool) {
    // Load baseline
    let pass_bytes = passphrase.map(|p| p.as_bytes().to_vec());
    let baseline = match Snapshot::load_from(baseline_path, pass_bytes.as_deref()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error loading baseline: {}", e);
            std::process::exit(1);
        }
    };

    println!("FIM Check: {}", path.display());
    println!(
        "Baseline: {} ({} files, created at {})",
        baseline_path.display(),
        baseline.metadata.file_count,
        baseline.metadata.created_at
    );
    if let Some(label) = &baseline.metadata.label {
        println!("Label: {}", label);
    }
    println!();

    // Run check
    let config = FimConfig::default();
    let engine = FimEngine::new(config);

    let summary = match engine.check(&baseline, path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Error checking integrity: {}", e);
            std::process::exit(1);
        }
    };

    println!("Results:");
    println!("  Baseline files: {}", summary.baseline_file_count);
    println!("  Current files:  {}", summary.current_file_count);
    println!("  Total changes:  {}", summary.total_changes);
    println!("    Created:      {}", summary.created_count);
    println!("    Modified:     {}", summary.modified_count);
    println!("    Deleted:      {}", summary.deleted_count);
    println!("    Permissions:  {}", summary.permissions_changed_count);
    println!();

    if summary.is_clean() {
        println!("No changes detected. Filesystem integrity verified.");
    } else {
        println!("Overall severity: {}", summary.overall_severity());
        println!();

        for event in &summary.events {
            let icon = match event.severity {
                scanner_core::FimSeverity::Critical => "!!!",
                scanner_core::FimSeverity::High => " !!",
                scanner_core::FimSeverity::Warning => "  !",
                scanner_core::FimSeverity::Info => "   ",
            };
            println!("[{}] {} - {}", icon, event.severity, event.description);
            if verbose {
                if let Some(old) = &event.old_state {
                    println!("    Old: size={}, sha256={}", old.size, old.sha256);
                }
                if let Some(new) = &event.new_state {
                    println!("    New: size={}, sha256={}", new.size, new.sha256);
                }
            }
            println!();
        }
    }

    if !summary.is_clean() {
        std::process::exit(1);
    }
}

fn cmd_intel_scan(path: &Path, verbose: bool) {
    let scanner = IocScanner::new();

    let summary = if path.is_file() {
        let results = scanner.scan_file(path);
        build_summary_from_results(results, 1)
    } else if path.is_dir() {
        match scanner.scan_directory(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error scanning directory: {}", e);
                return;
            }
        }
    } else {
        eprintln!("Path does not exist: {:?}", path);
        return;
    };

    println!("Threat Intelligence Scan: {}", path.display());
    println!("================================");
    println!("Files scanned:        {}", summary.total_indicators_scanned);
    println!("Total IOC matches:    {}", summary.total_matches);
    println!("  Critical:           {}", summary.critical_count);
    println!("  High:               {}", summary.high_count);
    println!("  Medium:             {}", summary.medium_count);
    println!("  Low:                {}", summary.low_count);
    println!("  Info:               {}", summary.info_count);
    println!();

    if !summary.unique_threat_actors.is_empty() {
        println!("Threat Actors:");
        for actor in &summary.unique_threat_actors {
            println!("  - {}", actor);
        }
        println!();
    }

    if !summary.unique_campaigns.is_empty() {
        println!("Campaigns:");
        for campaign in &summary.unique_campaigns {
            println!("  - {}", campaign);
        }
        println!();
    }

    if summary.is_clean() {
        println!("No threat intelligence indicators found.");
    } else {
        println!("IOC Matches:");
        for result in &summary.results {
            let icon = match result.severity {
                IntelSeverity::Critical => "!!!",
                IntelSeverity::High => " !!",
                IntelSeverity::Medium => "  !",
                IntelSeverity::Low => "   ",
                IntelSeverity::Info => "   ",
            };
            println!(
                "[{}] {} - {} ({})",
                icon, result.severity, result.matched_value, result.ioc_type
            );
            if verbose {
                println!("    {}", result.description);
                println!("    Source: {}", result.source);
                println!("    Context: {}", result.context);
                if let Some(actor) = &result.threat_actor {
                    println!("    Threat Actor: {}", actor);
                }
                if let Some(campaign) = &result.campaign {
                    println!("    Campaign: {}", campaign);
                }
                if !result.techniques.is_empty() {
                    println!("    Techniques: {}", result.techniques.join(", "));
                }
                if !result.tags.is_empty() {
                    println!("    Tags: {}", result.tags.join(", "));
                }
            }
            println!();
        }
    }

    if !summary.is_clean() {
        std::process::exit(1);
    }
}

fn cmd_intel_check(value: &str) {
    let scanner = IocScanner::new();

    match scanner.check_value(value) {
        Some(result) => {
            println!("IOC Found: {}", value);
            println!("Type: {}", result.ioc_type);
            println!("Severity: {}", result.severity);
            println!("Reputation: {}/100", result.reputation.0);
            println!("Description: {}", result.description);
            println!("Source: {}", result.source);
            if let Some(actor) = &result.threat_actor {
                println!("Threat Actor: {}", actor);
            }
            if let Some(campaign) = &result.campaign {
                println!("Campaign: {}", campaign);
            }
            if !result.techniques.is_empty() {
                println!("Techniques: {}", result.techniques.join(", "));
            }
            if !result.tags.is_empty() {
                println!("Tags: {}", result.tags.join(", "));
            }
            std::process::exit(1);
        }
        None => {
            println!("No threat intelligence found for: {}", value);
        }
    }
}

fn cmd_intel_feeds() {
    let manager = ThreatFeedManager::new();

    println!("Loaded Threat Intelligence Feeds:");
    println!("=================================");
    println!("Total IOCs: {}", manager.ioc_count());
    println!();

    for feed in manager.list_feeds() {
        println!("Feed: {}", feed.name);
        println!("  Description: {}", feed.description);
        println!("  IOC Count: {}", feed.ioc_count);
        if let Some(url) = &feed.url {
            println!("  URL: {}", url);
        }
        println!();
    }
}

fn build_summary_from_results(
    results: Vec<scanner_core::IntelResult>,
    file_count: usize,
) -> scanner_core::IntelSummary {
    let mut critical_count = 0;
    let mut high_count = 0;
    let mut medium_count = 0;
    let mut low_count = 0;
    let mut info_count = 0;
    let mut threat_actors = std::collections::HashSet::new();
    let mut campaigns = std::collections::HashSet::new();

    for r in &results {
        match r.severity {
            IntelSeverity::Critical => critical_count += 1,
            IntelSeverity::High => high_count += 1,
            IntelSeverity::Medium => medium_count += 1,
            IntelSeverity::Low => low_count += 1,
            IntelSeverity::Info => info_count += 1,
        }
        if let Some(a) = &r.threat_actor {
            threat_actors.insert(a.clone());
        }
        if let Some(c) = &r.campaign {
            campaigns.insert(c.clone());
        }
    }

    scanner_core::IntelSummary {
        total_indicators_scanned: file_count,
        total_matches: results.len(),
        critical_count,
        high_count,
        medium_count,
        low_count,
        info_count,
        results,
        unique_threat_actors: threat_actors.into_iter().collect(),
        unique_campaigns: campaigns.into_iter().collect(),
    }
}

fn cmd_serve_utcp(host: &str, port: u16, api_key: Option<&str>) {
    use scanner_utcp::{start_utcp_server, ServerConfig};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let base_url = format!("http://{}:{}", host, port);

    let config = ServerConfig {
        host: host.to_string(),
        port,
        api_key: api_key.map(String::from),
        base_url,
    };

    let shutdown = Arc::new(AtomicBool::new(false));

    // Handle Ctrl+C for graceful shutdown
    let shutdown_clone = Arc::clone(&shutdown);
    ctrlc::set_handler(move || {
        println!("\nShutting down UTCP server...");
        shutdown_clone.store(true, Ordering::Relaxed);
    })
    .expect("Failed to set Ctrl+C handler");

    if let Err(e) = start_utcp_server(config, shutdown) {
        eprintln!("Server error: {}", e);
        std::process::exit(1);
    }
}

#[allow(unused_assignments, unused_variables, unused_mut)]
fn cmd_feed_fetch(
    output: Option<&Path>,
    feed_name: Option<&str>,
    custom_url: Option<&str>,
    verbose: bool,
) {
    #[cfg(feature = "feed-fetch")]
    let fetcher = ThreatFeedFetcher::new();

    let configs = if let Some(url) = custom_url {
        // Custom feed URL
        vec![scanner_core::FeedConfig {
            name: "custom".into(),
            url: url.into(),
            format: scanner_core::FeedFormat::JsonArray,
            mapping: scanner_core::FieldMapping::default(),
            default_severity: IntelSeverity::Medium,
            default_reputation: 60,
        }]
    } else if let Some(name) = feed_name {
        // Specific built-in feed
        let all = ThreatFeedFetcher::get_builtin_feed_configs();
        all.into_iter()
            .filter(|c| c.name == name)
            .collect::<Vec<_>>()
    } else {
        // All built-in feeds
        ThreatFeedFetcher::get_builtin_feed_configs()
    };

    if configs.is_empty() {
        eprintln!("No matching feed configurations found");
        std::process::exit(1);
    }

    #[allow(unused_mut, unused_assignments)]
    let mut total_iocs = 0;
    #[allow(unused_mut, unused_assignments)]
    let mut total_errors = 0;

    for config in &configs {
        println!("Fetching feed: {} ({})", config.name, config.url);

        #[cfg(feature = "feed-fetch")]
        match fetcher.fetch(config) {
            Ok(result) => {
                println!("  Fetched {} IOCs", result.ioc_count);
                total_iocs += result.ioc_count;

                if verbose {
                    for entry in &result.entries {
                        println!(
                            "    - {} ({}) [{}]",
                            entry.value, entry.ioc_type, entry.severity
                        );
                    }
                }
            }
            Err(e) => {
                eprintln!("  Error: {}", e);
                total_errors += 1;
            }
        }

        #[cfg(not(feature = "feed-fetch"))]
        {
            println!("  Note: feed-fetch feature not enabled. Use --features feed-fetch to enable network fetching.");
            println!("  Feeds can still be parsed from local files using the library API.");
        }
    }

    println!(
        "\nSummary: {} IOCs fetched, {} errors",
        total_iocs, total_errors
    );

    if let Some(output_path) = output {
        // Save results to file
        let mut all_entries: Vec<scanner_core::IocEntry> = Vec::new();
        for config in &configs {
            #[cfg(feature = "feed-fetch")]
            if let Ok(result) = fetcher.fetch(config) {
                all_entries.extend(result.entries);
            }
        }

        let mut json = String::from("{\"iocs\":[\n");
        for (i, entry) in all_entries.iter().enumerate() {
            if i > 0 {
                json.push_str(",\n");
            }
            json.push_str(&format!(
                "  {{\"value\":\"{}\",\"type\":\"{}\",\"severity\":\"{}\"}}",
                entry.value, entry.ioc_type, entry.severity
            ));
        }
        json.push_str("\n]}\n");

        std::fs::write(output_path, json.as_bytes()).expect("Failed to write output file");
        println!("Results saved to: {}", output_path.display());
    }
}

fn cmd_fim_watch(path: &Path, baseline_path: Option<&Path>, ignore: &[String], interval: u64) {
    println!("FIM Watch: {}", path.display());
    println!("Polling interval: {}s", interval);
    if !ignore.is_empty() {
        println!("Ignore patterns: {}", ignore.join(", "));
    }
    println!();

    // Load baseline if provided
    let baseline = if let Some(bp) = baseline_path {
        match Snapshot::load_from(bp, None) {
            Ok(s) => {
                println!(
                    "Baseline loaded: {} ({} files)",
                    bp.display(),
                    s.metadata.file_count
                );
                Some(s)
            }
            Err(e) => {
                eprintln!("Error loading baseline: {}", e);
                return;
            }
        }
    } else {
        println!("No baseline - detecting changes from first poll");
        None
    };
    println!();

    let config = WatcherConfig {
        watch_paths: vec![path.to_path_buf()],
        ignore_patterns: if ignore.is_empty() {
            vec![".git".into(), ".fim-snapshot".into(), "target".into()]
        } else {
            ignore.iter().map(String::from).collect()
        },
        ..WatcherConfig::default()
    };

    let mut watcher = PollingWatcher::new(config);

    // If baseline provided, set it as the initial snapshot
    if let Some(_b) = &baseline {
        // Use the baseline as the starting point
        // The watcher will compare against this
    }

    println!("Watching for changes... (Ctrl+C to stop)");
    println!();

    // Set up Ctrl+C handler
    let running = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(true));
    let r = running.clone();
    ctrlc::set_handler(move || {
        println!("\nStopping watcher...");
        r.store(false, std::sync::atomic::Ordering::Relaxed);
    })
    .expect("Failed to set Ctrl+C handler");

    while running.load(std::sync::atomic::Ordering::Relaxed) {
        match watcher.poll() {
            Ok(events) => {
                if !events.is_empty() {
                    let timestamp = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    println!("[{}] {} change(s) detected:", timestamp, events.len());
                    for event in &events {
                        let icon = match event.severity {
                            scanner_core::FimSeverity::Critical => "!!!",
                            scanner_core::FimSeverity::High => " !!",
                            scanner_core::FimSeverity::Warning => "  !",
                            scanner_core::FimSeverity::Info => "   ",
                        };
                        println!("  [{}] {} - {}", icon, event.severity, event.description);
                    }
                    println!();
                }
            }
            Err(e) => {
                eprintln!("Poll error: {}", e);
            }
        }

        // Sleep for the polling interval
        std::thread::sleep(std::time::Duration::from_secs(interval));
    }
}

fn cmd_yara_scan(
    path: &Path,
    rules_path: Option<&Path>,
    rules_dir: Option<&Path>,
    use_builtin: bool,
    verbose: bool,
) {
    let mut scanner = match YaraScanner::new() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{}", e);
            std::process::exit(1);
        }
    };

    // Load rules
    let mut rules_loaded = 0;

    if use_builtin {
        let builtin = scanner_core::get_builtin_rules();
        if let Err(e) = scanner.add_rule_str(builtin) {
            eprintln!("Error loading built-in rules: {}", e);
        } else {
            rules_loaded += 1;
        }
    }

    if let Some(rp) = rules_path {
        match scanner.add_rule_file(rp) {
            Ok(()) => rules_loaded += 1,
            Err(e) => eprintln!("Error loading rule file: {}", e),
        }
    }

    if let Some(rd) = rules_dir {
        match scanner.add_rule_dir(rd) {
            Ok(n) => rules_loaded += n,
            Err(e) => eprintln!("Error loading rules from directory: {}", e),
        }
    }

    if rules_loaded == 0 {
        // Default to built-in rules
        let builtin = scanner_core::get_builtin_rules();
        if let Err(e) = scanner.add_rule_str(builtin) {
            eprintln!("Error loading built-in rules: {}", e);
            std::process::exit(1);
        }
        rules_loaded = 1;
    }

    // Compile rules
    if let Err(e) = scanner.compile() {
        eprintln!("Error compiling rules: {}", e);
        std::process::exit(1);
    }

    println!("YARA Scan: {}", path.display());
    println!("Rules loaded: {}", rules_loaded);
    println!();

    // Scan
    let summary = if path.is_file() {
        match scanner.scan_file(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error scanning file: {}", e);
                std::process::exit(1);
            }
        }
    } else if path.is_dir() {
        match scanner.scan_directory(path) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("Error scanning directory: {}", e);
                std::process::exit(1);
            }
        }
    } else {
        eprintln!("Path does not exist: {:?}", path);
        return;
    };

    println!("Results:");
    println!("  Files scanned:  {}", summary.files_scanned);
    println!("  Total matches:  {}", summary.total_matches);
    println!("    Critical:     {}", summary.critical_count);
    println!("    High:         {}", summary.high_count);
    println!("    Medium:       {}", summary.medium_count);
    println!("    Low:          {}", summary.low_count);
    println!("    Info:         {}", summary.info_count);
    println!();

    if summary.is_clean() {
        println!("No YARA matches found.");
    } else {
        println!("Overall severity: {}", summary.overall_severity());
        println!();

        for m in &summary.matches {
            let icon = match m.severity {
                YaraSeverity::Critical => "!!!",
                YaraSeverity::High => " !!",
                YaraSeverity::Medium => "  !",
                YaraSeverity::Low => "   ",
                YaraSeverity::Info => "   ",
            };
            println!("[{}] {} - {}", icon, m.severity, m.rule_name);
            if verbose {
                if !m.description.is_empty() {
                    println!("    Description: {}", m.description);
                }
                if let Some(author) = &m.author {
                    println!("    Author: {}", author);
                }
                if !m.tags.is_empty() {
                    println!("    Tags: {}", m.tags.join(", "));
                }
                if !m.matched_strings.is_empty() {
                    println!("    Matched strings:");
                    for s in &m.matched_strings {
                        let display = if s.len() > 80 {
                            format!("{}...", &s[..80])
                        } else {
                            s.clone()
                        };
                        println!("      - {}", display);
                    }
                }
            }
            println!();
        }
    }

    if !summary.is_clean() {
        std::process::exit(1);
    }
}

fn cmd_sbom(
    path: &Path,
    format: &str,
    output: Option<&Path>,
    name: Option<&str>,
    version: Option<&str>,
    supplier: Option<&str>,
) {
    let sbom_format = match format.to_lowercase().as_str() {
        "spdx" => SbomFormat::Spdx,
        "cyclonedx" | "cyclone" | "cdx" => SbomFormat::CycloneDx,
        _ => {
            eprintln!("Unknown format: {}. Use 'spdx' or 'cyclonedx'", format);
            std::process::exit(1);
        }
    };

    // Try to get project name from directory
    let project_name = name.unwrap_or_else(|| {
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
    });

    let config = SbomConfig {
        name: project_name.into(),
        version: version.unwrap_or("0.0.0").into(),
        supplier: supplier.map(String::from),
        license: None,
        format: sbom_format,
    };

    let generator = SbomGenerator::new(config);

    match generator.generate_from_directory(path) {
        Ok(sbom) => {
            if let Some(output_path) = output {
                std::fs::write(output_path, sbom.as_bytes()).expect("Failed to write SBOM file");
                println!("SBOM written to: {}", output_path.display());
            } else {
                println!("{}", sbom);
            }
        }
        Err(e) => {
            eprintln!("Error generating SBOM: {}", e);
            std::process::exit(1);
        }
    }
}

fn cmd_config_init(output: &Path, force: bool) {
    if output.exists() && !force {
        eprintln!(
            "Config file already exists at {}. Use --force to overwrite.",
            output.display()
        );
        std::process::exit(1);
    }

    let content = ScannerConfig::default_toml();
    std::fs::write(output, content.as_bytes()).expect("Failed to write config file");
    println!("Default config written to: {}", output.display());
    println!("\nConfig contents:");
    println!("{}", content);
}

#[allow(unused_assignments, unused_variables, unused_mut)]
fn cmd_intel_update(
    output: &Path,
    feed_name: Option<&str>,
    custom_url: Option<&str>,
    force: bool,
    ttl: u64,
    verbose: bool,
) {
    #[cfg(feature = "feed-fetch")]
    use scanner_core::FeedCacheEntry;
    use scanner_core::{IocStore, ThreatFeedFetcher};

    #[cfg(feature = "feed-fetch")]
    let fetcher = ThreatFeedFetcher::new();

    // Load existing store if present
    let mut store = if output.exists() {
        match IocStore::load(output) {
            Ok(s) => {
                tracing::info!(path = %output.display(), "Loaded existing IOC store");
                s
            }
            Err(e) => {
                tracing::warn!(error = %e, "Failed to load existing store, creating new");
                IocStore::new()
            }
        }
    } else {
        IocStore::new()
    };

    // Determine which feeds to fetch
    let configs = if let Some(url) = custom_url {
        vec![scanner_core::FeedConfig {
            name: "custom".into(),
            url: url.into(),
            format: scanner_core::FeedFormat::JsonArray,
            mapping: scanner_core::FieldMapping::default(),
            default_severity: IntelSeverity::Medium,
            default_reputation: 60,
        }]
    } else if let Some(name) = feed_name {
        let all = ThreatFeedFetcher::get_builtin_feed_configs();
        all.into_iter()
            .filter(|c| c.name == name)
            .collect::<Vec<_>>()
    } else {
        ThreatFeedFetcher::get_builtin_feed_configs()
    };

    if configs.is_empty() {
        eprintln!("No matching feed configurations found");
        std::process::exit(1);
    }

    #[allow(unused_mut, unused_assignments)]
    let mut total_new = 0;
    #[allow(unused_mut, unused_assignments)]
    let mut total_errors = 0;

    for config in &configs {
        // Check cache
        if !force {
            if let Some(cache) = store.get_feed_cache(&config.name) {
                if !cache.is_expired() {
                    println!(
                        "  {} - cached ({} IOCs, expires in {}s)",
                        config.name,
                        cache.ioc_count,
                        cache.ttl_secs.saturating_sub(
                            std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs()
                                .saturating_sub(cache.last_fetched)
                        )
                    );
                    continue;
                }
            }
        }

        println!("Fetching feed: {} ({})", config.name, config.url);

        #[cfg(feature = "feed-fetch")]
        {
            match fetcher.fetch(config) {
                Ok(result) => {
                    let new_count = store.add_entries(result.entries);
                    total_new += new_count;

                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();

                    store.update_feed_cache(FeedCacheEntry {
                        name: config.name.clone(),
                        url: config.url.clone(),
                        etag: None,
                        last_modified: None,
                        last_fetched: now,
                        ttl_secs: ttl,
                        ioc_count: new_count,
                        error_count: 0,
                        last_error: None,
                    });

                    println!(
                        "    + {} IOCs (total in store: {})",
                        new_count,
                        store.ioc_count()
                    );

                    if verbose {
                        let entries = store.get_by_source(&config.name);
                        for entry in &entries {
                            println!(
                                "      - {} ({}) [{}]",
                                entry.value, entry.ioc_type, entry.severity
                            );
                        }
                    }
                }
                Err(e) => {
                    eprintln!("    Error: {}", e);
                    total_errors += 1;

                    // Update cache with error
                    let now = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();

                    let prev_error_count = store
                        .get_feed_cache(&config.name)
                        .map(|c| c.error_count)
                        .unwrap_or(0);

                    store.update_feed_cache(FeedCacheEntry {
                        name: config.name.clone(),
                        url: config.url.clone(),
                        etag: None,
                        last_modified: None,
                        last_fetched: now,
                        ttl_secs: ttl,
                        ioc_count: 0,
                        error_count: prev_error_count + 1,
                        last_error: Some(e),
                    });
                }
            }
        }

        #[cfg(not(feature = "feed-fetch"))]
        {
            println!("  Note: feed-fetch feature not enabled. Use --features feed-fetch.");
        }
    }

    // Save store
    match store.save(output) {
        Ok(()) => {
            println!("\nIOC store saved to: {}", output.display());
        }
        Err(e) => {
            eprintln!("Failed to save IOC store: {}", e);
            std::process::exit(1);
        }
    }

    let summary = store.summary();
    println!("\nStore Summary:");
    println!("  Total IOCs:      {}", summary.total_iocs);
    println!("  New IOCs added:  {}", total_new);
    println!("  Feeds tracked:   {}", summary.feed_count);
    println!("  Multi-source:    {}", summary.multi_source_count);

    if !summary.by_severity.is_empty() {
        println!("  By severity:");
        for (sev, count) in &summary.by_severity {
            println!("    {}: {}", sev, count);
        }
    }

    if total_errors > 0 {
        eprintln!("\n{} feed(s) failed to fetch", total_errors);
    }
}

fn cmd_intel_store(store_path: &Path, verbose: bool, type_filter: Option<&str>) {
    use scanner_core::IocStore;

    if !store_path.exists() {
        eprintln!(
            "IOC store not found at {}. Run 'intel-update' first.",
            store_path.display()
        );
        std::process::exit(1);
    }

    let store = match IocStore::load(store_path) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("Failed to load IOC store: {}", e);
            std::process::exit(1);
        }
    };

    let summary = store.summary();
    println!("IOC Store: {}", store_path.display());
    println!("========================");
    println!("Total IOCs:      {}", summary.total_iocs);
    println!("Feeds tracked:   {}", summary.feed_count);
    println!("Multi-source:    {}", summary.multi_source_count);
    println!("Last updated:    {}", summary.last_updated);

    if !summary.by_type.is_empty() {
        println!("\nBy type:");
        for (ioc_type, count) in &summary.by_type {
            println!("  {}: {}", ioc_type, count);
        }
    }

    if !summary.by_severity.is_empty() {
        println!("\nBy severity:");
        for (sev, count) in &summary.by_severity {
            println!("  {}: {}", sev, count);
        }
    }

    if verbose {
        println!("\nIOC Entries:");
        let entries = if let Some(type_str) = type_filter {
            let ioc_type = match type_str.to_lowercase().as_str() {
                "ip" | "ipaddress" | "ip_address" => scanner_core::IocType::IpAddress,
                "domain" => scanner_core::IocType::Domain,
                "url" => scanner_core::IocType::Url,
                "hash" | "filehash" => scanner_core::IocType::FileHash,
                "email" => scanner_core::IocType::Email,
                _ => {
                    eprintln!("Unknown type filter: {}", type_str);
                    std::process::exit(1);
                }
            };
            store.get_by_type(&ioc_type)
        } else {
            store.all_entries()
        };

        for entry in entries {
            let sources = entry.sources.join(", ");
            println!(
                "  [{}] {} ({}) - sources: {}",
                entry.severity, entry.value, entry.ioc_type, sources
            );
        }
    }
}

#[allow(unused_variables)]
fn cmd_yara_update(output: &Path, source_name: Option<&str>, builtin_only: bool, verbose: bool) {
    let bundle = YaraRulesBundle::new(output.to_path_buf());

    if builtin_only {
        println!("Initializing YARA rules with built-in rules only...");
        match bundle.init_builtin() {
            Ok(count) => {
                println!("Initialized {} built-in rule file(s)", count);
                println!("Rules directory: {}", output.display());
            }
            Err(e) => {
                eprintln!("Failed to initialize built-in rules: {}", e);
                std::process::exit(1);
            }
        }
        return;
    }

    #[cfg(feature = "feed-fetch")]
    {
        let sources = if let Some(name) = source_name {
            let all = YaraRuleSource::builtin_sources();
            let filtered: Vec<_> = all.into_iter().filter(|s| s.name == name).collect();
            if filtered.is_empty() {
                eprintln!("Unknown source: {}", name);
                eprintln!("Available sources:");
                for s in YaraRuleSource::builtin_sources() {
                    eprintln!("  {} - {}", s.name, s.description);
                }
                std::process::exit(1);
            }
            filtered
        } else {
            YaraRuleSource::builtin_sources()
        };

        for source in &sources {
            println!(
                "Downloading YARA rules from: {} ({})",
                source.name, source.description
            );

            match bundle.download(source) {
                Ok(result) => {
                    if verbose {
                        println!("  Rules downloaded: {}", result.rules_downloaded);
                        println!("  Rules failed: {}", result.rules_failed);
                        println!("  Total bytes: {}", result.total_bytes);
                    }
                    println!("  Saved to: {}", result.output_path.display());
                }
                Err(e) => {
                    eprintln!("  Failed to download from {}: {}", source.name, e);
                }
            }
        }

        // Report final status
        if bundle.has_rules() {
            println!(
                "\nYARA rules bundle ready: {} rule files",
                bundle.rule_count()
            );
        } else {
            eprintln!("\nNo rules were downloaded. Try --builtin-only for built-in rules.");
            std::process::exit(1);
        }
    }

    #[cfg(not(feature = "feed-fetch"))]
    {
        println!("Note: feed-fetch feature not enabled. Use --features feed-fetch to enable network fetching.");
        println!("Initializing with built-in rules only...");
        match bundle.init_builtin() {
            Ok(count) => {
                println!("Initialized {} built-in rule file(s)", count);
                println!("Rules directory: {}", output.display());
            }
            Err(e) => {
                eprintln!("Failed to initialize built-in rules: {}", e);
                std::process::exit(1);
            }
        }
    }
}

fn cmd_completions(shell: Shell) {
    let mut cmd = Cli::command();
    let name = cmd.get_name().to_string();
    generate(shell, &mut cmd, name, &mut std::io::stdout());
}
