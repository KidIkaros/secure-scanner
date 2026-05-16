//! Secure Scanner Core - Multi-stage detection engine

pub mod behavior;
pub mod database;
pub mod fim;
pub mod llm;
pub mod parsers;
pub mod scanner;
pub mod supply_chain;
pub mod threat_intel;
pub mod walker;
pub mod yara_rules;
pub mod yara_scanner;

pub use behavior::{
    BehaviorFinding, BehavioralEngine, BehavioralSummary, DefaultRuleSet, IndicatorScanner,
    MitreTechnique, PeBehaviorAnalyzer, Severity, SigmaRule,
};
pub use database::HashDatabase;
pub use fim::{
    ChangeType, FileState, FimConfig, FimEngine, FimEvent, FimSeverity, FimSummary, PollingWatcher,
    Snapshot, SnapshotMetadata, WatchEvent, WatcherConfig,
};
pub use llm::{GenerationRequest, GenerationResult, RuleGeneratorPlugin, RuleValidator};
pub use parsers::{
    EmbeddedContent, ExtractedFile, FileMetadata, ParseResult, ParserError, ParserRegistry,
};
pub use scanner::pipeline::ScanConfig;
pub use scanner::result::DetectionEngine;
pub use scanner::{
    FileType, HashScanner, ScanPipeline, ScanResult, ScanStatus, ScanSummary, SignatureScanner,
    ThreatInfo,
};
pub use supply_chain::scanner::SupplyChainConfig;
pub use supply_chain::{
    detect_manifest_type, parse_manifest, Dependency, DependencyRisk, Ecosystem, ManifestParser,
    RiskLevel, SbomConfig, SbomFormat, SbomGenerator, SupplyChainFinding, SupplyChainScanner,
    SupplyChainSummary, TyposquatDetector, VulnerabilityDatabase,
};
pub use threat_intel::{
    Campaign, FeedCacheEntry, FeedConfig, FeedFormat, FieldMapping, IntelResult, IntelSeverity,
    IntelSummary, IocEntry, IocScanner, IocStore, IocType, ReputationScore, StoreSummary,
    ThreatActor, ThreatFeed, ThreatFeedFetcher, ThreatFeedManager,
};
pub use walker::FileWalker;
pub use yara_rules::{YaraRuleSource, YaraRulesBundle, YaraRulesDownloadResult};
pub use yara_scanner::{get_builtin_rules, YaraMatch, YaraScanner, YaraSeverity, YaraSummary};
