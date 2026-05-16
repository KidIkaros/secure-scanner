//! Threat Intelligence - IOC matching, threat feeds, and reputation checking

pub mod feed;
pub mod feed_fetcher;
pub mod ioc_scanner;
pub mod ioc_store;
pub mod types;

pub use feed::ThreatFeedManager;
pub use feed_fetcher::{FeedConfig, FeedFormat, FetchResult, FieldMapping, ThreatFeedFetcher};
pub use ioc_scanner::IocScanner;
pub use ioc_store::{FeedCacheEntry, IocStore, StoreSummary};
pub use types::{
    Campaign, IntelResult, IntelSeverity, IntelSummary, IocEntry, IocType, ReputationScore,
    ThreatActor, ThreatFeed,
};
