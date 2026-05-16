//! Integration tests for IOC store persistence and management

use std::fs;
use std::path::PathBuf;

use scanner_core::{FeedCacheEntry, IntelSeverity, IocEntry, IocStore, IocType, ReputationScore};

static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn setup_test_file() -> PathBuf {
    let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    std::env::temp_dir().join(format!("ioc_store_test_{}.json", id))
}

fn cleanup_test_file(path: &PathBuf) {
    let _ = fs::remove_file(path);
}

fn make_entry(value: &str, ioc_type: IocType, source: &str) -> IocEntry {
    IocEntry {
        value: value.into(),
        ioc_type,
        severity: IntelSeverity::High,
        reputation: ReputationScore(20),
        description: String::new(),
        threat_actor: None,
        campaign: None,
        techniques: Vec::new(),
        tags: Vec::new(),
        first_seen: None,
        last_seen: None,
        source: source.into(),
    }
}

// ─── IocStore Persistence Tests ───────────────────────────────────────────────

#[test]
fn test_store_new_is_empty() {
    let store = IocStore::new();
    let summary = store.summary();
    assert_eq!(summary.total_iocs, 0);
    assert_eq!(summary.feed_count, 0);
}

#[test]
fn test_store_save_and_load_roundtrip() {
    let path = setup_test_file();

    let mut store = IocStore::new();
    let entry = make_entry("192.168.1.100", IocType::IpAddress, "test-feed");
    store.add_ioc(entry);

    let save_result = store.save(&path);
    assert!(save_result.is_ok());

    // Load from file
    let loaded = IocStore::load(&path);
    assert!(loaded.is_ok());

    let loaded = loaded.unwrap();
    assert_eq!(loaded.ioc_count(), 1);

    cleanup_test_file(&path);
}

#[test]
fn test_store_load_nonexistent_file() {
    let path = setup_test_file();
    // Don't create the file
    let result = IocStore::load(&path);
    assert!(result.is_err());
    cleanup_test_file(&path);
}

// ─── IOC Entry Tests ─────────────────────────────────────────────────────────

#[test]
fn test_add_single_entry() {
    let mut store = IocStore::new();
    let entry = make_entry("evil.com", IocType::Domain, "feed-a");

    store.add_ioc(entry);
    assert_eq!(store.ioc_count(), 1);
}

#[test]
fn test_add_multiple_entries() {
    let mut store = IocStore::new();

    let entries = vec![
        make_entry("10.0.0.1", IocType::IpAddress, "feed-a"),
        make_entry("malware.net", IocType::Domain, "feed-b"),
        make_entry("http://evil.com/payload", IocType::Url, "feed-a"),
    ];

    store.add_entries(entries);
    assert_eq!(store.ioc_count(), 3);
}

// ─── Deduplication Tests ──────────────────────────────────────────────────────

#[test]
fn test_dedup_same_ioc_different_feeds() {
    let mut store = IocStore::new();

    // Add same IP from two different feeds
    store.add_ioc(make_entry("192.168.1.1", IocType::IpAddress, "feed-a"));
    store.add_ioc(make_entry("192.168.1.1", IocType::IpAddress, "feed-b"));

    // Should still have 1 IOC
    assert_eq!(store.ioc_count(), 1);

    // The entry should have both sources
    let entries = store.all_entries();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].sources.len(), 2);
    assert!(entries[0].sources.contains(&"feed-a".to_string()));
    assert!(entries[0].sources.contains(&"feed-b".to_string()));
}

#[test]
fn test_dedup_exact_duplicate() {
    let mut store = IocStore::new();

    let entry = make_entry("test.com", IocType::Domain, "feed-a");
    store.add_ioc(entry.clone());
    store.add_ioc(entry);

    assert_eq!(store.ioc_count(), 1);
}

// ─── Query Tests ──────────────────────────────────────────────────────────────

#[test]
fn test_get_by_type() {
    let mut store = IocStore::new();

    store.add_ioc(make_entry("1.2.3.4", IocType::IpAddress, "feed"));
    store.add_ioc(make_entry("5.6.7.8", IocType::IpAddress, "feed"));
    store.add_ioc(make_entry("bad.com", IocType::Domain, "feed"));

    let ips = store.get_by_type(&IocType::IpAddress);
    assert_eq!(ips.len(), 2);

    let domains = store.get_by_type(&IocType::Domain);
    assert_eq!(domains.len(), 1);

    let urls = store.get_by_type(&IocType::Url);
    assert_eq!(urls.len(), 0);
}

#[test]
fn test_get_by_source() {
    let mut store = IocStore::new();

    store.add_ioc(make_entry("ip1", IocType::IpAddress, "feed-a"));
    store.add_ioc(make_entry("ip2", IocType::IpAddress, "feed-b"));
    // Add same IOC from both feeds
    store.add_ioc(make_entry("ip3", IocType::IpAddress, "feed-a"));
    store.add_ioc(make_entry("ip3", IocType::IpAddress, "feed-b"));

    let from_a = store.get_by_source("feed-a");
    assert_eq!(from_a.len(), 2); // ip1 and ip3

    let from_b = store.get_by_source("feed-b");
    assert_eq!(from_b.len(), 2); // ip2 and ip3
}

// ─── Summary Tests ────────────────────────────────────────────────────────────

#[test]
fn test_summary_by_type() {
    let mut store = IocStore::new();

    store.add_ioc(make_entry("1.1.1.1", IocType::IpAddress, "feed"));
    store.add_ioc(make_entry("2.2.2.2", IocType::IpAddress, "feed"));
    store.add_ioc(make_entry("evil.com", IocType::Domain, "feed"));

    let summary = store.summary();
    assert_eq!(summary.total_iocs, 3);
    assert_eq!(*summary.by_type.get("IpAddress").unwrap(), 2);
    assert_eq!(*summary.by_type.get("Domain").unwrap(), 1);
}

#[test]
fn test_summary_by_severity() {
    let mut store = IocStore::new();

    let mut entry1 = make_entry("a", IocType::IpAddress, "feed");
    entry1.severity = IntelSeverity::Critical;
    entry1.reputation = ReputationScore(5);
    store.add_ioc(entry1);

    let mut entry2 = make_entry("b", IocType::IpAddress, "feed");
    entry2.severity = IntelSeverity::High;
    store.add_ioc(entry2);

    let mut entry3 = make_entry("c", IocType::IpAddress, "feed");
    entry3.severity = IntelSeverity::High;
    store.add_ioc(entry3);

    let summary = store.summary();
    assert_eq!(*summary.by_severity.get("Critical").unwrap(), 1);
    assert_eq!(*summary.by_severity.get("High").unwrap(), 2);
}

#[test]
fn test_summary_feed_count() {
    let mut store = IocStore::new();

    // Feed count comes from feed_cache, not IOC sources
    let cache_a = FeedCacheEntry {
        name: "feed-a".into(),
        url: "http://feed-a".into(),
        etag: None,
        last_modified: None,
        last_fetched: 1000,
        ttl_secs: 3600,
        ioc_count: 1,
        error_count: 0,
        last_error: None,
    };
    let cache_b = FeedCacheEntry {
        name: "feed-b".into(),
        url: "http://feed-b".into(),
        etag: None,
        last_modified: None,
        last_fetched: 1000,
        ttl_secs: 3600,
        ioc_count: 1,
        error_count: 0,
        last_error: None,
    };
    store.update_feed_cache(cache_a);
    store.update_feed_cache(cache_b);

    let summary = store.summary();
    assert_eq!(summary.feed_count, 2);
}

// ─── Feed Cache Tests ─────────────────────────────────────────────────────────

#[test]
fn test_feed_cache_expiry() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    // Not expired: fetched 100 seconds ago, TTL is 200 seconds
    let not_expired = FeedCacheEntry {
        name: "test".into(),
        url: "http://test".into(),
        etag: None,
        last_modified: None,
        last_fetched: now - 100,
        ttl_secs: 200,
        ioc_count: 10,
        error_count: 0,
        last_error: None,
    };
    assert!(!not_expired.is_expired());

    // Expired: fetched 300 seconds ago, TTL is 200 seconds
    let expired = FeedCacheEntry {
        name: "test".into(),
        url: "http://test".into(),
        etag: None,
        last_modified: None,
        last_fetched: now - 300,
        ttl_secs: 200,
        ioc_count: 10,
        error_count: 0,
        last_error: None,
    };
    assert!(expired.is_expired());
}

#[test]
fn test_feed_cache_update() {
    let mut store = IocStore::new();

    let cache = FeedCacheEntry {
        name: "test-feed".into(),
        url: "http://test".into(),
        etag: Some("abc123".into()),
        last_modified: Some("Mon, 01 Jan 2024 00:00:00 GMT".into()),
        last_fetched: 1000,
        ttl_secs: 3600,
        ioc_count: 50,
        error_count: 0,
        last_error: None,
    };

    store.update_feed_cache(cache);

    let loaded = store.get_feed_cache("test-feed");
    assert!(loaded.is_some());
    let loaded = loaded.unwrap();
    assert_eq!(loaded.ioc_count, 50);
    assert_eq!(loaded.etag, Some("abc123".into()));
}

#[test]
fn test_feed_cache_error_tracking() {
    let mut store = IocStore::new();

    let cache = FeedCacheEntry {
        name: "flaky-feed".into(),
        url: "http://flaky".into(),
        etag: None,
        last_modified: None,
        last_fetched: 1000,
        ttl_secs: 3600,
        ioc_count: 0,
        error_count: 1,
        last_error: Some("Connection refused".into()),
    };
    store.update_feed_cache(cache);

    let loaded = store.get_feed_cache("flaky-feed").unwrap();
    assert_eq!(loaded.error_count, 1);
    assert_eq!(loaded.last_error, Some("Connection refused".into()));
}
