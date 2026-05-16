//! Integration tests for YARA rules bundle management

use std::fs;
use std::path::PathBuf;

use scanner_core::{YaraRuleSource, YaraRulesBundle};

static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn setup_test_dir() -> PathBuf {
    let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let tmp = std::env::temp_dir().join(format!("yara_rules_test_{}", id));
    let _ = fs::remove_dir_all(&tmp);
    tmp
}

fn cleanup_test_dir(path: &PathBuf) {
    let _ = fs::remove_dir_all(path);
}

// ─── YaraRuleSource Tests ─────────────────────────────────────────────────────

#[test]
fn test_neo23x0_source_fields() {
    let source = YaraRuleSource::neo23x0_signature_base();
    assert_eq!(source.name, "neo23x0-signature-base");
    assert!(source.url.contains("Neo23x0/signature-base"));
    assert_eq!(source.subdirectory, "yara");
    assert!(!source.description.is_empty());
}

#[test]
fn test_builtin_sources_not_empty() {
    let sources = YaraRuleSource::builtin_sources();
    assert!(!sources.is_empty());
    assert!(sources.iter().any(|s| s.name == "neo23x0-signature-base"));
}

#[test]
fn test_builtin_sources_have_valid_urls() {
    let sources = YaraRuleSource::builtin_sources();
    for source in &sources {
        assert!(
            source.url.starts_with("http"),
            "Source {} has invalid URL: {}",
            source.name,
            source.url
        );
    }
}

// ─── YaraRulesBundle Tests ────────────────────────────────────────────────────

#[test]
fn test_bundle_empty_directory() {
    let tmp = setup_test_dir();
    let bundle = YaraRulesBundle::new(tmp.clone());

    assert!(!bundle.has_rules());
    assert_eq!(bundle.rule_count(), 0);

    cleanup_test_dir(&tmp);
}

#[test]
fn test_bundle_init_builtin() {
    let tmp = setup_test_dir();
    let bundle = YaraRulesBundle::new(tmp.clone());

    let result = bundle.init_builtin();
    assert!(result.is_ok(), "init_builtin failed: {:?}", result);
    assert_eq!(result.unwrap(), 1);

    assert!(bundle.has_rules());
    assert_eq!(bundle.rule_count(), 1);

    cleanup_test_dir(&tmp);
}

#[test]
fn test_bundle_init_builtin_twice() {
    let tmp = setup_test_dir();
    let bundle = YaraRulesBundle::new(tmp.clone());

    let first = bundle.init_builtin();
    assert!(first.is_ok());

    let second = bundle.init_builtin();
    assert!(second.is_ok());

    // Should still have exactly 1 rule file (overwrites)
    assert_eq!(bundle.rule_count(), 1);

    cleanup_test_dir(&tmp);
}

#[test]
fn test_bundle_load_all_rules() {
    let tmp = setup_test_dir();
    let bundle = YaraRulesBundle::new(tmp.clone());

    // Should fail before initialization
    assert!(bundle.load_all_rules().is_err());

    // Initialize and try again
    bundle.init_builtin().unwrap();
    let rules = bundle.load_all_rules();
    assert!(rules.is_ok());

    let content = rules.unwrap();
    assert!(content.contains("rule "));
    assert!(content.len() > 100);

    cleanup_test_dir(&tmp);
}

#[test]
fn test_bundle_rules_dir() {
    let tmp = setup_test_dir();
    let bundle = YaraRulesBundle::new(tmp.clone());

    assert_eq!(bundle.rules_dir(), tmp.as_path());

    cleanup_test_dir(&tmp);
}

#[test]
fn test_bundle_with_manual_rule_file() {
    let tmp = setup_test_dir();
    fs::create_dir_all(&tmp).unwrap();

    let rule_content = r#"rule TestRule {
    meta:
        description = "Test rule"
        author = "Test"
    strings:
        $a = "test_string"
    condition:
        $a
}"#;

    fs::write(tmp.join("test_rule.yar"), rule_content).unwrap();

    let bundle = YaraRulesBundle::new(tmp.clone());
    assert!(bundle.has_rules());
    assert_eq!(bundle.rule_count(), 1);

    let loaded = bundle.load_all_rules().unwrap();
    assert!(loaded.contains("TestRule"));
    assert!(loaded.contains("test_string"));

    cleanup_test_dir(&tmp);
}

#[test]
fn test_bundle_with_multiple_rule_files() {
    let tmp = setup_test_dir();
    fs::create_dir_all(&tmp).unwrap();

    fs::write(tmp.join("rule1.yar"), r#"rule Rule1 { condition: true }"#).unwrap();
    fs::write(tmp.join("rule2.yara"), r#"rule Rule2 { condition: true }"#).unwrap();
    // Non-YARA file should be ignored
    fs::write(tmp.join("notes.txt"), "not a rule").unwrap();

    let bundle = YaraRulesBundle::new(tmp.clone());
    assert_eq!(bundle.rule_count(), 2);

    let loaded = bundle.load_all_rules().unwrap();
    assert!(loaded.contains("Rule1"));
    assert!(loaded.contains("Rule2"));
    assert!(!loaded.contains("not a rule"));

    cleanup_test_dir(&tmp);
}

#[test]
fn test_bundle_with_subdirectory() {
    let tmp = setup_test_dir();
    fs::create_dir_all(tmp.join("subdir")).unwrap();

    fs::write(
        tmp.join("root_rule.yar"),
        r#"rule RootRule { condition: true }"#,
    )
    .unwrap();
    fs::write(
        tmp.join("subdir").join("sub_rule.yar"),
        r#"rule SubRule { condition: true }"#,
    )
    .unwrap();

    let bundle = YaraRulesBundle::new(tmp.clone());
    // rule_count() only counts top-level files
    assert_eq!(bundle.rule_count(), 1);

    // load_all_rules() recurses into subdirectories
    let loaded = bundle.load_all_rules().unwrap();
    assert!(loaded.contains("RootRule"));
    assert!(loaded.contains("SubRule"));

    cleanup_test_dir(&tmp);
}

#[test]
fn test_bundle_nonexistent_directory() {
    let tmp = setup_test_dir();
    // Don't create the directory
    let bundle = YaraRulesBundle::new(tmp.clone());

    assert!(!bundle.has_rules());
    assert_eq!(bundle.rule_count(), 0);
    assert!(bundle.load_all_rules().is_err());

    cleanup_test_dir(&tmp);
}
