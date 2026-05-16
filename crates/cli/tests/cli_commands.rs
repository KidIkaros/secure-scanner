//! CLI integration tests
//!
//! Tests the CLI commands by invoking the binary directly and checking output.

use std::fs;
use std::path::PathBuf;
use std::process::Command;

static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn get_binary_path() -> PathBuf {
    // The binary is in target/debug/scanner-cli
    let mut path = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    // Go up from crates/cli to workspace root
    path.pop(); // cli
    path.pop(); // crates
    path.push("target");
    path.push("debug");
    path.push("scanner-cli");
    path
}

fn setup_test_dir() -> PathBuf {
    let id = COUNTER.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let tmp = std::env::temp_dir().join(format!("cli_test_{}", id));
    let _ = fs::remove_dir_all(&tmp);
    fs::create_dir_all(&tmp).unwrap();
    tmp
}

fn cleanup_test_dir(path: &PathBuf) {
    let _ = fs::remove_dir_all(path);
}

// ─── Shell Completions Tests ─────────────────────────────────────────────────

#[test]
fn test_completions_bash() {
    let output = Command::new(get_binary_path())
        .arg("completions")
        .arg("bash")
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Bash completions should contain function definition
    assert!(stdout.contains("_secure-scanner()"));
}

#[test]
fn test_completions_zsh() {
    let output = Command::new(get_binary_path())
        .arg("completions")
        .arg("zsh")
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Zsh completions should contain #compdef header
    assert!(stdout.contains("#compdef") || stdout.contains("_secure-scanner"));
}

#[test]
fn test_completions_fish() {
    let output = Command::new(get_binary_path())
        .arg("completions")
        .arg("fish")
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    // Fish completions should contain complete command
    assert!(stdout.contains("complete"));
}

// ─── Config Init Tests ───────────────────────────────────────────────────────

#[test]
fn test_config_init_creates_file() {
    let tmp = setup_test_dir();
    let config_path = tmp.join(".scanner.toml");

    let output = Command::new(get_binary_path())
        .arg("config-init")
        .arg("--output")
        .arg(&config_path)
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    assert!(config_path.exists());

    let content = fs::read_to_string(&config_path).unwrap();
    // Should be valid TOML with expected sections
    assert!(content.contains("[scan]"));
    assert!(content.contains("[logging]"));

    cleanup_test_dir(&tmp);
}

#[test]
fn test_config_init_default_output() {
    let tmp = setup_test_dir();

    let output = Command::new(get_binary_path())
        .current_dir(&tmp)
        .arg("config-init")
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    // Default output is .scanner.toml in current directory
    assert!(tmp.join(".scanner.toml").exists());

    cleanup_test_dir(&tmp);
}

// ─── YARA Update Tests ───────────────────────────────────────────────────────

#[test]
fn test_yara_update_builtin_only() {
    let tmp = setup_test_dir();
    let rules_dir = tmp.join(".yara-rules");

    let output = Command::new(get_binary_path())
        .arg("yara-update")
        .arg("--output")
        .arg(&rules_dir)
        .arg("--builtin-only")
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("built-in"));

    // Rules directory should be created
    assert!(rules_dir.exists());

    cleanup_test_dir(&tmp);
}

#[test]
fn test_yara_update_creates_rule_file() {
    let tmp = setup_test_dir();
    let rules_dir = tmp.join("custom-rules");

    Command::new(get_binary_path())
        .arg("yara-update")
        .arg("--output")
        .arg(&rules_dir)
        .arg("--builtin-only")
        .output()
        .expect("Failed to execute scanner-cli");

    // Should have at least one .yar file
    let entries: Vec<_> = fs::read_dir(&rules_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter(|e| {
            e.path()
                .extension()
                .map(|ext| ext == "yar" || ext == "yara")
                .unwrap_or(false)
        })
        .collect();

    assert!(!entries.is_empty(), "Expected at least one YARA rule file");

    cleanup_test_dir(&tmp);
}

// ─── Help & Version Tests ────────────────────────────────────────────────────

#[test]
fn test_help_output() {
    let output = Command::new(get_binary_path())
        .arg("--help")
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("scanner-cli"));
    assert!(stdout.contains("scan"));
    assert!(stdout.contains("completions"));
    assert!(stdout.contains("config-init"));
    assert!(stdout.contains("yara-update"));
}

#[test]
fn test_version_output() {
    let output = Command::new(get_binary_path())
        .arg("--version")
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("secure-scanner"));
    assert!(stdout.contains("0.1.0"));
}

// ─── Scan Command Tests ──────────────────────────────────────────────────────

#[test]
fn test_scan_empty_directory() {
    let tmp = setup_test_dir();

    let output = Command::new(get_binary_path())
        .arg("scan")
        .arg(&tmp)
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("0 files") || stdout.contains("Scanned"));

    cleanup_test_dir(&tmp);
}

#[test]
fn test_scan_with_clean_file() {
    let tmp = setup_test_dir();
    fs::write(tmp.join("clean.txt"), b"This is a clean file").unwrap();

    let output = Command::new(get_binary_path())
        .arg("scan")
        .arg(&tmp)
        .output()
        .expect("Failed to execute scanner-cli");

    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("clean") || stdout.contains("Scanned"));

    cleanup_test_dir(&tmp);
}
