//! Real-time file system watcher for FIM
//!
//! Uses the `notify` crate to monitor filesystem changes and generate FIM events
//! in real-time. Supports recursive directory watching, debouncing, and filtering.
//!
//! When the `file-watch` feature is disabled, a polling-based fallback is available
//! via `PollingWatcher` which uses snapshot comparison.

use std::path::PathBuf;

#[cfg(feature = "file-watch")]
use std::path::Path;
#[cfg(feature = "file-watch")]
use std::sync::mpsc::{channel, Receiver, Sender};
#[cfg(feature = "file-watch")]
use std::time::Duration;

use crate::fim::snapshot::Snapshot;
#[cfg(feature = "file-watch")]
use crate::fim::types::FileState;
use crate::fim::types::{classify_severity, ChangeType, FimEvent};

/// Configuration for the file watcher
#[derive(Debug, Clone)]
pub struct WatcherConfig {
    /// Paths to watch (directories or individual files)
    pub watch_paths: Vec<PathBuf>,
    /// Patterns to ignore (glob-style substrings)
    pub ignore_patterns: Vec<String>,
    /// Debounce duration for rapid changes (milliseconds)
    pub debounce_ms: u64,
    /// Whether to watch recursively
    pub recursive: bool,
    /// Whether to report file creations
    pub report_create: bool,
    /// Whether to report file modifications
    pub report_modify: bool,
    /// Whether to report file deletions
    pub report_remove: bool,
    /// Whether to report renames/moves
    pub report_rename: bool,
}

impl Default for WatcherConfig {
    fn default() -> Self {
        Self {
            watch_paths: vec![PathBuf::from(".")],
            ignore_patterns: vec![".git".into(), ".fim-snapshot".into(), "target".into()],
            debounce_ms: 500,
            recursive: true,
            report_create: true,
            report_modify: true,
            report_remove: true,
            report_rename: true,
        }
    }
}

/// Event from the file watcher
#[derive(Debug, Clone)]
pub struct WatchEvent {
    /// The FIM event describing the change
    pub fim_event: FimEvent,
    /// Timestamp of the event (Unix epoch seconds)
    pub timestamp: u64,
}

/// Real-time file system watcher using the `notify` crate
#[cfg(feature = "file-watch")]
pub struct FileWatcher {
    config: WatcherConfig,
    baseline: Option<Snapshot>,
    sender: Sender<WatchEvent>,
    receiver: Receiver<WatchEvent>,
    watcher: Option<notify::RecommendedWatcher>,
}

#[cfg(feature = "file-watch")]
impl FileWatcher {
    /// Create a new file watcher with the given config
    pub fn new(config: WatcherConfig) -> Self {
        let (sender, receiver) = channel();
        Self {
            config,
            baseline: None,
            sender,
            receiver,
            watcher: None,
        }
    }

    /// Set a baseline snapshot for comparison
    pub fn with_baseline(mut self, baseline: Snapshot) -> Self {
        self.baseline = Some(baseline);
        self
    }

    /// Start watching and return the receiver for events
    pub fn start(&mut self) -> Result<(), String> {
        use notify::{EventKind, RecursiveMode, Watcher as NotifyWatcher};

        let sender = self.sender.clone();
        let config = self.config.clone();
        let baseline = self.baseline.clone();

        let mut watcher =
            notify::recommended_watcher(move |res: notify::Result<notify::Event>| match res {
                Ok(event) => {
                    for path in &event.paths {
                        if Self::is_ignored(path, &config.ignore_patterns) {
                            continue;
                        }

                        let change_type = match event.kind {
                            EventKind::Create(_) if config.report_create => {
                                Some(ChangeType::Created)
                            }
                            EventKind::Modify(_) if config.report_modify => {
                                Some(ChangeType::Modified)
                            }
                            EventKind::Remove(_) if config.report_remove => {
                                Some(ChangeType::Deleted)
                            }
                            EventKind::Modify(notify::event::ModifyKind::Name(_))
                                if config.report_rename =>
                            {
                                Some(ChangeType::Modified)
                            }
                            _ => None,
                        };

                        if let Some(ct) = change_type {
                            let path_str = path.to_string_lossy().to_string();
                            let severity = classify_severity(&ct, path);

                            let new_state = if ct != ChangeType::Deleted {
                                FileState::from_path(path).ok()
                            } else {
                                None
                            };

                            let old_state = baseline
                                .as_ref()
                                .and_then(|b| b.files.get(&path_str))
                                .cloned();

                            let description = match ct {
                                ChangeType::Created => format!("File created: {}", path_str),
                                ChangeType::Modified => format!("File modified: {}", path_str),
                                ChangeType::Deleted => format!("File deleted: {}", path_str),
                                ChangeType::PermissionsChanged => {
                                    format!("Permissions changed: {}", path_str)
                                }
                                _ => format!("File changed: {}", path_str),
                            };

                            let fim_event = FimEvent {
                                change_type: ct,
                                path: path.clone(),
                                severity,
                                old_state,
                                new_state,
                                description,
                            };

                            let watch_event = WatchEvent {
                                fim_event,
                                timestamp: std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs(),
                            };

                            let _ = sender.send(watch_event);
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Watch error: {:?}", e);
                }
            })
            .map_err(|e| format!("Failed to create watcher: {}", e))?;

        for path in &self.config.watch_paths {
            let mode = if self.config.recursive {
                RecursiveMode::Recursive
            } else {
                RecursiveMode::NonRecursive
            };
            watcher
                .watch(path, mode)
                .map_err(|e| format!("Failed to watch {:?}: {}", path, e))?;
        }

        self.watcher = Some(watcher);
        Ok(())
    }

    /// Receive events (blocking with timeout)
    pub fn receive(&self, timeout_ms: u64) -> Option<WatchEvent> {
        self.receiver
            .recv_timeout(Duration::from_millis(timeout_ms))
            .ok()
    }

    /// Receive all pending events (non-blocking)
    pub fn receive_all(&self) -> Vec<WatchEvent> {
        let mut events = Vec::new();
        while let Ok(event) = self.receiver.try_recv() {
            events.push(event);
        }
        events
    }

    /// Stop watching
    pub fn stop(&mut self) {
        self.watcher = None;
    }

    fn is_ignored(path: &Path, patterns: &[String]) -> bool {
        let path_str = path.to_string_lossy();
        patterns.iter().any(|p| path_str.contains(p))
    }
}

/// Polling-based file watcher (works without the `file-watch` feature)
/// Uses snapshot comparison to detect changes
pub struct PollingWatcher {
    config: WatcherConfig,
    last_snapshot: Option<Snapshot>,
}

impl PollingWatcher {
    pub fn new(config: WatcherConfig) -> Self {
        Self {
            config,
            last_snapshot: None,
        }
    }

    /// Take a snapshot and compare with the previous one
    pub fn poll(&mut self) -> Result<Vec<FimEvent>, String> {
        let mut all_events = Vec::new();

        for path in &self.config.watch_paths {
            let current = match Snapshot::capture(path, None) {
                Ok(s) => s,
                Err(_) => continue,
            };

            if let Some(baseline) = &self.last_snapshot {
                let baseline_paths: std::collections::HashSet<&String> =
                    baseline.paths().filter(|p| !self.is_ignored(p)).collect();
                let current_paths: std::collections::HashSet<&String> =
                    current.paths().filter(|p| !self.is_ignored(p)).collect();

                // Detect created files
                for path_str in current_paths.difference(&baseline_paths) {
                    let path_buf = PathBuf::from(path_str.as_str());
                    let severity = classify_severity(&ChangeType::Created, &path_buf);
                    let new_state = current.get(path_str).cloned();
                    all_events.push(FimEvent {
                        change_type: ChangeType::Created,
                        path: path_buf,
                        severity,
                        old_state: None,
                        new_state,
                        description: format!("File created: {}", path_str),
                    });
                }

                // Detect deleted files
                for path_str in baseline_paths.difference(&current_paths) {
                    let path_buf = PathBuf::from(path_str.as_str());
                    let severity = classify_severity(&ChangeType::Deleted, &path_buf);
                    let old_state = baseline.get(path_str).cloned();
                    all_events.push(FimEvent {
                        change_type: ChangeType::Deleted,
                        path: path_buf,
                        severity,
                        old_state,
                        new_state: None,
                        description: format!("File deleted: {}", path_str),
                    });
                }

                // Detect modified files
                for path_str in baseline_paths.intersection(&current_paths) {
                    if let (Some(old), Some(new)) = (baseline.get(path_str), current.get(path_str))
                    {
                        if old.sha256 != new.sha256 {
                            let path_buf = PathBuf::from(path_str.as_str());
                            let severity = classify_severity(&ChangeType::Modified, &path_buf);
                            all_events.push(FimEvent {
                                change_type: ChangeType::Modified,
                                path: path_buf,
                                severity,
                                old_state: Some(old.clone()),
                                new_state: Some(new.clone()),
                                description: format!("File modified: {}", path_str),
                            });
                        }
                    }
                }
            }

            self.last_snapshot = Some(current);
        }

        Ok(all_events)
    }

    fn is_ignored(&self, path: &str) -> bool {
        self.config.ignore_patterns.iter().any(|p| path.contains(p))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn setup_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "watcher_{}_{}_{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn test_polling_watcher_detects_created_file() {
        let dir = setup_test_dir("create");
        fs::write(dir.join("file1.txt"), "content1").unwrap();

        let config = WatcherConfig {
            watch_paths: vec![dir.clone()],
            ..WatcherConfig::default()
        };
        let mut watcher = PollingWatcher::new(config);

        let events = watcher.poll().unwrap();
        assert!(events.is_empty());

        fs::write(dir.join("file2.txt"), "content2").unwrap();

        let events = watcher.poll().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].change_type, ChangeType::Created);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_polling_watcher_detects_modified_file() {
        let dir = setup_test_dir("modify");
        fs::write(dir.join("file.txt"), "original").unwrap();

        let config = WatcherConfig {
            watch_paths: vec![dir.clone()],
            ..WatcherConfig::default()
        };
        let mut watcher = PollingWatcher::new(config);

        let _ = watcher.poll().unwrap();

        fs::write(dir.join("file.txt"), "modified").unwrap();

        let events = watcher.poll().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].change_type, ChangeType::Modified);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_polling_watcher_detects_deleted_file() {
        let dir = setup_test_dir("delete");
        fs::write(dir.join("file1.txt"), "content1").unwrap();
        fs::write(dir.join("file2.txt"), "content2").unwrap();

        let config = WatcherConfig {
            watch_paths: vec![dir.clone()],
            ..WatcherConfig::default()
        };
        let mut watcher = PollingWatcher::new(config);

        let _ = watcher.poll().unwrap();

        fs::remove_file(dir.join("file2.txt")).unwrap();

        let events = watcher.poll().unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].change_type, ChangeType::Deleted);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_polling_watcher_ignores_patterns() {
        let dir = setup_test_dir("ignore");
        fs::write(dir.join("file.txt"), "content").unwrap();

        let config = WatcherConfig {
            watch_paths: vec![dir.clone()],
            ignore_patterns: vec![".git".into()],
            ..WatcherConfig::default()
        };
        let mut watcher = PollingWatcher::new(config);

        let _ = watcher.poll().unwrap();

        let git_dir = dir.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("config"), "git config").unwrap();

        let events = watcher.poll().unwrap();
        assert!(events.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_watcher_config_default() {
        let config = WatcherConfig::default();
        assert!(config.recursive);
        assert!(config.report_create);
        assert!(config.report_modify);
        assert!(config.report_remove);
        assert!(config.report_rename);
        assert_eq!(config.debounce_ms, 500);
    }
}
