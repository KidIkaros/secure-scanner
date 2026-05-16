//! FIM engine - compare snapshots and detect file changes

use std::collections::HashSet;
use std::path::Path;

use crate::fim::snapshot::Snapshot;
use crate::fim::types::{classify_severity, ChangeType, FimEvent, FimSummary};

/// Configuration for FIM engine
#[derive(Debug, Clone)]
pub struct FimConfig {
    /// Report newly created files
    pub report_created: bool,
    /// Report deleted files
    pub report_deleted: bool,
    /// Report modified files
    pub report_modified: bool,
    /// Report permission changes
    pub report_permissions: bool,
    /// Ignore patterns (glob-style substrings)
    pub ignore_patterns: Vec<String>,
}

impl Default for FimConfig {
    fn default() -> Self {
        Self {
            report_created: true,
            report_deleted: true,
            report_modified: true,
            report_permissions: true,
            ignore_patterns: vec![".fim-snapshot".to_string(), ".git".to_string()],
        }
    }
}

/// File Integrity Monitoring engine
pub struct FimEngine {
    config: FimConfig,
}

impl FimEngine {
    pub fn new(config: FimConfig) -> Self {
        Self { config }
    }

    /// Compare a baseline snapshot against the current filesystem state
    pub fn check(&self, baseline: &Snapshot, root: &Path) -> Result<FimSummary, String> {
        let current = Snapshot::capture(root, None)?;
        self.compare(baseline, &current)
    }

    /// Compare two snapshots
    pub fn compare(&self, baseline: &Snapshot, current: &Snapshot) -> Result<FimSummary, String> {
        let mut events = Vec::new();
        let mut created_count = 0;
        let mut modified_count = 0;
        let mut deleted_count = 0;
        let mut permissions_changed_count = 0;

        let baseline_paths: HashSet<&String> = baseline.paths().collect();
        let current_paths: HashSet<&String> = current.paths().collect();

        // Filter out ignored patterns
        let baseline_paths: HashSet<&String> = baseline_paths
            .into_iter()
            .filter(|p| !self.is_ignored(p))
            .collect();
        let current_paths: HashSet<&String> = current_paths
            .into_iter()
            .filter(|p| !self.is_ignored(p))
            .collect();

        // Detect deleted files (in baseline but not in current)
        if self.config.report_deleted {
            for path in baseline_paths.difference(&current_paths) {
                if let Some(old_state) = baseline.get(path) {
                    let severity = classify_severity(&ChangeType::Deleted, &old_state.path);
                    events.push(FimEvent {
                        change_type: ChangeType::Deleted,
                        path: old_state.path.clone(),
                        severity,
                        old_state: Some(old_state.clone()),
                        new_state: None,
                        description: format!("File deleted: {}", path),
                    });
                    deleted_count += 1;
                }
            }
        }

        // Detect created files (in current but not in baseline)
        if self.config.report_created {
            for path in current_paths.difference(&baseline_paths) {
                if let Some(new_state) = current.get(path) {
                    let severity = classify_severity(&ChangeType::Created, &new_state.path);
                    events.push(FimEvent {
                        change_type: ChangeType::Created,
                        path: new_state.path.clone(),
                        severity,
                        old_state: None,
                        new_state: Some(new_state.clone()),
                        description: format!("File created: {}", path),
                    });
                    created_count += 1;
                }
            }
        }

        // Detect modified files (in both, but different content)
        if self.config.report_modified || self.config.report_permissions {
            for path in baseline_paths.intersection(&current_paths) {
                let old_state = baseline.get(path).unwrap();
                let new_state = current.get(path).unwrap();

                // Check content modification
                if self.config.report_modified && old_state.sha256 != new_state.sha256 {
                    let severity = classify_severity(&ChangeType::Modified, &new_state.path);
                    events.push(FimEvent {
                        change_type: ChangeType::Modified,
                        path: new_state.path.clone(),
                        severity,
                        old_state: Some(old_state.clone()),
                        new_state: Some(new_state.clone()),
                        description: format!(
                            "File modified: {} (size: {} -> {})",
                            path, old_state.size, new_state.size
                        ),
                    });
                    modified_count += 1;
                }

                // Check permission changes
                if self.config.report_permissions
                    && old_state.permissions != new_state.permissions
                    && old_state.sha256 == new_state.sha256
                {
                    let severity =
                        classify_severity(&ChangeType::PermissionsChanged, &new_state.path);
                    events.push(FimEvent {
                        change_type: ChangeType::PermissionsChanged,
                        path: new_state.path.clone(),
                        severity,
                        old_state: Some(old_state.clone()),
                        new_state: Some(new_state.clone()),
                        description: format!(
                            "Permissions changed: {} ({} -> {})",
                            path,
                            format_permissions(old_state.permissions),
                            format_permissions(new_state.permissions)
                        ),
                    });
                    permissions_changed_count += 1;
                }
            }
        }

        Ok(FimSummary {
            baseline_file_count: baseline_paths.len(),
            current_file_count: current_paths.len(),
            total_changes: events.len(),
            created_count,
            modified_count,
            deleted_count,
            permissions_changed_count,
            events,
        })
    }

    /// Check if a path should be ignored
    fn is_ignored(&self, path: &str) -> bool {
        for pattern in &self.config.ignore_patterns {
            if path.contains(pattern) {
                return true;
            }
        }
        false
    }
}

/// Format Unix permissions as octal string
fn format_permissions(mode: u32) -> String {
    format!("{:o}", mode & 0o7777)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn setup_test_dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fim_engine_{}_{}_{}",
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
    fn test_no_changes() {
        let dir = setup_test_dir("t");
        fs::write(dir.join("file.txt"), "content").unwrap();

        let baseline = Snapshot::capture(&dir, None).unwrap();
        let engine = FimEngine::new(FimConfig::default());
        let summary = engine.check(&baseline, &dir).unwrap();

        assert!(summary.is_clean());
        assert_eq!(summary.total_changes, 0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_created_file() {
        let dir = setup_test_dir("t");
        fs::write(dir.join("original.txt"), "original").unwrap();

        let baseline = Snapshot::capture(&dir, None).unwrap();

        // Add a new file
        fs::write(dir.join("new_file.txt"), "new content").unwrap();

        let engine = FimEngine::new(FimConfig::default());
        let summary = engine.check(&baseline, &dir).unwrap();

        assert!(!summary.is_clean());
        assert_eq!(summary.created_count, 1);
        assert_eq!(summary.events[0].change_type, ChangeType::Created);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_modified_file() {
        let dir = setup_test_dir("t");
        fs::write(dir.join("file.txt"), "original content").unwrap();

        let baseline = Snapshot::capture(&dir, None).unwrap();

        // Modify the file
        fs::write(dir.join("file.txt"), "modified content").unwrap();

        let engine = FimEngine::new(FimConfig::default());
        let summary = engine.check(&baseline, &dir).unwrap();

        assert!(!summary.is_clean());
        assert_eq!(summary.modified_count, 1);
        assert_eq!(summary.events[0].change_type, ChangeType::Modified);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_detect_deleted_file() {
        let dir = setup_test_dir("t");
        fs::write(dir.join("file1.txt"), "content1").unwrap();
        fs::write(dir.join("file2.txt"), "content2").unwrap();

        let baseline = Snapshot::capture(&dir, None).unwrap();

        // Delete a file
        fs::remove_file(dir.join("file2.txt")).unwrap();

        let engine = FimEngine::new(FimConfig::default());
        let summary = engine.check(&baseline, &dir).unwrap();

        assert!(!summary.is_clean());
        assert_eq!(summary.deleted_count, 1);
        assert_eq!(summary.events[0].change_type, ChangeType::Deleted);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_compare_two_snapshots() {
        let dir = setup_test_dir("t");
        fs::write(dir.join("a.txt"), "aaa").unwrap();
        fs::write(dir.join("b.txt"), "bbb").unwrap();

        let baseline = Snapshot::capture(&dir, None).unwrap();

        // Modify a.txt, delete b.txt, add c.txt
        fs::write(dir.join("a.txt"), "modified").unwrap();
        fs::remove_file(dir.join("b.txt")).unwrap();
        fs::write(dir.join("c.txt"), "ccc").unwrap();

        let current = Snapshot::capture(&dir, None).unwrap();

        let engine = FimEngine::new(FimConfig::default());
        let summary = engine.compare(&baseline, &current).unwrap();

        assert_eq!(summary.modified_count, 1);
        assert_eq!(summary.deleted_count, 1);
        assert_eq!(summary.created_count, 1);
        assert_eq!(summary.total_changes, 3);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_ignore_patterns() {
        let dir = setup_test_dir("t");
        fs::write(dir.join("file.txt"), "content").unwrap();

        let baseline = Snapshot::capture(&dir, None).unwrap();

        // Add a file that matches ignore pattern
        fs::write(dir.join(".fim-snapshot"), "snapshot data").unwrap();

        let config = FimConfig {
            ignore_patterns: vec![".fim-snapshot".to_string()],
            ..FimConfig::default()
        };
        let engine = FimEngine::new(config);
        let summary = engine.check(&baseline, &dir).unwrap();

        // Should not report the ignored file
        assert!(summary.is_clean());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_format_permissions() {
        assert_eq!(format_permissions(0o100644), "644");
        assert_eq!(format_permissions(0o100755), "755");
        assert_eq!(format_permissions(0o40755), "755");
    }
}
