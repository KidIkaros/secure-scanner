//! Core types for File Integrity Monitoring

use std::fmt;
use std::path::PathBuf;

/// Severity of a file change event
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FimSeverity {
    Info,
    Warning,
    High,
    Critical,
}

impl fmt::Display for FimSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FimSeverity::Info => write!(f, "INFO"),
            FimSeverity::Warning => write!(f, "WARNING"),
            FimSeverity::High => write!(f, "HIGH"),
            FimSeverity::Critical => write!(f, "CRITICAL"),
        }
    }
}

/// Type of file change detected
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChangeType {
    /// New file created
    Created,
    /// File content modified
    Modified,
    /// File deleted
    Deleted,
    /// File permissions changed
    PermissionsChanged,
    /// File ownership changed
    OwnershipChanged,
    /// File renamed/moved
    Renamed { old_path: PathBuf },
    /// File size changed without content hash change (sparse file, etc.)
    MetadataChanged,
}

impl fmt::Display for ChangeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ChangeType::Created => write!(f, "CREATED"),
            ChangeType::Modified => write!(f, "MODIFIED"),
            ChangeType::Deleted => write!(f, "DELETED"),
            ChangeType::PermissionsChanged => write!(f, "PERMISSIONS_CHANGED"),
            ChangeType::OwnershipChanged => write!(f, "OWNERSHIP_CHANGED"),
            ChangeType::Renamed { .. } => write!(f, "RENAMED"),
            ChangeType::MetadataChanged => write!(f, "METADATA_CHANGED"),
        }
    }
}

/// State of a single file at a point in time
#[derive(Debug, Clone)]
pub struct FileState {
    pub path: PathBuf,
    /// SHA256 hash of file content
    pub sha256: String,
    /// SHA3-256 hash of file content
    pub sha3_256: String,
    /// File size in bytes
    pub size: u64,
    /// Modification timestamp (Unix epoch seconds)
    pub mtime: u64,
    /// File permissions (Unix mode bits)
    pub permissions: u32,
    /// Whether the file is executable
    pub is_executable: bool,
    /// Whether the file is a symlink
    pub is_symlink: bool,
}

impl PartialEq for FileState {
    fn eq(&self, other: &Self) -> bool {
        self.path == other.path && self.sha256 == other.sha256
    }
}

impl FileState {
    /// Capture the current state of a file at the given path
    pub fn from_path(path: &std::path::Path) -> Result<Self, String> {
        use std::fs;
        use std::time::SystemTime;

        let metadata = fs::metadata(path).map_err(|e| format!("Cannot stat {:?}: {}", path, e))?;

        let data = fs::read(path).map_err(|e| format!("Cannot read {:?}: {}", path, e))?;
        let sha256 = crate::scanner::HashScanner::sha256_hex(&data);
        let sha3_256 = crate::scanner::HashScanner::sha3_256_hex(&data);

        let mtime = metadata
            .modified()
            .unwrap_or(SystemTime::UNIX_EPOCH)
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        #[cfg(unix)]
        let permissions = {
            use std::os::unix::fs::PermissionsExt;
            metadata.permissions().mode()
        };
        #[cfg(not(unix))]
        let permissions = 0;

        let is_executable = path.extension().is_some_and(|ext| {
            matches!(
                ext.to_string_lossy().as_ref(),
                "sh" | "bash" | "exe" | "bat" | "cmd" | "ps1" | "py" | "rb" | "pl"
            )
        });

        let is_symlink = path
            .symlink_metadata()
            .is_ok_and(|m| m.file_type().is_symlink());

        Ok(FileState {
            path: path.to_path_buf(),
            sha256,
            sha3_256,
            size: metadata.len(),
            mtime,
            permissions,
            is_executable,
            is_symlink,
        })
    }
}

/// A single file change event
#[derive(Debug, Clone)]
pub struct FimEvent {
    pub change_type: ChangeType,
    pub path: PathBuf,
    pub severity: FimSeverity,
    pub old_state: Option<FileState>,
    pub new_state: Option<FileState>,
    pub description: String,
}

/// Summary of FIM check results
#[derive(Debug, Clone)]
pub struct FimSummary {
    pub baseline_file_count: usize,
    pub current_file_count: usize,
    pub total_changes: usize,
    pub created_count: usize,
    pub modified_count: usize,
    pub deleted_count: usize,
    pub permissions_changed_count: usize,
    pub events: Vec<FimEvent>,
}

impl FimSummary {
    /// Determine the overall severity of the FIM check
    pub fn overall_severity(&self) -> FimSeverity {
        self.events
            .iter()
            .map(|e| e.severity)
            .max()
            .unwrap_or(FimSeverity::Info)
    }

    /// Whether any changes were detected
    pub fn is_clean(&self) -> bool {
        self.events.is_empty()
    }

    /// Whether any critical changes were detected
    pub fn has_critical(&self) -> bool {
        self.events
            .iter()
            .any(|e| e.severity == FimSeverity::Critical)
    }
}

/// Determine severity for a change type based on file path
pub fn classify_severity(change: &ChangeType, path: &std::path::Path) -> FimSeverity {
    let path_str = path.to_string_lossy();

    // Critical paths
    let critical_patterns = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/ssh/sshd_config",
    ];
    let critical_extensions = [".so", ".dll", ".dylib", ".ko", ".sys"];

    // High-risk paths
    let high_patterns = [
        "/etc/",
        "/usr/bin/",
        "/usr/sbin/",
        "/usr/lib/",
        "/boot/",
        "/sbin/",
    ];
    let high_extensions = [".exe", ".bat", ".cmd", ".ps1", ".sh"];

    // Check critical
    for pattern in &critical_patterns {
        if path_str.contains(pattern) {
            return FimSeverity::Critical;
        }
    }
    for ext in &critical_extensions {
        if path_str.ends_with(ext) {
            return FimSeverity::Critical;
        }
    }

    // Check high
    for pattern in &high_patterns {
        if path_str.contains(pattern) {
            return FimSeverity::High;
        }
    }
    for ext in &high_extensions {
        if path_str.ends_with(ext) {
            return FimSeverity::High;
        }
    }

    // Base severity on change type
    match change {
        ChangeType::Deleted => FimSeverity::Warning,
        ChangeType::Modified => FimSeverity::Warning,
        ChangeType::Created => FimSeverity::Info,
        ChangeType::PermissionsChanged => FimSeverity::Warning,
        ChangeType::OwnershipChanged => FimSeverity::Warning,
        ChangeType::Renamed { .. } => FimSeverity::Info,
        ChangeType::MetadataChanged => FimSeverity::Info,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_severity_display() {
        assert_eq!(FimSeverity::Info.to_string(), "INFO");
        assert_eq!(FimSeverity::Warning.to_string(), "WARNING");
        assert_eq!(FimSeverity::High.to_string(), "HIGH");
        assert_eq!(FimSeverity::Critical.to_string(), "CRITICAL");
    }

    #[test]
    fn test_change_type_display() {
        assert_eq!(ChangeType::Created.to_string(), "CREATED");
        assert_eq!(ChangeType::Modified.to_string(), "MODIFIED");
        assert_eq!(ChangeType::Deleted.to_string(), "DELETED");
        assert_eq!(
            ChangeType::Renamed {
                old_path: PathBuf::from("/old")
            }
            .to_string(),
            "RENAMED"
        );
    }

    #[test]
    fn test_classify_severity_critical_paths() {
        assert_eq!(
            classify_severity(
                &ChangeType::Modified,
                PathBuf::from("/etc/passwd").as_path()
            ),
            FimSeverity::Critical
        );
        assert_eq!(
            classify_severity(
                &ChangeType::Modified,
                PathBuf::from("/etc/shadow").as_path()
            ),
            FimSeverity::Critical
        );
        assert_eq!(
            classify_severity(
                &ChangeType::Modified,
                PathBuf::from("/usr/lib/libc.so").as_path()
            ),
            FimSeverity::Critical
        );
    }

    #[test]
    fn test_classify_severity_high_paths() {
        assert_eq!(
            classify_severity(
                &ChangeType::Modified,
                PathBuf::from("/usr/bin/test").as_path()
            ),
            FimSeverity::High
        );
        assert_eq!(
            classify_severity(
                &ChangeType::Modified,
                PathBuf::from("/boot/vmlinuz").as_path()
            ),
            FimSeverity::High
        );
        assert_eq!(
            classify_severity(
                &ChangeType::Modified,
                PathBuf::from("/home/user/script.sh").as_path()
            ),
            FimSeverity::High
        );
    }

    #[test]
    fn test_classify_severity_default() {
        assert_eq!(
            classify_severity(
                &ChangeType::Modified,
                PathBuf::from("/home/user/doc.txt").as_path()
            ),
            FimSeverity::Warning
        );
        assert_eq!(
            classify_severity(
                &ChangeType::Created,
                PathBuf::from("/tmp/newfile").as_path()
            ),
            FimSeverity::Info
        );
    }

    #[test]
    fn test_summary_overall_severity() {
        let summary = FimSummary {
            baseline_file_count: 10,
            current_file_count: 11,
            total_changes: 1,
            created_count: 1,
            modified_count: 0,
            deleted_count: 0,
            permissions_changed_count: 0,
            events: vec![FimEvent {
                change_type: ChangeType::Created,
                path: PathBuf::from("/tmp/test"),
                severity: FimSeverity::Info,
                old_state: None,
                new_state: None,
                description: "test".into(),
            }],
        };
        assert_eq!(summary.overall_severity(), FimSeverity::Info);
    }

    #[test]
    fn test_summary_is_clean() {
        let clean = FimSummary {
            baseline_file_count: 5,
            current_file_count: 5,
            total_changes: 0,
            created_count: 0,
            modified_count: 0,
            deleted_count: 0,
            permissions_changed_count: 0,
            events: vec![],
        };
        assert!(clean.is_clean());

        let dirty = FimSummary {
            baseline_file_count: 5,
            current_file_count: 6,
            total_changes: 1,
            created_count: 1,
            modified_count: 0,
            deleted_count: 0,
            permissions_changed_count: 0,
            events: vec![FimEvent {
                change_type: ChangeType::Created,
                path: PathBuf::from("/tmp/test"),
                severity: FimSeverity::Info,
                old_state: None,
                new_state: None,
                description: "test".into(),
            }],
        };
        assert!(!dirty.is_clean());
    }

    #[test]
    fn test_file_state_equality() {
        let a = FileState {
            path: PathBuf::from("/test"),
            sha256: "abc".into(),
            sha3_256: "def".into(),
            size: 100,
            mtime: 12345,
            permissions: 0o644,
            is_executable: false,
            is_symlink: false,
        };
        let b = FileState {
            path: PathBuf::from("/test"),
            sha256: "abc".into(),
            sha3_256: "xyz".into(), // different
            size: 200,              // different
            mtime: 99999,           // different
            permissions: 0o755,     // different
            is_executable: true,    // different
            is_symlink: false,
        };
        // Equal because path and sha256 match
        assert_eq!(a, b);
    }
}
