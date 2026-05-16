//! File state snapshot management

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::fim::types::FileState;
use crate::scanner::HashScanner;

/// Metadata about a snapshot
#[derive(Debug, Clone)]
pub struct SnapshotMetadata {
    /// When the snapshot was created
    pub created_at: u64,
    /// Root directory that was scanned
    pub root_path: String,
    /// Number of files in the snapshot
    pub file_count: usize,
    /// Optional label for the snapshot
    pub label: Option<String>,
}

/// A complete snapshot of file states for a directory tree
#[derive(Debug, Clone)]
pub struct Snapshot {
    pub metadata: SnapshotMetadata,
    /// Map: relative path -> file state
    pub files: HashMap<String, FileState>,
}

impl Snapshot {
    /// Create a new snapshot by scanning a directory
    pub fn capture(root: &Path, label: Option<String>) -> Result<Self, String> {
        let root = root
            .canonicalize()
            .map_err(|e| format!("Cannot resolve path: {}", e))?;

        let mut files = HashMap::new();
        let mut file_count = 0;

        Self::_walk_directory(&root, &root, &mut files, &mut file_count)?;

        let created_at = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();

        Ok(Self {
            metadata: SnapshotMetadata {
                created_at,
                root_path: root.display().to_string(),
                file_count,
                label,
            },
            files,
        })
    }

    /// Get a file state by relative path
    pub fn get(&self, rel_path: &str) -> Option<&FileState> {
        self.files.get(rel_path)
    }

    /// Get all relative paths
    pub fn paths(&self) -> impl Iterator<Item = &String> {
        self.files.keys()
    }

    /// Serialize snapshot to JSON string
    pub fn to_json(&self) -> Result<String, String> {
        // Simple JSON serialization without serde_json
        let mut json = String::from("{\n");

        // Metadata
        json.push_str("  \"metadata\": {\n");
        json.push_str(&format!(
            "    \"created_at\": {},\n",
            self.metadata.created_at
        ));
        json.push_str(&format!(
            "    \"root_path\": \"{}\",\n",
            escape_json_string(&self.metadata.root_path)
        ));
        json.push_str(&format!(
            "    \"file_count\": {},\n",
            self.metadata.file_count
        ));
        if let Some(label) = &self.metadata.label {
            json.push_str(&format!(
                "    \"label\": \"{}\",\n",
                escape_json_string(label)
            ));
        }
        json.push_str("  },\n");

        // Files
        json.push_str("  \"files\": {\n");
        let mut first = true;
        for (rel_path, state) in &self.files {
            if !first {
                json.push_str(",\n");
            }
            first = false;
            json.push_str(&format!("    \"{}\": {{\n", escape_json_string(rel_path)));
            json.push_str(&format!(
                "      \"path\": \"{}\",\n",
                escape_json_string(&state.path.display().to_string())
            ));
            json.push_str(&format!("      \"sha256\": \"{}\",\n", state.sha256));
            json.push_str(&format!("      \"sha3_256\": \"{}\",\n", state.sha3_256));
            json.push_str(&format!("      \"size\": {},\n", state.size));
            json.push_str(&format!("      \"mtime\": {},\n", state.mtime));
            json.push_str(&format!("      \"permissions\": {},\n", state.permissions));
            json.push_str(&format!(
                "      \"is_executable\": {},\n",
                state.is_executable
            ));
            json.push_str(&format!("      \"is_symlink\": {}\n", state.is_symlink));
            json.push_str("    }");
        }
        json.push_str("\n  }\n");
        json.push_str("}\n");

        Ok(json)
    }

    /// Deserialize snapshot from JSON string
    pub fn from_json(json: &str) -> Result<Self, String> {
        // Simple JSON parsing without serde_json
        let metadata = parse_snapshot_metadata(json)?;
        let files = parse_snapshot_files(json)?;

        Ok(Self { metadata, files })
    }

    /// Save snapshot to a file (optionally encrypted)
    pub fn save_to(&self, path: &Path, passphrase: Option<&[u8]>) -> Result<(), String> {
        let json = self.to_json()?;

        if let Some(pass) = passphrase {
            // Derive key from passphrase using Argon2id
            use scanner_crypto::generate_nonce;
            use scanner_crypto::kdf::Argon2id;
            use scanner_crypto::primitives::chacha20poly1305::xchacha20_poly1305_seal;
            use scanner_crypto::MemoryTier;

            // Fixed salt for snapshot encryption (passphrase is the secret)
            let salt = *b"fim-snapshot-slt"; // exactly 16 bytes
            let key = Argon2id::derive_key(pass, &salt, MemoryTier::Nano)
                .map_err(|e| format!("Key derivation failed: {}", e))?;

            let nonce = generate_nonce();

            // Encrypt: nonce || ciphertext || tag
            let encrypted = xchacha20_poly1305_seal(&key, &nonce, json.as_bytes(), b"");

            let mut output = Vec::with_capacity(24 + encrypted.len());
            output.extend_from_slice(&nonce);
            output.extend_from_slice(&encrypted);

            fs::write(path, &output).map_err(|e| format!("Write failed: {}", e))?;
        } else {
            fs::write(path, json.as_bytes()).map_err(|e| format!("Write failed: {}", e))?;
        }

        Ok(())
    }

    /// Load snapshot from a file (optionally decrypt)
    pub fn load_from(path: &Path, passphrase: Option<&[u8]>) -> Result<Self, String> {
        let data = fs::read(path).map_err(|e| format!("Read failed: {}", e))?;

        let json = if let Some(pass) = passphrase {
            use scanner_crypto::kdf::Argon2id;
            use scanner_crypto::primitives::chacha20poly1305::xchacha20_poly1305_open;
            use scanner_crypto::MemoryTier;

            if data.len() < 24 {
                return Err("Encrypted snapshot too short".to_string());
            }

            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&data[..24]);
            let ciphertext = &data[24..];

            let salt = *b"fim-snapshot-slt";
            let key = Argon2id::derive_key(pass, &salt, MemoryTier::Nano)
                .map_err(|e| format!("Key derivation failed: {}", e))?;

            let plaintext = xchacha20_poly1305_open(&key, &nonce, ciphertext, b"")
                .map_err(|e| format!("Decryption failed: {}", e))?;

            String::from_utf8(plaintext).map_err(|e| format!("Invalid UTF-8: {}", e))?
        } else {
            String::from_utf8(data).map_err(|e| format!("Invalid UTF-8: {}", e))?
        };

        Self::from_json(&json)
    }

    fn _walk_directory(
        root: &Path,
        dir: &Path,
        files: &mut HashMap<String, FileState>,
        count: &mut usize,
    ) -> Result<(), String> {
        // Skip common non-project directories
        let skip_dirs = [
            ".git",
            "node_modules",
            "__pycache__",
            ".venv",
            "venv",
            "target",
            "dist",
            "build",
            ".cache",
        ];

        let entries = fs::read_dir(dir).map_err(|e| format!("Cannot read {:?}: {}", dir, e))?;

        for entry in entries {
            let entry = entry.map_err(|e| format!("Error reading entry: {}", e))?;
            let path = entry.path();

            if path.is_dir() {
                let dir_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
                if skip_dirs.contains(&dir_name) {
                    continue;
                }
                Self::_walk_directory(root, &path, files, count)?;
            } else if path.is_file() {
                match capture_file_state(&path, root) {
                    Ok(state) => {
                        let rel_path = path
                            .strip_prefix(root)
                            .unwrap_or(&path)
                            .to_string_lossy()
                            .to_string();
                        files.insert(rel_path, state);
                        *count += 1;
                    }
                    Err(_) => {
                        // Skip files we can't read (permissions, etc.)
                    }
                }
            }
        }

        Ok(())
    }
}

/// Capture the state of a single file
pub fn capture_file_state(path: &Path, _root: &Path) -> Result<FileState, String> {
    let metadata = fs::metadata(path).map_err(|e| format!("Cannot stat {:?}: {}", path, e))?;

    let data = fs::read(path).map_err(|e| format!("Cannot read {:?}: {}", path, e))?;
    let sha256 = HashScanner::sha256_hex(&data);
    let sha3_256 = HashScanner::sha3_256_hex(&data);

    let mtime = metadata
        .modified()
        .unwrap_or(SystemTime::UNIX_EPOCH)
        .duration_since(UNIX_EPOCH)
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

/// Simple JSON string escaping
fn escape_json_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

/// Parse snapshot metadata from JSON
fn parse_snapshot_metadata(json: &str) -> Result<SnapshotMetadata, String> {
    let created_at = extract_json_number(json, "created_at")?;
    let root_path = extract_json_string(json, "root_path")?;
    let file_count = extract_json_number(json, "file_count")? as usize;

    // Label is optional
    let label = extract_json_string_optional(json, "label");

    Ok(SnapshotMetadata {
        created_at,
        root_path,
        file_count,
        label,
    })
}

/// Parse file states from JSON
fn parse_snapshot_files(json: &str) -> Result<HashMap<String, FileState>, String> {
    let mut files = HashMap::new();

    // Find the "files" section
    let files_start = json.find("\"files\":").ok_or("Missing files section")?;
    let content = &json[files_start..];

    // Find each file entry by looking for path patterns
    // This is a simplified parser - works for our generated JSON format
    let mut pos = 0;
    while let Some(rel_start) = content[pos..].find("      \"path\": \"") {
        let abs_pos = pos + rel_start;
        let value_start = abs_pos + "      \"path\": \"".len();

        // Find end of path string
        let mut end_pos = value_start;
        let mut escaped = false;
        for (i, c) in content[value_start..].char_indices() {
            if escaped {
                escaped = false;
                continue;
            }
            if c == '\\' {
                escaped = true;
                continue;
            }
            if c == '"' {
                end_pos = value_start + i;
                break;
            }
        }

        let file_path = &content[value_start..end_pos];

        // Extract the relative path (key) for this entry
        // Look backwards for the key
        let key_search = &content[..abs_pos];
        let mut key_end = 0;
        let mut key_start = 0;
        let mut found_first = false;
        for (i, c) in key_search.chars().rev().enumerate() {
            let pos = key_search.len() - 1 - i;
            if c == '"' {
                if !found_first {
                    key_end = pos;
                    found_first = true;
                } else {
                    key_start = pos + 1;
                    break;
                }
            }
        }

        let rel_path = if key_start < key_end {
            unescape_json_string(&key_search[key_start..key_end])
        } else {
            file_path.to_string()
        };

        // Extract fields for this file
        let entry_end = content[abs_pos..]
            .find("    }")
            .unwrap_or(content.len() - abs_pos)
            + abs_pos;
        let entry = &content[abs_pos..entry_end];

        let sha256 = extract_json_string(entry, "sha256").unwrap_or_default();
        let sha3_256 = extract_json_string(entry, "sha3_256").unwrap_or_default();
        let size = extract_json_number(entry, "size").unwrap_or(0);
        let mtime = extract_json_number(entry, "mtime").unwrap_or(0);
        let permissions = extract_json_number(entry, "permissions").unwrap_or(0) as u32;
        let is_executable = extract_json_bool(entry, "is_executable").unwrap_or(false);
        let is_symlink = extract_json_bool(entry, "is_symlink").unwrap_or(false);

        files.insert(
            rel_path,
            FileState {
                path: PathBuf::from(file_path),
                sha256,
                sha3_256,
                size,
                mtime,
                permissions,
                is_executable,
                is_symlink,
            },
        );

        pos = entry_end + 1;
    }

    Ok(files)
}

fn extract_json_string(json: &str, key: &str) -> Result<String, String> {
    let search = format!("\"{}\": \"", key);
    let start = json.find(&search).ok_or(format!("Missing key: {}", key))?;
    let value_start = start + search.len();

    let mut end = value_start;
    let mut escaped = false;
    for (i, c) in json[value_start..].char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if c == '\\' {
            escaped = true;
            continue;
        }
        if c == '"' {
            end = value_start + i;
            break;
        }
    }

    Ok(unescape_json_string(&json[value_start..end]))
}

fn extract_json_string_optional(json: &str, key: &str) -> Option<String> {
    extract_json_string(json, key).ok()
}

fn extract_json_number(json: &str, key: &str) -> Result<u64, String> {
    let search = format!("\"{}\": ", key);
    let start = json.find(&search).ok_or(format!("Missing key: {}", key))?;
    let value_start = start + search.len();

    let end = json[value_start..]
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(json.len() - value_start)
        + value_start;

    json[value_start..end]
        .parse()
        .map_err(|e| format!("Invalid number: {}", e))
}

fn extract_json_bool(json: &str, key: &str) -> Option<bool> {
    let search = format!("\"{}\": ", key);
    let start = json.find(&search)?;
    let value_start = start + search.len();

    if json[value_start..].starts_with("true") {
        Some(true)
    } else if json[value_start..].starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn unescape_json_string(s: &str) -> String {
    s.replace("\\\"", "\"")
        .replace("\\\\", "\\")
        .replace("\\n", "\n")
        .replace("\\r", "\r")
        .replace("\\t", "\t")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn setup_test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "fim_test_{}_{}_{}",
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
    fn test_capture_snapshot() {
        let dir = setup_test_dir("t");
        fs::write(dir.join("file1.txt"), "hello world").unwrap();
        fs::write(dir.join("file2.txt"), "test content").unwrap();

        let snapshot = Snapshot::capture(&dir, Some("test".to_string())).unwrap();
        assert_eq!(snapshot.metadata.file_count, 2);
        assert_eq!(snapshot.metadata.label, Some("test".into()));
        assert!(snapshot.files.contains_key("file1.txt"));
        assert!(snapshot.files.contains_key("file2.txt"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_capture_skips_git() {
        let dir = setup_test_dir("t");
        fs::write(dir.join("file.txt"), "content").unwrap();
        let git_dir = dir.join(".git");
        fs::create_dir_all(&git_dir).unwrap();
        fs::write(git_dir.join("config"), "[core]").unwrap();

        let snapshot = Snapshot::capture(&dir, None).unwrap();
        assert_eq!(snapshot.metadata.file_count, 1);
        assert!(!snapshot.files.contains_key(".git/config"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_snapshot_json_roundtrip() {
        let dir = setup_test_dir("t");
        fs::write(dir.join("test.txt"), "hello").unwrap();

        let snapshot = Snapshot::capture(&dir, Some("roundtrip".to_string())).unwrap();
        let json = snapshot.to_json().unwrap();
        let restored = Snapshot::from_json(&json).unwrap();

        assert_eq!(restored.metadata.file_count, snapshot.metadata.file_count);
        assert_eq!(restored.metadata.label, snapshot.metadata.label);
        assert_eq!(restored.files.len(), snapshot.files.len());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_snapshot_save_load() {
        let dir = setup_test_dir("t");
        let snap_path = dir.join("snapshot.json");
        fs::write(dir.join("file.txt"), "content").unwrap();

        let snapshot = Snapshot::capture(&dir, Some("save_test".to_string())).unwrap();
        snapshot.save_to(&snap_path, None).unwrap();

        let loaded = Snapshot::load_from(&snap_path, None).unwrap();
        assert_eq!(loaded.metadata.file_count, 1); // only file.txt was present at capture time
        assert!(loaded.files.contains_key("file.txt"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_capture_file_state() {
        let dir = setup_test_dir("t");
        let file = dir.join("test.txt");
        fs::write(&file, "hello world").unwrap();

        let state = capture_file_state(&file, &dir).unwrap();
        assert_eq!(state.size, 11);
        assert!(!state.sha256.is_empty());
        assert!(!state.sha3_256.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}
