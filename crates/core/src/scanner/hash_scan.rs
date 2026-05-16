//! Hash-based scanning against known threat databases

use scanner_crypto::primitives::sha3;
use sha2::{Digest, Sha256};

use crate::database::HashDatabase;

/// Hash scanner - checks file hashes against known threat databases
pub struct HashScanner {
    db: HashDatabase,
}

impl HashScanner {
    pub fn new(db: HashDatabase) -> Self {
        Self { db }
    }

    /// Scan data by computing SHA256 and SHA3-256 hashes
    /// Returns (sha256_hex, sha3_256_hex, threat_name_if_found)
    pub fn scan(&self, data: &[u8]) -> (String, String, Option<String>) {
        let sha256_hex = Self::sha256_hex(data);
        let sha3_256_hex = Self::sha3_256_hex(data);

        let threat = self
            .db
            .lookup(&sha256_hex)
            .or_else(|| self.db.lookup(&sha3_256_hex));

        (sha256_hex, sha3_256_hex, threat)
    }

    pub fn sha256_hex(data: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(data);
        hex::encode(hasher.finalize())
    }

    pub fn sha3_256_hex(data: &[u8]) -> String {
        hex::encode(sha3::sha3_256(data))
    }

    /// Load threat hashes from a file (one hex hash per line, optionally with threat name)
    /// Format: `hash` or `hash:threat_name`
    pub fn load_signatures(&mut self, path: &str) -> std::io::Result<usize> {
        let content = std::fs::read_to_string(path)?;
        let mut count = 0;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.splitn(2, ':').collect();
            let hash = parts[0].trim().to_lowercase();
            let name = parts
                .get(1)
                .map(|s| s.trim().to_string())
                .unwrap_or_else(|| "HashMatch".into());
            self.db.insert(&hash, &name);
            count += 1;
        }
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sha256_known() {
        // SHA256 of empty string
        let hex = HashScanner::sha256_hex(b"");
        assert_eq!(
            hex,
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn test_sha3_256_known() {
        // SHA3-256 of empty string
        let hex = HashScanner::sha3_256_hex(b"");
        assert_eq!(
            hex,
            "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
        );
    }

    #[test]
    fn test_hash_scan_match() {
        let mut db = HashDatabase::new();
        let test_hash = HashScanner::sha256_hex(b"malware_payload");
        db.insert(&test_hash, "Test.Malware");

        let scanner = HashScanner::new(db);
        let (sha256, sha3, threat) = scanner.scan(b"malware_payload");

        assert_eq!(sha256, test_hash);
        assert_eq!(threat, Some("Test.Malware".to_string()));
    }

    #[test]
    fn test_hash_scan_no_match() {
        let db = HashDatabase::new();
        let scanner = HashScanner::new(db);
        let (_, _, threat) = scanner.scan(b"clean_file");
        assert_eq!(threat, None);
    }
}
