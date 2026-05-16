//! Hash-based threat database

use std::collections::HashMap;

/// In-memory hash-to-threat-name lookup table
pub struct HashDatabase {
    hashes: HashMap<String, String>,
}

impl HashDatabase {
    pub fn new() -> Self {
        Self {
            hashes: HashMap::new(),
        }
    }

    /// Insert a hash with its threat name
    pub fn insert(&mut self, hash: &str, name: &str) {
        self.hashes.insert(hash.to_lowercase(), name.to_string());
    }

    /// Look up a hash, returning the threat name if found
    pub fn lookup(&self, hash: &str) -> Option<String> {
        self.hashes.get(&hash.to_lowercase()).cloned()
    }

    /// Number of hashes in the database
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }
}

impl Default for HashDatabase {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_insert_and_lookup() {
        let mut db = HashDatabase::new();
        db.insert("abc123", "Test.Malware");
        assert_eq!(db.lookup("abc123"), Some("Test.Malware".to_string()));
    }

    #[test]
    fn test_case_insensitive() {
        let mut db = HashDatabase::new();
        db.insert("ABC123", "Test.Malware");
        assert_eq!(db.lookup("abc123"), Some("Test.Malware".to_string()));
    }

    #[test]
    fn test_not_found() {
        let db = HashDatabase::new();
        assert_eq!(db.lookup("nonexistent"), None);
    }
}
