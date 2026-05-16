//! Signature/pattern-based scanning
//!
//! Uses Aho-Corasick for multi-pattern matching (like ClamAV's cli_ac_scanbuff)

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};

/// A single signature pattern
#[derive(Debug, Clone)]
pub struct Signature {
    pub name: String,
    pub pattern: Vec<u8>,
    pub severity: u8,
}

/// Signature scanner - matches byte patterns against file content
pub struct SignatureScanner {
    ac: AhoCorasick,
    signatures: Vec<Signature>,
}

impl SignatureScanner {
    pub fn new() -> Self {
        Self {
            ac: AhoCorasickBuilder::new()
                .build(&[] as &[&[u8]])
                .expect("empty patterns"),
            signatures: Vec::new(),
        }
    }

    /// Add a signature pattern
    pub fn add_signature(&mut self, name: &str, pattern: &[u8], severity: u8) {
        let sig = Signature {
            name: name.to_string(),
            pattern: pattern.to_vec(),
            severity,
        };
        self.signatures.push(sig);
        // Rebuild Aho-Corasick automaton
        let patterns: Vec<&[u8]> = self
            .signatures
            .iter()
            .map(|s| s.pattern.as_slice())
            .collect();
        self.ac = AhoCorasickBuilder::new()
            .build(&patterns)
            .expect("valid patterns");
    }

    /// Load signatures from a file (one pattern per line)
    /// Format: `name:hex_pattern:severity`
    pub fn load_signatures(&mut self, path: &str) -> std::io::Result<usize> {
        let content = std::fs::read_to_string(path)?;
        let mut count = 0;
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let parts: Vec<&str> = line.splitn(3, ':').collect();
            if parts.len() < 3 {
                continue;
            }
            let name = parts[0].trim();
            if let Ok(pattern) = hex::decode(parts[1].trim()) {
                let severity: u8 = parts[2].trim().parse().unwrap_or(50);
                self.add_signature(name, &pattern, severity);
                count += 1;
            }
        }
        Ok(count)
    }

    /// Scan data for matching signatures
    /// Returns list of (signature_name, severity) matches
    pub fn scan(&self, data: &[u8]) -> Vec<(String, u8)> {
        let mut matches = Vec::new();
        for mat in self.ac.find_overlapping_iter(data) {
            let sig = &self.signatures[mat.pattern()];
            matches.push((sig.name.clone(), sig.severity));
        }
        matches
    }

    pub fn signature_count(&self) -> usize {
        self.signatures.len()
    }
}

impl Default for SignatureScanner {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_signature_match() {
        let mut scanner = SignatureScanner::new();
        scanner.add_signature("Test.EICAR", b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR", 100);

        let data = b"some prefix X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR some suffix";
        let matches = scanner.scan(data);

        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].0, "Test.EICAR");
        assert_eq!(matches[0].1, 100);
    }

    #[test]
    fn test_no_match() {
        let mut scanner = SignatureScanner::new();
        scanner.add_signature("Test.Sig", b"deadbeef", 50);

        let data = b"clean file content with no malware";
        let matches = scanner.scan(data);

        assert!(matches.is_empty());
    }

    #[test]
    fn test_multiple_matches() {
        let mut scanner = SignatureScanner::new();
        scanner.add_signature("Sig.A", b"AAAA", 30);
        scanner.add_signature("Sig.B", b"BBBB", 60);

        let data = b"some AAAA content and BBBB more";
        let matches = scanner.scan(data);

        assert_eq!(matches.len(), 2);
    }

    #[test]
    fn test_empty_scanner() {
        let scanner = SignatureScanner::new();
        let matches = scanner.scan(b"anything");
        assert!(matches.is_empty());
    }
}
