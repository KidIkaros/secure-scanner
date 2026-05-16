//! Typosquatting detector
//!
//! Detects lookalike package names that may be malicious typosquats.
//! Uses Levenshtein distance, common substitution patterns, and known
//! legitimate package lists.

use crate::supply_chain::types::{Dependency, Ecosystem, RiskLevel, SupplyChainFinding};

/// Known legitimate packages per ecosystem (curated list of popular packages)
fn known_packages() -> Vec<(Ecosystem, &'static str)> {
    vec![
        // npm
        (Ecosystem::Npm, "lodash"),
        (Ecosystem::Npm, "express"),
        (Ecosystem::Npm, "react"),
        (Ecosystem::Npm, "axios"),
        (Ecosystem::Npm, "webpack"),
        (Ecosystem::Npm, "babel-core"),
        (Ecosystem::Npm, "typescript"),
        (Ecosystem::Npm, "eslint"),
        (Ecosystem::Npm, "prettier"),
        (Ecosystem::Npm, "jest"),
        (Ecosystem::Npm, "moment"),
        (Ecosystem::Npm, "chalk"),
        (Ecosystem::Npm, "request"),
        (Ecosystem::Npm, "underscore"),
        (Ecosystem::Npm, "async"),
        (Ecosystem::Npm, "commander"),
        (Ecosystem::Npm, "debug"),
        (Ecosystem::Npm, "minimist"),
        (Ecosystem::Npm, "semver"),
        (Ecosystem::Npm, "uuid"),
        // pip
        (Ecosystem::Pip, "requests"),
        (Ecosystem::Pip, "flask"),
        (Ecosystem::Pip, "django"),
        (Ecosystem::Pip, "numpy"),
        (Ecosystem::Pip, "pandas"),
        (Ecosystem::Pip, "pillow"),
        (Ecosystem::Pip, "sqlalchemy"),
        (Ecosystem::Pip, "setuptools"),
        (Ecosystem::Pip, "pip"),
        (Ecosystem::Pip, "jinja2"),
        (Ecosystem::Pip, "cryptography"),
        (Ecosystem::Pip, "boto3"),
        (Ecosystem::Pip, "pytest"),
        // cargo
        (Ecosystem::Cargo, "serde"),
        (Ecosystem::Cargo, "tokio"),
        (Ecosystem::Cargo, "rand"),
        (Ecosystem::Cargo, "clap"),
        (Ecosystem::Cargo, "reqwest"),
        (Ecosystem::Cargo, "serde_json"),
        (Ecosystem::Cargo, "regex"),
        (Ecosystem::Cargo, "log"),
        (Ecosystem::Cargo, "chrono"),
        (Ecosystem::Cargo, "anyhow"),
    ]
}

/// Typosquatting detection result
#[derive(Debug, Clone)]
pub struct TyposquatMatch {
    pub suspicious_name: String,
    pub legitimate_name: String,
    pub ecosystem: Ecosystem,
    pub technique: TyposquatTechnique,
    pub confidence: u8, // 0-100
}

/// Typosquatting techniques
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TyposquatTechnique {
    /// Character substitution (l -> 1, o -> 0, etc.)
    CharSubstitution,
    /// Missing character (express -> expre ss)
    MissingChar,
    /// Extra character (express -> expresss)
    ExtraChar,
    /// Character swap (express -> expr ess)
    CharSwap,
    /// Hyphenation (lodash -> lodash, lodash-js)
    Hyphenation,
    /// Namespace confusion (@types/lodash vs lodash)
    NamespaceConfusion,
    /// Similar sounding name
    PhoneticSimilar,
}

/// Detector for typosquatting packages
pub struct TyposquatDetector {
    known: Vec<(Ecosystem, String)>,
}

impl TyposquatDetector {
    pub fn new() -> Self {
        Self {
            known: known_packages()
                .into_iter()
                .map(|(eco, name)| (eco, name.to_string()))
                .collect(),
        }
    }

    /// Add additional known packages to the detector
    pub fn add_known(&mut self, ecosystem: Ecosystem, name: String) {
        self.known.push((ecosystem, name));
    }

    /// Check a single dependency for typosquatting
    pub fn check(&self, dep: &Dependency) -> Option<TyposquatMatch> {
        let candidates: Vec<_> = self
            .known
            .iter()
            .filter(|(eco, _)| *eco == dep.ecosystem)
            .collect();

        let mut best_match: Option<TyposquatMatch> = None;

        for (_, known_name) in &candidates {
            if let Some(technique) = detect_typosquat(&dep.name, known_name) {
                let confidence = calculate_confidence(&dep.name, known_name, &technique);
                if confidence >= 60 {
                    let current = TyposquatMatch {
                        suspicious_name: dep.name.clone(),
                        legitimate_name: known_name.clone(),
                        ecosystem: dep.ecosystem.clone(),
                        technique,
                        confidence,
                    };

                    if best_match
                        .as_ref()
                        .is_none_or(|b| current.confidence > b.confidence)
                    {
                        best_match = Some(current);
                    }
                }
            }
        }

        best_match
    }

    /// Scan a list of dependencies for typosquatting
    pub fn scan_dependencies(&self, deps: &[Dependency]) -> Vec<SupplyChainFinding> {
        let mut findings = Vec::new();

        for dep in deps {
            if let Some(typosquat) = self.check(dep) {
                let level = if typosquat.confidence >= 85 {
                    RiskLevel::Critical
                } else if typosquat.confidence >= 70 {
                    RiskLevel::High
                } else {
                    RiskLevel::Medium
                };

                findings.push(SupplyChainFinding {
                    title: format!(
                        "Possible typosquat: '{}' may be impersonating '{}'",
                        typosquat.suspicious_name, typosquat.legitimate_name
                    ),
                    description: format!(
                        "Package '{}' uses {:?} technique to mimic '{}'. Confidence: {}%",
                        typosquat.suspicious_name,
                        typosquat.technique,
                        typosquat.legitimate_name,
                        typosquat.confidence
                    ),
                    level,
                    dependency_name: dep.name.clone(),
                    ecosystem: dep.ecosystem.clone(),
                    cve_id: None,
                    advisory_url: None,
                    recommendation: format!(
                        "Verify this is the intended package. The legitimate package is '{}'.",
                        typosquat.legitimate_name
                    ),
                });
            }
        }

        findings
    }
}

impl Default for TyposquatDetector {
    fn default() -> Self {
        Self::new()
    }
}

/// Detect if `candidate` is a typosquat of `legitimate`
fn detect_typosquat(candidate: &str, legitimate: &str) -> Option<TyposquatTechnique> {
    if candidate == legitimate {
        return None; // Exact match, not a typosquat
    }

    // Check character substitution
    if check_char_substitution(candidate, legitimate) {
        return Some(TyposquatTechnique::CharSubstitution);
    }

    // Check missing character
    if check_missing_char(candidate, legitimate) {
        return Some(TyposquatTechnique::MissingChar);
    }

    // Check extra character
    if check_extra_char(candidate, legitimate) {
        return Some(TyposquatTechnique::ExtraChar);
    }

    // Check character swap
    if check_char_swap(candidate, legitimate) {
        return Some(TyposquatTechnique::CharSwap);
    }

    // Check hyphenation
    if check_hyphenation(candidate, legitimate) {
        return Some(TyposquatTechnique::Hyphenation);
    }

    // Check Levenshtein distance as fallback
    let distance = levenshtein(candidate, legitimate);
    if distance <= 2 && distance > 0 && candidate.len().max(legitimate.len()) >= 4 {
        return Some(TyposquatTechnique::CharSubstitution);
    }

    None
}

/// Common character substitutions used in typosquatting
const SUBSTITUTIONS: &[(char, char)] = &[
    ('l', '1'),
    ('1', 'l'),
    ('o', '0'),
    ('0', 'o'),
    ('i', '1'),
    ('1', 'i'),
    ('e', '3'),
    ('3', 'e'),
    ('a', '4'),
    ('4', 'a'),
    ('s', '5'),
    ('5', 's'),
    ('t', '7'),
    ('7', 't'),
    ('b', '6'),
    ('6', 'b'),
    ('g', '9'),
    ('9', 'g'),
    ('r', 'r'), // same char, for case variations
];

fn check_char_substitution(candidate: &str, legitimate: &str) -> bool {
    if candidate.len() != legitimate.len() {
        return false;
    }

    let mut diff_count = 0;
    for (c1, c2) in candidate.chars().zip(legitimate.chars()) {
        if c1 != c2 {
            // Check if this is a known substitution
            let is_substitution = SUBSTITUTIONS.iter().any(|(a, b)| {
                (c1.to_ascii_lowercase() == *a && c2.to_ascii_lowercase() == *b)
                    || (c1.to_ascii_lowercase() == *b && c2.to_ascii_lowercase() == *a)
            });
            if !is_substitution {
                return false; // Different chars but not a known substitution
            }
            diff_count += 1;
        }
    }

    (1..=3).contains(&diff_count)
}

fn check_missing_char(candidate: &str, legitimate: &str) -> bool {
    // candidate is missing one char from legitimate
    if candidate.len() + 1 != legitimate.len() {
        return false;
    }

    let mut skipped = false;
    let mut legit_chars = legitimate.chars();
    for c in candidate.chars() {
        loop {
            match legit_chars.next() {
                Some(lc) => {
                    if lc == c {
                        break;
                    } else if !skipped {
                        skipped = true;
                        // This char in legitimate was skipped, try again
                        continue;
                    } else {
                        return false; // Already skipped once
                    }
                }
                None => return false,
            }
        }
    }

    true
}

fn check_extra_char(candidate: &str, legitimate: &str) -> bool {
    // candidate has one extra char not in legitimate
    check_missing_char(legitimate, candidate)
}

fn check_char_swap(candidate: &str, legitimate: &str) -> bool {
    if candidate.len() != legitimate.len() {
        return false;
    }

    let mut diffs = Vec::new();
    for (i, (c1, c2)) in candidate.chars().zip(legitimate.chars()).enumerate() {
        if c1 != c2 {
            diffs.push(i);
        }
    }

    // Exactly 2 adjacent differences that are swapped
    if diffs.len() == 2 && diffs[1] == diffs[0] + 1 {
        let i = diffs[0];
        let c1_chars: Vec<char> = candidate.chars().collect();
        let c2_chars: Vec<char> = legitimate.chars().collect();
        return c1_chars[i] == c2_chars[i + 1] && c1_chars[i + 1] == c2_chars[i];
    }

    false
}

fn check_hyphenation(candidate: &str, legitimate: &str) -> bool {
    // candidate has hyphen/underscore inserted
    let candidate_no_sep = candidate.replace(['-', '_'], "");
    let legitimate_no_sep = legitimate.replace(['-', '_'], "");

    if candidate_no_sep == legitimate_no_sep && candidate != legitimate {
        return true;
    }

    false
}

/// Calculate confidence score for a typosquat match
fn calculate_confidence(candidate: &str, legitimate: &str, technique: &TyposquatTechnique) -> u8 {
    let base = match technique {
        TyposquatTechnique::CharSubstitution => 75,
        TyposquatTechnique::MissingChar => 80,
        TyposquatTechnique::ExtraChar => 75,
        TyposquatTechnique::CharSwap => 70,
        TyposquatTechnique::Hyphenation => 65,
        TyposquatTechnique::NamespaceConfusion => 85,
        TyposquatTechnique::PhoneticSimilar => 60,
    };

    // Adjust based on length similarity
    let len_diff = (candidate.len() as i32 - legitimate.len() as i32).abs();
    let len_bonus = if len_diff == 0 { 10 } else { 5 };

    // Adjust based on Levenshtein distance
    let distance = levenshtein(candidate, legitimate);
    let distance_bonus = if distance <= 1 {
        10
    } else if distance <= 2 {
        5
    } else {
        0
    };

    (base + len_bonus + distance_bonus).min(100)
}

/// Calculate Levenshtein distance between two strings
#[allow(clippy::needless_range_loop)]
fn levenshtein(a: &str, b: &str) -> usize {
    let a_chars: Vec<char> = a.chars().collect();
    let b_chars: Vec<char> = b.chars().collect();
    let m = a_chars.len();
    let n = b_chars.len();

    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }

    let mut matrix = vec![vec![0usize; n + 1]; m + 1];

    for i in 0..=m {
        matrix[i][0] = i;
    }
    for j in 0..=n {
        matrix[0][j] = j;
    }

    for i in 1..=m {
        for j in 1..=n {
            let cost = if a_chars[i - 1] == b_chars[j - 1] {
                0
            } else {
                1
            };
            matrix[i][j] = (matrix[i - 1][j] + 1)
                .min(matrix[i][j - 1] + 1)
                .min(matrix[i - 1][j - 1] + cost);
        }
    }

    matrix[m][n]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_levenshtein() {
        assert_eq!(levenshtein("kitten", "sitting"), 3);
        assert_eq!(levenshtein("", "abc"), 3);
        assert_eq!(levenshtein("abc", ""), 3);
        assert_eq!(levenshtein("abc", "abc"), 0);
        assert_eq!(levenshtein("lodash", "1odash"), 1);
    }

    #[test]
    fn test_char_substitution() {
        assert!(check_char_substitution("1odash", "lodash"));
        assert!(check_char_substitution("l0dash", "lodash"));
        assert!(check_char_substitution("expr3ss", "express"));
        assert!(!check_char_substitution("completely", "different"));
    }

    #[test]
    fn test_missing_char() {
        assert!(check_missing_char("lodash", "lodasdh"));
        assert!(check_missing_char("expres", "express"));
        assert!(!check_missing_char("lodash", "lodash"));
        assert!(!check_missing_char("abc", "xyz"));
    }

    #[test]
    fn test_extra_char() {
        assert!(check_extra_char("lodasdh", "lodash"));
        assert!(check_extra_char("expresss", "express"));
        assert!(!check_extra_char("lodash", "lodash"));
    }

    #[test]
    fn test_char_swap() {
        assert!(check_char_swap("lodahs", "lodash"));
        assert!(check_char_swap("exrpess", "express"));
        assert!(!check_char_swap("lodash", "lodash"));
        assert!(!check_char_swap("abc", "xyz"));
    }

    #[test]
    fn test_hyphenation() {
        assert!(check_hyphenation("lodash-js", "lodashjs"));
        assert!(check_hyphenation("my_package", "mypackage"));
        assert!(!check_hyphenation("lodash", "lodash"));
        assert!(!check_hyphenation("completely", "different"));
    }

    #[test]
    fn test_detect_typosquat() {
        assert!(detect_typosquat("1odash", "lodash").is_some());
        assert!(detect_typosquat("lodahs", "lodash").is_some());
        assert!(detect_typosquat("expres", "express").is_some());
        assert!(detect_typosquat("expresss", "express").is_some());
        assert!(detect_typosquat("lodash", "lodash").is_none());
    }

    #[test]
    fn test_detector_check() {
        let detector = TyposquatDetector::new();

        let dep = Dependency {
            name: "1odash".into(),
            version: "1.0.0".into(),
            ecosystem: Ecosystem::Npm,
            is_direct: true,
            is_dev: false,
            source_path: None,
        };

        let result = detector.check(&dep);
        assert!(result.is_some());
        let match_info = result.unwrap();
        assert_eq!(match_info.legitimate_name, "lodash");
        assert_eq!(match_info.technique, TyposquatTechnique::CharSubstitution);
    }

    #[test]
    fn test_detector_clean() {
        let detector = TyposquatDetector::new();

        let dep = Dependency {
            name: "my-unique-package".into(),
            version: "1.0.0".into(),
            ecosystem: Ecosystem::Npm,
            is_direct: true,
            is_dev: false,
            source_path: None,
        };

        let result = detector.check(&dep);
        assert!(result.is_none());
    }

    #[test]
    fn test_detector_scan_dependencies() {
        let detector = TyposquatDetector::new();

        let deps = vec![
            Dependency {
                name: "1odash".into(),
                version: "1.0.0".into(),
                ecosystem: Ecosystem::Npm,
                is_direct: true,
                is_dev: false,
                source_path: None,
            },
            Dependency {
                name: "requests".into(),
                version: "2.31.0".into(),
                ecosystem: Ecosystem::Pip,
                is_direct: true,
                is_dev: false,
                source_path: None,
            },
        ];

        let findings = detector.scan_dependencies(&deps);
        assert_eq!(findings.len(), 1);
        assert!(findings[0].title.contains("1odash"));
        assert!(findings[0].title.contains("lodash"));
    }

    #[test]
    fn test_add_known() {
        let mut detector = TyposquatDetector::new();
        detector.add_known(Ecosystem::Npm, "my-lib".to_string());

        let dep = Dependency {
            name: "my-1ib".into(),
            version: "1.0.0".into(),
            ecosystem: Ecosystem::Npm,
            is_direct: true,
            is_dev: false,
            source_path: None,
        };

        let result = detector.check(&dep);
        assert!(result.is_some());
        assert_eq!(result.unwrap().legitimate_name, "my-lib");
    }
}
