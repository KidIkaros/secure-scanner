//! Scan pipeline - orchestrates the multi-stage detection process

use std::path::PathBuf;
use std::time::Instant;

use super::file_type::FileType;
use super::hash_scan::HashScanner;
use super::result::{DetectionEngine, ScanResult, ScanStatus, ThreatInfo};
use super::signature::SignatureScanner;
use crate::behavior::{BehavioralEngine, Severity};
use crate::parsers::{EmbeddedType, ParserRegistry};
use tracing::{debug, trace};

/// Configuration for the scan pipeline
#[derive(Debug, Clone)]
pub struct ScanConfig {
    pub max_file_size: u64,
    pub compute_sha256: bool,
    pub compute_sha3_256: bool,
    pub skip_extensions: Vec<String>,
    pub enable_parsing: bool,
    pub enable_behavioral: bool,
    pub max_recursion_depth: u8,
    pub max_extracted_size: u64,
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            max_file_size: 100 * 1024 * 1024,
            compute_sha256: true,
            compute_sha3_256: true,
            skip_extensions: vec![".log".into(), ".tmp".into(), ".swp".into()],
            enable_parsing: true,
            enable_behavioral: true,
            max_recursion_depth: 5,
            max_extracted_size: 500 * 1024 * 1024,
        }
    }
}

/// Multi-stage scan pipeline
pub struct ScanPipeline {
    config: ScanConfig,
    hash_scanner: Option<HashScanner>,
    sig_scanner: Option<SignatureScanner>,
    parser_registry: Option<ParserRegistry>,
    behavioral_engine: Option<BehavioralEngine>,
}

impl ScanPipeline {
    pub fn new(config: ScanConfig) -> Self {
        Self {
            config: config.clone(),
            hash_scanner: None,
            sig_scanner: None,
            parser_registry: if config.enable_parsing {
                Some(ParserRegistry::new())
            } else {
                None
            },
            behavioral_engine: if config.enable_behavioral {
                Some(BehavioralEngine::new())
            } else {
                None
            },
        }
    }

    pub fn with_hash_scanner(mut self, scanner: HashScanner) -> Self {
        self.hash_scanner = Some(scanner);
        self
    }

    pub fn with_signature_scanner(mut self, scanner: SignatureScanner) -> Self {
        self.sig_scanner = Some(scanner);
        self
    }

    pub fn with_behavioral_engine(mut self, engine: BehavioralEngine) -> Self {
        self.behavioral_engine = Some(engine);
        self
    }

    pub fn scan_file(&self, path: &PathBuf) -> ScanResult {
        self.scan_file_with_depth(path, 0)
    }

    fn scan_file_with_depth(&self, path: &PathBuf, depth: u8) -> ScanResult {
        let start = Instant::now();
        debug!(path = %path.display(), depth, "Scanning file");

        let metadata = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(e) => {
                debug!(path = %path.display(), error = %e, "Cannot read metadata");
                return ScanResult::error(path.clone(), format!("Cannot read metadata: {}", e));
            }
        };

        let file_size = metadata.len();

        if let Some(ext) = path.extension() {
            let ext_str = format!(".{}", ext.to_string_lossy().to_lowercase());
            if self.config.skip_extensions.contains(&ext_str) {
                trace!(path = %path.display(), ext = %ext_str, "Skipping excluded extension");
                return ScanResult {
                    path: path.clone(),
                    file_type: None,
                    file_size,
                    status: ScanStatus::Skipped(format!("Extension {} is excluded", ext_str)),
                    scan_time_ms: 0,
                    timestamp: std::time::SystemTime::now(),
                    sha256: None,
                    sha3_256: None,
                };
            }
        }

        if file_size > self.config.max_file_size {
            return ScanResult {
                path: path.clone(),
                file_type: None,
                file_size,
                status: ScanStatus::Skipped(format!("File too large ({} bytes)", file_size)),
                scan_time_ms: 0,
                timestamp: std::time::SystemTime::now(),
                sha256: None,
                sha3_256: None,
            };
        }

        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(e) => return ScanResult::error(path.clone(), format!("Cannot read file: {}", e)),
        };

        let mut result = ScanResult::clean(path.clone(), file_size, 0);

        // Stage 1: File type detection
        let file_type = FileType::detect(&data);
        result.file_type = Some(format!("{:?}", file_type));

        // Stage 2: Parse file structure
        if let Some(ref registry) = self.parser_registry {
            if let Some(parse_result) = registry.parse(&file_type, &data) {
                if parse_result.has_suspicious_content() {
                    for embedded in &parse_result.embedded_content {
                        if embedded.risk_score > 50 {
                            result.status =
                                ScanStatus::Suspicious(Self::embedded_threat_name(embedded));
                            result.scan_time_ms = start.elapsed().as_millis() as u64;
                            return result;
                        }
                    }
                }

                // Recursive extraction
                if depth < self.config.max_recursion_depth
                    && !parse_result.extracted_files.is_empty()
                {
                    let mut total_extracted = 0u64;
                    for extracted in &parse_result.extracted_files {
                        total_extracted += extracted.uncompressed_size;
                        if total_extracted > self.config.max_extracted_size {
                            break;
                        }
                        if !extracted.content.is_empty() {
                            let extracted_result = self.scan_extracted_content(
                                &extracted.path,
                                &extracted.content,
                                depth + 1,
                            );
                            if extracted_result.is_infected() {
                                if let ScanStatus::Infected(threat) = extracted_result.status {
                                    result.status = ScanStatus::Infected(ThreatInfo {
                                        name: format!("{} (in {})", threat.name, extracted.path),
                                        engine: threat.engine,
                                        severity: threat.severity,
                                        technique_id: threat.technique_id,
                                    });
                                    result.scan_time_ms = start.elapsed().as_millis() as u64;
                                    return result;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Stage 3: Behavioral analysis
        if let Some(ref engine) = self.behavioral_engine {
            if let Ok(content) = std::str::from_utf8(&data) {
                let findings = engine.analyze(content);
                if !findings.is_empty() {
                    let summary = engine.summarize(&findings);
                    if summary.is_suspicious() {
                        // Find highest severity finding
                        let highest = findings.iter().max_by_key(|f| f.risk_score()).unwrap();

                        let technique_id = highest.techniques.first().map(|t| t.id.clone());

                        result.status = ScanStatus::Infected(ThreatInfo {
                            name: format!(
                                "Behavioral.{} ({})",
                                summary.threat_level(),
                                highest.description
                            ),
                            engine: DetectionEngine::Behavioral,
                            severity: match highest.severity {
                                Severity::Critical => 100,
                                Severity::High => 85,
                                Severity::Medium => 65,
                                Severity::Low => 40,
                                Severity::Info => 20,
                            },
                            technique_id,
                        });
                        result.scan_time_ms = start.elapsed().as_millis() as u64;
                        return result;
                    }
                }
            }
        }

        // Stage 4: Hash scanning
        if let Some(ref hash_scanner) = self.hash_scanner {
            let (sha256, sha3_256, threat) = hash_scanner.scan(&data);
            if self.config.compute_sha256 {
                result.sha256 = Some(sha256);
            }
            if self.config.compute_sha3_256 {
                result.sha3_256 = Some(sha3_256);
            }
            if let Some(threat_name) = threat {
                result.status = ScanStatus::Infected(ThreatInfo {
                    name: threat_name,
                    engine: DetectionEngine::HashMatch,
                    severity: 100,
                    technique_id: None,
                });
                result.scan_time_ms = start.elapsed().as_millis() as u64;
                return result;
            }
        } else {
            if self.config.compute_sha256 {
                result.sha256 = Some(HashScanner::sha256_hex(&data));
            }
            if self.config.compute_sha3_256 {
                result.sha3_256 = Some(HashScanner::sha3_256_hex(&data));
            }
        }

        // Stage 5: Signature scanning
        if let Some(ref sig_scanner) = self.sig_scanner {
            let matches = sig_scanner.scan(&data);
            if !matches.is_empty() {
                let (name, severity) = matches.into_iter().max_by_key(|(_, sev)| *sev).unwrap();
                result.status = ScanStatus::Infected(ThreatInfo {
                    name,
                    engine: DetectionEngine::Signature,
                    severity,
                    technique_id: None,
                });
                result.scan_time_ms = start.elapsed().as_millis() as u64;
                return result;
            }
        }

        result.scan_time_ms = start.elapsed().as_millis() as u64;
        result
    }

    fn scan_extracted_content(&self, name: &str, data: &[u8], depth: u8) -> ScanResult {
        let start = Instant::now();
        let mut result = ScanResult::clean(PathBuf::from(name), data.len() as u64, 0);

        let file_type = FileType::detect(data);
        result.file_type = Some(format!("{:?}", file_type));

        if let Some(ref registry) = self.parser_registry {
            if let Some(parse_result) = registry.parse(&file_type, data) {
                if parse_result.has_suspicious_content() {
                    for embedded in &parse_result.embedded_content {
                        if embedded.risk_score > 50 {
                            result.status =
                                ScanStatus::Suspicious(Self::embedded_threat_name(embedded));
                            result.scan_time_ms = start.elapsed().as_millis() as u64;
                            return result;
                        }
                    }
                }

                if depth < self.config.max_recursion_depth
                    && !parse_result.extracted_files.is_empty()
                {
                    let mut total_extracted = 0u64;
                    for extracted in &parse_result.extracted_files {
                        total_extracted += extracted.uncompressed_size;
                        if total_extracted > self.config.max_extracted_size {
                            break;
                        }
                        if !extracted.content.is_empty() {
                            let extracted_result = self.scan_extracted_content(
                                &extracted.path,
                                &extracted.content,
                                depth + 1,
                            );
                            if extracted_result.is_infected() {
                                if let ScanStatus::Infected(threat) = extracted_result.status {
                                    result.status = ScanStatus::Infected(ThreatInfo {
                                        name: format!("{} (in nested {})", threat.name, name),
                                        engine: threat.engine,
                                        severity: threat.severity,
                                        technique_id: threat.technique_id,
                                    });
                                    result.scan_time_ms = start.elapsed().as_millis() as u64;
                                    return result;
                                }
                            }
                        }
                    }
                }
            }
        }

        // Behavioral analysis on extracted content
        if let Some(ref engine) = self.behavioral_engine {
            if let Ok(content) = std::str::from_utf8(data) {
                let findings = engine.analyze(content);
                if !findings.is_empty() {
                    let summary = engine.summarize(&findings);
                    if summary.is_suspicious() {
                        let highest = findings.iter().max_by_key(|f| f.risk_score()).unwrap();
                        let technique_id = highest.techniques.first().map(|t| t.id.clone());
                        result.status = ScanStatus::Infected(ThreatInfo {
                            name: format!(
                                "Behavioral.{} (in {}) ({}): {}",
                                summary.threat_level(),
                                name,
                                highest.source,
                                highest.description
                            ),
                            engine: DetectionEngine::Behavioral,
                            severity: match highest.severity {
                                Severity::Critical => 100,
                                Severity::High => 85,
                                Severity::Medium => 65,
                                Severity::Low => 40,
                                Severity::Info => 20,
                            },
                            technique_id,
                        });
                        result.scan_time_ms = start.elapsed().as_millis() as u64;
                        return result;
                    }
                }
            }
        }

        if let Some(ref hash_scanner) = self.hash_scanner {
            let (_, _, threat) = hash_scanner.scan(data);
            if let Some(threat_name) = threat {
                result.status = ScanStatus::Infected(ThreatInfo {
                    name: format!("{} (in {})", threat_name, name),
                    engine: DetectionEngine::HashMatch,
                    severity: 100,
                    technique_id: None,
                });
                result.scan_time_ms = start.elapsed().as_millis() as u64;
                return result;
            }
        }

        if let Some(ref sig_scanner) = self.sig_scanner {
            let matches = sig_scanner.scan(data);
            if !matches.is_empty() {
                let (sig_name, severity) = matches.into_iter().max_by_key(|(_, s)| *s).unwrap();
                result.status = ScanStatus::Infected(ThreatInfo {
                    name: format!("{} (in {})", sig_name, name),
                    engine: DetectionEngine::Signature,
                    severity,
                    technique_id: None,
                });
                result.scan_time_ms = start.elapsed().as_millis() as u64;
                return result;
            }
        }

        result.scan_time_ms = start.elapsed().as_millis() as u64;
        trace!(
            path = %result.path.display(),
            time_ms = result.scan_time_ms,
            status = ?result.status,
            "Scan complete"
        );
        result
    }

    fn embedded_threat_name(embedded: &crate::parsers::EmbeddedContent) -> String {
        match &embedded.content_type {
            EmbeddedType::JavaScript => {
                format!("Suspicious.EmbeddedJS (risk:{})", embedded.risk_score)
            }
            EmbeddedType::Macro => {
                format!("Suspicious.EmbeddedMacro (risk:{})", embedded.risk_score)
            }
            EmbeddedType::PowerShell => {
                format!("Suspicious.PowerShell (risk:{})", embedded.risk_score)
            }
            EmbeddedType::ShellScript => {
                format!("Suspicious.ShellScript (risk:{})", embedded.risk_score)
            }
            EmbeddedType::EmbeddedExe => {
                format!("Suspicious.EmbeddedExe (risk:{})", embedded.risk_score)
            }
            EmbeddedType::Obfuscated => {
                format!("Suspicious.Obfuscated (risk:{})", embedded.risk_score)
            }
            EmbeddedType::Url => format!("Suspicious.URL (risk:{})", embedded.risk_score),
            EmbeddedType::Other(name) => {
                format!("Suspicious.{} (risk:{})", name, embedded.risk_score)
            }
            EmbeddedType::EmbeddedArchive => {
                format!("Suspicious.NestedArchive (risk:{})", embedded.risk_score)
            }
        }
    }
}
