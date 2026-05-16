//! Parser output types

use std::collections::HashMap;

#[derive(Debug, Clone)]
pub enum ParserError {
    UnknownFormat,
    Corrupted(String),
    Unsupported(String),
    ResourceLimit(String),
    Internal(String),
}

impl std::fmt::Display for ParserError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ParserError::UnknownFormat => write!(f, "Unknown file format"),
            ParserError::Corrupted(msg) => write!(f, "Corrupted file: {}", msg),
            ParserError::Unsupported(msg) => write!(f, "Unsupported: {}", msg),
            ParserError::ResourceLimit(msg) => write!(f, "Resource limit: {}", msg),
            ParserError::Internal(msg) => write!(f, "Internal error: {}", msg),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct FileMetadata {
    pub format: String,
    pub version: Option<String>,
    pub architecture: Option<String>,
    pub machine: Option<String>,
    pub entry_point: Option<String>,
    pub section_count: Option<usize>,
    pub embedded_count: Option<usize>,
    pub author: Option<String>,
    pub created: Option<String>,
    pub extra: HashMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct ExtractedFile {
    pub path: String,
    pub content: Vec<u8>,
    pub compressed_size: Option<u64>,
    pub uncompressed_size: u64,
    pub file_type: Option<String>,
}

#[derive(Debug, Clone)]
pub struct EmbeddedContent {
    pub content_type: EmbeddedType,
    pub data: Vec<u8>,
    pub offset: u64,
    pub risk_score: u8,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmbeddedType {
    JavaScript,
    Macro,
    PowerShell,
    ShellScript,
    EmbeddedExe,
    EmbeddedArchive,
    Obfuscated,
    Url,
    Other(String),
}

#[derive(Debug, Clone)]
pub struct ParseResult {
    pub success: bool,
    pub error: Option<ParserError>,
    pub metadata: FileMetadata,
    pub extracted_files: Vec<ExtractedFile>,
    pub embedded_content: Vec<EmbeddedContent>,
}

impl ParseResult {
    pub fn new() -> Self {
        Self {
            success: false,
            error: None,
            metadata: FileMetadata::default(),
            extracted_files: Vec::new(),
            embedded_content: Vec::new(),
        }
    }

    pub fn success_with(metadata: FileMetadata) -> Self {
        Self {
            success: true,
            error: None,
            metadata,
            extracted_files: Vec::new(),
            embedded_content: Vec::new(),
        }
    }

    pub fn error(err: ParserError) -> Self {
        Self {
            success: false,
            error: Some(err),
            metadata: FileMetadata::default(),
            extracted_files: Vec::new(),
            embedded_content: Vec::new(),
        }
    }

    pub fn with_extracted(mut self, file: ExtractedFile) -> Self {
        self.extracted_files.push(file);
        self
    }

    pub fn with_embedded(mut self, content: EmbeddedContent) -> Self {
        self.embedded_content.push(content);
        self
    }

    pub fn has_suspicious_content(&self) -> bool {
        self.embedded_content.iter().any(|c| c.risk_score > 50)
    }

    pub fn total_extracted_size(&self) -> u64 {
        self.extracted_files
            .iter()
            .map(|f| f.uncompressed_size)
            .sum()
    }
}

impl Default for ParseResult {
    fn default() -> Self {
        Self::new()
    }
}
