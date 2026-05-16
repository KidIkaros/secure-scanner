//! PDF metadata parser

use crate::scanner::FileType;

use super::types::{EmbeddedContent, EmbeddedType, FileMetadata, ParseResult, ParserError};
use super::FileParser;

pub struct PdfParser;

impl FileParser for PdfParser {
    fn supported_types(&self) -> &'static [FileType] {
        &[FileType::Pdf]
    }

    fn parse(&self, data: &[u8]) -> ParseResult {
        if data.len() < 5 {
            return ParseResult::error(ParserError::Corrupted("PDF too small".into()));
        }
        if !data.starts_with(b"%PDF-") {
            return ParseResult::error(ParserError::UnknownFormat);
        }

        let mut metadata = FileMetadata {
            format: "PDF".into(),
            ..Default::default()
        };
        let mut result = ParseResult::new();
        result.success = true;

        if data.len() >= 8 {
            metadata.version = Some(String::from_utf8_lossy(&data[5..8]).trim().to_string());
        }

        if let Ok(text) = std::str::from_utf8(data) {
            for (idx, _) in text.match_indices("/JavaScript") {
                let s = idx.saturating_sub(50);
                let e = (idx + 100).min(text.len());
                result = result.with_embedded(EmbeddedContent {
                    content_type: EmbeddedType::JavaScript,
                    data: text.as_bytes()[s..e].to_vec(),
                    offset: idx as u64,
                    risk_score: 70,
                });
            }
            for (idx, _) in text.match_indices("/URI") {
                let s = idx.saturating_sub(20);
                let e = (idx + 200).min(text.len());
                result = result.with_embedded(EmbeddedContent {
                    content_type: EmbeddedType::Url,
                    data: text.as_bytes()[s..e].to_vec(),
                    offset: idx as u64,
                    risk_score: 40,
                });
            }
            if text.contains("/EmbeddedFile") {
                metadata
                    .extra
                    .insert("has_embedded_files".into(), "true".into());
            }
            if text.contains("/OpenAction") {
                metadata
                    .extra
                    .insert("has_open_action".into(), "true".into());
                result = result.with_embedded(EmbeddedContent {
                    content_type: EmbeddedType::Other("OpenAction".into()),
                    data: b"/OpenAction".to_vec(),
                    offset: 0,
                    risk_score: 85,
                });
            }
            if text.contains("/AA") {
                metadata
                    .extra
                    .insert("has_additional_actions".into(), "true".into());
            }
        }

        let obj_count = data.windows(4).filter(|w| w.ends_with(b" obj")).count();
        metadata
            .extra
            .insert("object_count".into(), format!("{}", obj_count));

        result.metadata = metadata;
        result
    }

    fn name(&self) -> &'static str {
        "pdf-parser"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pdf_parser_rejects_invalid() {
        assert!(!PdfParser.parse(b"not a PDF").success);
    }

    #[test]
    fn test_pdf_parser_parses_header() {
        let result = PdfParser.parse(b"%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        assert!(result.success);
        assert_eq!(result.metadata.version, Some("1.4".into()));
    }

    #[test]
    fn test_pdf_detects_javascript() {
        let result = PdfParser
            .parse(b"%PDF-1.7\n1 0 obj\n<< /S /JavaScript /JS (alert('xss')) >>\nendobj\n");
        assert!(result.success);
        assert!(!result.embedded_content.is_empty());
        assert!(result.has_suspicious_content());
    }
}
