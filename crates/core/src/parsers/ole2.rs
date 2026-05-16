//! OLE2 (MS Office) structure detector

use crate::scanner::FileType;

use super::types::{EmbeddedContent, EmbeddedType, FileMetadata, ParseResult, ParserError};
use super::FileParser;

pub struct Ole2Parser;

impl Ole2Parser {
    fn has_vba_markers(data: &[u8]) -> bool {
        let markers: &[&[u8]] = &[
            b"Attribut",
            b"AutoOpen",
            b"AutoExec",
            b"Document_Open",
            b"Workbook_Open",
            b"Shell(",
            b"WScript",
            b"CreateObject",
            b"mshtml",
            b"URLDownloadToFile",
        ];
        for marker in markers {
            if data.windows(marker.len()).any(|w| {
                w.iter()
                    .zip(marker.iter())
                    .all(|(a, b)| a.eq_ignore_ascii_case(b))
            }) {
                return true;
            }
        }
        false
    }

    fn find_suspicious_patterns(data: &[u8]) -> Vec<(&'static str, u8)> {
        let mut findings = Vec::new();
        if let Ok(text) = std::str::from_utf8(data) {
            let lower = text.to_lowercase();
            if lower.contains("powershell") {
                findings.push(("PowerShell", 90));
            }
            if lower.contains("cmd.exe") || lower.contains("cmd /c") {
                findings.push(("CMD execution", 85));
            }
            if lower.contains("regsvr32") {
                findings.push(("RegSvr32", 80));
            }
            if lower.contains("rundll32") {
                findings.push(("Rundll32", 80));
            }
            if lower.contains("certutil") {
                findings.push(("CertUtil", 75));
            }
            if lower.contains("bitsadmin") {
                findings.push(("BITSAdmin", 70));
            }
            if lower.contains("wmic") {
                findings.push(("WMIC", 70));
            }
        }
        findings
    }
}

impl FileParser for Ole2Parser {
    fn supported_types(&self) -> &'static [FileType] {
        &[FileType::Ole2]
    }

    fn parse(&self, data: &[u8]) -> ParseResult {
        if data.len() < 512 {
            return ParseResult::error(ParserError::Corrupted("OLE2 too small".into()));
        }
        if !data.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
            return ParseResult::error(ParserError::UnknownFormat);
        }

        let mut metadata = FileMetadata {
            format: "OLE2".into(),
            ..Default::default()
        };
        let mut result = ParseResult::new();
        result.success = true;

        if data.len() >= 32 {
            let ss = u16::from_le_bytes([data[30], data[31]]);
            metadata
                .extra
                .insert("sector_size".into(), format!("{}", 1u32 << ss));
        }

        if Self::has_vba_markers(data) {
            metadata
                .extra
                .insert("has_vba_macros".into(), "true".into());
            result = result.with_embedded(EmbeddedContent {
                content_type: EmbeddedType::Macro,
                data: b"VBA macro detected".to_vec(),
                offset: 0,
                risk_score: 75,
            });
        }

        for (name, risk) in Self::find_suspicious_patterns(data) {
            result = result.with_embedded(EmbeddedContent {
                content_type: EmbeddedType::Other(name.to_string()),
                data: name.as_bytes().to_vec(),
                offset: 0,
                risk_score: risk,
            });
        }

        if data
            .windows(8)
            .any(|w| w.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]))
        {
            metadata
                .extra
                .insert("has_embedded_ole".into(), "true".into());
        }

        result.metadata = metadata;
        result
    }

    fn name(&self) -> &'static str {
        "ole2-parser"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ole2_parser_rejects_invalid() {
        assert!(!Ole2Parser.parse(b"not an OLE2 file").success);
    }

    #[test]
    fn test_ole2_parser_parses_header() {
        let mut data = vec![0u8; 512];
        data[0] = 0xd0;
        data[1] = 0xcf;
        data[2] = 0x11;
        data[3] = 0xe0;
        data[4] = 0xa1;
        data[5] = 0xb1;
        data[6] = 0x1a;
        data[7] = 0xe1;
        data[30] = 9;
        data[31] = 0;
        let result = Ole2Parser.parse(&data);
        assert!(result.success);
        assert_eq!(
            result.metadata.extra.get("sector_size"),
            Some(&"512".to_string())
        );
    }

    #[test]
    fn test_ole2_detects_vba_markers() {
        assert!(Ole2Parser::has_vba_markers(
            b"Sub AutoOpen()\n    MsgBox \"Hello\"\nEnd Sub"
        ));
        assert!(!Ole2Parser::has_vba_markers(b"Just normal text content"));
    }

    #[test]
    fn test_ole2_detects_suspicious_patterns() {
        let patterns =
            Ole2Parser::find_suspicious_patterns(b"Shell(\"powershell -enc base64...\")");
        assert!(!patterns.is_empty());
        assert!(patterns.iter().any(|(n, _)| n.contains("PowerShell")));
    }
}
