//! PE (Portable Executable) header parser

use crate::scanner::FileType;

use super::types::{EmbeddedContent, EmbeddedType, FileMetadata, ParseResult, ParserError};
use super::FileParser;

pub struct PeParser;

impl FileParser for PeParser {
    fn supported_types(&self) -> &'static [FileType] {
        &[FileType::Pe]
    }

    fn parse(&self, data: &[u8]) -> ParseResult {
        if data.len() < 64 {
            return ParseResult::error(ParserError::Corrupted("PE too small".into()));
        }
        if data[0] != 0x4d || data[1] != 0x5a {
            return ParseResult::error(ParserError::UnknownFormat);
        }
        if data.len() < 0x3C + 4 {
            return ParseResult::error(ParserError::Corrupted("Truncated MZ header".into()));
        }

        let pe_offset =
            u32::from_le_bytes([data[0x3C], data[0x3C + 1], data[0x3C + 2], data[0x3C + 3]])
                as usize;
        if pe_offset + 4 > data.len() {
            return ParseResult::error(ParserError::Corrupted("Invalid PE offset".into()));
        }
        if &data[pe_offset..pe_offset + 4] != b"PE\0\0" {
            return ParseResult::error(ParserError::Corrupted("Invalid PE signature".into()));
        }

        let mut metadata = FileMetadata {
            format: "PE".into(),
            ..Default::default()
        };
        let mut result = ParseResult::new();
        result.success = true;

        if pe_offset + 24 <= data.len() {
            let machine = u16::from_le_bytes([data[pe_offset + 4], data[pe_offset + 5]]);
            let num_sections = u16::from_le_bytes([data[pe_offset + 6], data[pe_offset + 7]]);
            let timestamp = u32::from_le_bytes([
                data[pe_offset + 8],
                data[pe_offset + 9],
                data[pe_offset + 10],
                data[pe_offset + 11],
            ]);

            metadata.machine = match machine {
                0x014c => Some("x86".into()),
                0x8664 => Some("x64".into()),
                0x01c0 => Some("ARM".into()),
                0xaa64 => Some("ARM64".into()),
                _ => Some(format!("0x{:04x}", machine)),
            };
            metadata.section_count = Some(num_sections as usize);
            metadata
                .extra
                .insert("timestamp".into(), format!("{}", timestamp));

            let opt_off = pe_offset + 24;
            if opt_off + 2 <= data.len() {
                let magic = u16::from_le_bytes([data[opt_off], data[opt_off + 1]]);
                metadata.version = match magic {
                    0x010b => Some("PE32".into()),
                    0x020b => Some("PE32+".into()),
                    0x0107 => Some("ROM".into()),
                    _ => Some(format!("unknown(0x{:04x})", magic)),
                };
                if opt_off + 32 <= data.len() {
                    let ep = u32::from_le_bytes([
                        data[opt_off + 16],
                        data[opt_off + 17],
                        data[opt_off + 18],
                        data[opt_off + 19],
                    ]);
                    metadata.entry_point = Some(format!("0x{:08x}", ep));
                }
            }
        }

        if let Ok(text) = std::str::from_utf8(data) {
            for line in text.lines() {
                let lower = line.to_lowercase();
                if lower.contains("http://") || lower.contains("https://") {
                    if let Some(us) = line.find("http") {
                        let ue = line[us..]
                            .find(|c: char| !c.is_ascii_graphic() && c != '/')
                            .map(|e| us + e)
                            .unwrap_or(line.len());
                        result = result.with_embedded(EmbeddedContent {
                            content_type: EmbeddedType::Url,
                            data: line.as_bytes()[us..ue].to_vec(),
                            offset: 0,
                            risk_score: 30,
                        });
                    }
                }
                if lower.contains("powershell") || lower.contains("pwsh") {
                    result = result.with_embedded(EmbeddedContent {
                        content_type: EmbeddedType::PowerShell,
                        data: line.as_bytes().to_vec(),
                        offset: 0,
                        risk_score: 80,
                    });
                }
            }
        }

        result.metadata = metadata;
        result
    }

    fn name(&self) -> &'static str {
        "pe-parser"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pe_parser_rejects_invalid() {
        assert!(!PeParser.parse(b"not a PE file").success);
    }
    #[test]
    fn test_pe_parser_rejects_too_small() {
        assert!(!PeParser.parse(&[0x4d, 0x5a]).success);
    }

    #[test]
    fn test_pe_parser_parses_valid_header() {
        let mut data = vec![0u8; 128];
        data[0] = 0x4d;
        data[1] = 0x5a;
        data[0x3C] = 64;
        data[64] = b'P';
        data[65] = b'E';
        data[68] = 0x64;
        data[69] = 0x86;
        data[70] = 3;
        data[71] = 0;
        data[88] = 0x0b;
        data[89] = 0x02;
        data[104] = 0x00;
        data[105] = 0x10;

        let result = PeParser.parse(&data);
        assert!(result.success);
        assert_eq!(result.metadata.machine, Some("x64".into()));
        assert_eq!(result.metadata.version, Some("PE32+".into()));
        assert_eq!(result.metadata.section_count, Some(3));
    }
}
