//! Archive parsers (ZIP, TAR)

use crate::scanner::FileType;

use super::types::{ExtractedFile, ParseResult, ParserError};
use super::FileParser;

pub struct ZipParser;

impl FileParser for ZipParser {
    fn supported_types(&self) -> &'static [FileType] {
        &[FileType::Zip]
    }

    fn parse(&self, data: &[u8]) -> ParseResult {
        if data.len() < 22 {
            return ParseResult::error(ParserError::Corrupted("ZIP too small".into()));
        }

        if !data.starts_with(&[0x50, 0x4b, 0x03, 0x04])
            && !data.starts_with(&[0x50, 0x4b, 0x05, 0x06])
        {
            return ParseResult::error(ParserError::UnknownFormat);
        }

        let mut result = ParseResult::new();
        result.success = true;
        result.metadata.format = "ZIP".into();

        if let Some(eocd_pos) = find_eocd(data) {
            if eocd_pos + 22 <= data.len() {
                let total_entries =
                    u16::from_le_bytes([data[eocd_pos + 10], data[eocd_pos + 11]]) as usize;
                result.metadata.embedded_count = Some(total_entries);

                let cd_offset = u32::from_le_bytes([
                    data[eocd_pos + 16],
                    data[eocd_pos + 17],
                    data[eocd_pos + 18],
                    data[eocd_pos + 19],
                ]) as usize;

                let mut pos = cd_offset;
                let mut extracted = 0;
                let max_extract = 100;

                while pos + 46 <= data.len() && extracted < max_extract {
                    let sig = u32::from_le_bytes([
                        data[pos],
                        data[pos + 1],
                        data[pos + 2],
                        data[pos + 3],
                    ]);
                    if sig != 0x02014b50 {
                        break;
                    }

                    let compression = u16::from_le_bytes([data[pos + 10], data[pos + 11]]);
                    let compressed_size = u32::from_le_bytes([
                        data[pos + 20],
                        data[pos + 21],
                        data[pos + 22],
                        data[pos + 23],
                    ]) as u64;
                    let uncompressed_size = u32::from_le_bytes([
                        data[pos + 24],
                        data[pos + 25],
                        data[pos + 26],
                        data[pos + 27],
                    ]) as u64;
                    let filename_len =
                        u16::from_le_bytes([data[pos + 28], data[pos + 29]]) as usize;
                    let extra_len = u16::from_le_bytes([data[pos + 30], data[pos + 31]]) as usize;
                    let comment_len = u16::from_le_bytes([data[pos + 32], data[pos + 33]]) as usize;
                    let local_header_offset = u32::from_le_bytes([
                        data[pos + 42],
                        data[pos + 43],
                        data[pos + 44],
                        data[pos + 45],
                    ]) as usize;

                    if pos + 46 + filename_len > data.len() {
                        break;
                    }

                    let filename =
                        String::from_utf8_lossy(&data[pos + 46..pos + 46 + filename_len]);

                    if !filename.ends_with('/') && compressed_size > 0 {
                        if local_header_offset
                            + 30
                            + filename_len
                            + extra_len
                            + compressed_size as usize
                            <= data.len()
                        {
                            let content_start = local_header_offset + 30 + filename_len + extra_len;
                            let content_end = content_start + compressed_size as usize;

                            if compression == 0 {
                                result = result.with_extracted(ExtractedFile {
                                    path: filename.to_string(),
                                    content: data[content_start..content_end].to_vec(),
                                    compressed_size: Some(compressed_size),
                                    uncompressed_size,
                                    file_type: None,
                                });
                            } else {
                                result = result.with_extracted(ExtractedFile {
                                    path: filename.to_string(),
                                    content: Vec::new(),
                                    compressed_size: Some(compressed_size),
                                    uncompressed_size,
                                    file_type: None,
                                });
                            }
                        }
                        extracted += 1;
                    }

                    pos += 46 + filename_len + extra_len + comment_len;
                }
            }
        }

        result
    }

    fn name(&self) -> &'static str {
        "zip-parser"
    }
}

fn find_eocd(data: &[u8]) -> Option<usize> {
    let start = data.len().saturating_sub(65557);
    (start..=data.len().saturating_sub(4)).rev().find(|&i| {
        data[i] == 0x50 && data[i + 1] == 0x4b && data[i + 2] == 0x05 && data[i + 3] == 0x06
    })
}

pub struct TarParser;

impl FileParser for TarParser {
    fn supported_types(&self) -> &'static [FileType] {
        &[FileType::Tar]
    }

    fn parse(&self, data: &[u8]) -> ParseResult {
        if data.len() < 512 {
            return ParseResult::error(ParserError::Corrupted("TAR too small".into()));
        }

        let mut result = ParseResult::new();
        result.success = true;
        result.metadata.format = "TAR".into();

        let mut pos = 0;
        let mut file_count = 0;
        let max_extract = 100;

        while pos + 512 <= data.len() && file_count < max_extract {
            let header = &data[pos..pos + 512];
            if header.iter().all(|&b| b == 0) {
                break;
            }

            let filename = String::from_utf8_lossy(&header[0..100])
                .trim_matches(char::from(0))
                .to_string();
            let size_str = String::from_utf8_lossy(&header[124..136])
                .trim_matches(char::from(0))
                .trim()
                .to_string();
            let file_size = u64::from_str_radix(&size_str, 8).unwrap_or(0);
            let type_flag = header[156] as char;

            if type_flag == '0' || type_flag == '\0' {
                let content_start = pos + 512;
                let content_end = content_start + file_size as usize;
                let block_size = file_size.div_ceil(512) * 512;

                if content_end <= data.len() {
                    result = result.with_extracted(ExtractedFile {
                        path: filename.clone(),
                        content: data[content_start..content_start + file_size as usize].to_vec(),
                        compressed_size: None,
                        uncompressed_size: file_size,
                        file_type: None,
                    });
                    file_count += 1;
                }
                pos += 512 + block_size as usize;
            } else {
                pos += 512;
            }
        }

        result.metadata.embedded_count = Some(file_count);
        result
    }

    fn name(&self) -> &'static str {
        "tar-parser"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zip_parser_rejects_invalid() {
        assert!(!ZipParser.parse(b"not a zip file").success);
    }

    #[test]
    fn test_zip_parser_rejects_too_small() {
        assert!(!ZipParser.parse(&[0x50, 0x4b, 0x03, 0x04]).success);
    }

    #[test]
    fn test_tar_parser_rejects_too_small() {
        assert!(!TarParser.parse(b"tiny").success);
    }

    #[test]
    fn test_zip_detects_magic() {
        let mut data = vec![0x50, 0x4b, 0x03, 0x04];
        data.resize(22, 0);
        data.extend_from_slice(&[0x50, 0x4b, 0x05, 0x06]);
        data.resize(44, 0);
        let eocd_pos = data.len() - 22;
        data[eocd_pos + 10] = 0;
        data[eocd_pos + 11] = 0;

        let result = ZipParser.parse(&data);
        assert!(result.success);
        assert_eq!(result.metadata.format, "ZIP");
    }
}
