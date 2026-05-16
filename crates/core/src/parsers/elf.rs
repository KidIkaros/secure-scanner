//! ELF header parser

use crate::scanner::FileType;

use super::types::{FileMetadata, ParseResult, ParserError};
use super::FileParser;

pub struct ElfParser;

impl FileParser for ElfParser {
    fn supported_types(&self) -> &'static [FileType] {
        &[FileType::Elf]
    }

    fn parse(&self, data: &[u8]) -> ParseResult {
        if data.len() < 64 {
            return ParseResult::error(ParserError::Corrupted("ELF too small".into()));
        }
        if !data.starts_with(&[0x7f, 0x45, 0x4c, 0x46]) {
            return ParseResult::error(ParserError::UnknownFormat);
        }

        let class = data[4];
        let data_encoding = data[5];
        let os_abi = data[7];
        let elf_type = if data.len() >= 18 {
            u16::from_le_bytes([data[16], data[17]])
        } else {
            0
        };
        let is_64 = class == 2;
        let is_le = data_encoding == 1;

        let mut metadata = FileMetadata {
            format: "ELF".into(),
            version: Some(if is_64 { "ELF64" } else { "ELF32" }.into()),
            ..Default::default()
        };
        metadata.extra.insert(
            "endianness".into(),
            if is_le { "little".into() } else { "big".into() },
        );
        metadata.extra.insert(
            "os_abi".into(),
            match os_abi {
                0 => "System V".into(),
                3 => "Linux".into(),
                9 => "FreeBSD".into(),
                _ => format!("unknown({})", os_abi),
            },
        );
        metadata.extra.insert(
            "elf_type".into(),
            match elf_type {
                1 => "Relocatable".into(),
                2 => "Executable".into(),
                3 => "Shared object".into(),
                4 => "Core file".into(),
                _ => format!("unknown({})", elf_type),
            },
        );

        if data.len() >= 20 {
            let machine = u16::from_le_bytes([data[18], data[19]]);
            metadata.architecture = Some(match machine {
                0x03 => "x86".into(),
                0x3e => "x86_64".into(),
                0x28 => "ARM".into(),
                0xb7 => "AArch64".into(),
                0xf3 => "RISC-V".into(),
                _ => format!("0x{:04x}", machine),
            });
        }

        if is_64 && data.len() >= 64 {
            let ep = if is_le {
                u64::from_le_bytes([
                    data[24], data[25], data[26], data[27], data[28], data[29], data[30], data[31],
                ])
            } else {
                u64::from_be_bytes([
                    data[24], data[25], data[26], data[27], data[28], data[29], data[30], data[31],
                ])
            };
            metadata.entry_point = Some(format!("0x{:016x}", ep));
            let sc = if is_le {
                u16::from_le_bytes([data[60], data[61]])
            } else {
                u16::from_be_bytes([data[60], data[61]])
            };
            metadata.section_count = Some(sc as usize);
        } else if !is_64 && data.len() >= 52 {
            let ep = if is_le {
                u32::from_le_bytes([data[24], data[25], data[26], data[27]]) as u64
            } else {
                u32::from_be_bytes([data[24], data[25], data[26], data[27]]) as u64
            };
            metadata.entry_point = Some(format!("0x{:08x}", ep));
            let sc = if is_le {
                u16::from_le_bytes([data[48], data[49]])
            } else {
                u16::from_be_bytes([data[48], data[49]])
            };
            metadata.section_count = Some(sc as usize);
        }

        ParseResult::success_with(metadata)
    }

    fn name(&self) -> &'static str {
        "elf-parser"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_elf_parser_rejects_invalid() {
        assert!(!ElfParser.parse(b"not an ELF").success);
    }

    #[test]
    fn test_elf_parser_parses_64bit() {
        let mut data = vec![0u8; 64];
        data[0] = 0x7f;
        data[1] = 0x45;
        data[2] = 0x4c;
        data[3] = 0x46;
        data[4] = 2;
        data[5] = 1;
        data[7] = 3;
        data[16] = 2;
        data[18] = 0x3e;
        data[24] = 0x00;
        data[25] = 0x00;
        data[26] = 0x40;
        data[27] = 0x00;
        data[60] = 30;

        let result = ElfParser.parse(&data);
        assert!(result.success);
        assert_eq!(result.metadata.architecture, Some("x86_64".into()));
        assert_eq!(result.metadata.section_count, Some(30));
    }
}
