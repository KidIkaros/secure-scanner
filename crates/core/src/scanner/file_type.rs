//! File type detection via magic bytes
//!
//! Based on analysis of ClamAV's magic byte detection patterns.

/// Detected file type
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FileType {
    Elf,
    Pe,
    MachO,
    Zip,
    Tar,
    Gzip,
    Bzip2,
    Rar,
    SevenZip,
    Pdf,
    Ole2,
    Html,
    Xml,
    JavaScript,
    Python,
    ShellScript,
    Script,
    Image,
    Archive,
    Document,
    Unknown,
}

impl FileType {
    /// Detect file type from magic bytes
    pub fn detect(data: &[u8]) -> Self {
        if data.len() < 4 {
            return Self::Unknown;
        }

        // ELF: 7f 45 4c 46
        if data.starts_with(&[0x7f, 0x45, 0x4c, 0x46]) {
            return Self::Elf;
        }

        // PE: 4d 5a (MZ)
        if data.starts_with(&[0x4d, 0x5a]) {
            return Self::Pe;
        }

        // Mach-O: ce fa ed fe / cf fa ed fe / fe ed fa ce / fe ed fa cf
        if data.len() >= 4 {
            let magic32 = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            if magic32 == 0xfeedface
                || magic32 == 0xcefaedfe
                || magic32 == 0xfeedfacf
                || magic32 == 0xcffaedfe
            {
                return Self::MachO;
            }
        }

        // ZIP: 50 4b 03 04
        if data.starts_with(&[0x50, 0x4b, 0x03, 0x04]) {
            return Self::Zip;
        }

        // Gzip: 1f 8b
        if data.starts_with(&[0x1f, 0x8b]) {
            return Self::Gzip;
        }

        // Bzip2: 42 5a
        if data.starts_with(&[0x42, 0x5a]) {
            return Self::Bzip2;
        }

        // RAR: 52 61 72 21
        if data.starts_with(&[0x52, 0x61, 0x72, 0x21]) {
            return Self::Rar;
        }

        // 7-Zip: 37 7a bc af 27 1c
        if data.starts_with(&[0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c]) {
            return Self::SevenZip;
        }

        // PDF: 25 50 44 46
        if data.starts_with(&[0x25, 0x50, 0x44, 0x46]) {
            return Self::Pdf;
        }

        // OLE2 (MS Office): d0 cf 11 e0 a1 b1 1a e1
        if data.len() >= 8 && data.starts_with(&[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]) {
            return Self::Ole2;
        }

        // Tar: "ustar" at offset 257
        if data.len() > 261 && &data[257..262] == b"ustar" {
            return Self::Tar;
        }

        // HTML
        if let Ok(s) = std::str::from_utf8(&data[..data.len().min(512)]) {
            let lower = s.to_lowercase();
            if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
                return Self::Html;
            }
        }

        // XML
        if let Ok(s) = std::str::from_utf8(&data[..data.len().min(512)]) {
            let trimmed = s.trim_start();
            if trimmed.starts_with("<?xml") {
                return Self::Xml;
            }
        }

        // Script detection from content
        if let Ok(s) = std::str::from_utf8(&data[..data.len().min(512)]) {
            let trimmed = s.trim_start();
            if trimmed.starts_with("#!/bin/") || trimmed.starts_with("#!/usr/bin/") {
                return Self::ShellScript;
            }
            if trimmed.starts_with("#!/usr/bin/env python")
                || trimmed.starts_with("#!/usr/bin/python")
            {
                return Self::Python;
            }
            if trimmed.starts_with("#!/usr/bin/env node") || trimmed.starts_with("#!/usr/bin/node")
            {
                return Self::JavaScript;
            }
            if trimmed.starts_with("#!") {
                return Self::Script;
            }
        }

        Self::Unknown
    }

    pub fn is_executable(&self) -> bool {
        matches!(self, Self::Elf | Self::Pe | Self::MachO)
    }

    pub fn is_archive(&self) -> bool {
        matches!(
            self,
            Self::Zip | Self::Tar | Self::Gzip | Self::Bzip2 | Self::Rar | Self::SevenZip
        )
    }

    pub fn is_document(&self) -> bool {
        matches!(self, Self::Pdf | Self::Ole2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_elf_detection() {
        let data = [0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00];
        assert_eq!(FileType::detect(&data), FileType::Elf);
    }

    #[test]
    fn test_pe_detection() {
        let data = [0x4d, 0x5a, 0x90, 0x00];
        assert_eq!(FileType::detect(&data), FileType::Pe);
    }

    #[test]
    fn test_zip_detection() {
        let data = [0x50, 0x4b, 0x03, 0x04];
        assert_eq!(FileType::detect(&data), FileType::Zip);
    }

    #[test]
    fn test_pdf_detection() {
        let data = b"%PDF-1.4";
        assert_eq!(FileType::detect(data), FileType::Pdf);
    }

    #[test]
    fn test_shell_script_detection() {
        let data = b"#!/bin/bash\necho hello";
        assert_eq!(FileType::detect(data), FileType::ShellScript);
    }

    #[test]
    fn test_html_detection() {
        let data = b"<!DOCTYPE html><html></html>";
        assert_eq!(FileType::detect(data), FileType::Html);
    }

    #[test]
    fn test_unknown() {
        let data = b"just some random text";
        assert_eq!(FileType::detect(data), FileType::Unknown);
    }

    #[test]
    fn test_is_executable() {
        assert!(FileType::Elf.is_executable());
        assert!(FileType::Pe.is_executable());
        assert!(FileType::MachO.is_executable());
        assert!(!FileType::Zip.is_executable());
    }

    #[test]
    fn test_is_archive() {
        assert!(FileType::Zip.is_archive());
        assert!(FileType::Tar.is_archive());
        assert!(FileType::Gzip.is_archive());
        assert!(FileType::Rar.is_archive());
        assert!(!FileType::Elf.is_archive());
    }
}
