//! Parser registry - maps file types to parser implementations

use std::collections::HashMap;
use std::sync::Arc;

use crate::scanner::FileType;

use super::types::ParseResult;

/// Trait for file parsers
pub trait FileParser: Send + Sync {
    fn supported_types(&self) -> &'static [FileType];
    fn parse(&self, data: &[u8]) -> ParseResult;
    fn name(&self) -> &'static str;
}

/// Registry that maps file types to parser implementations
pub struct ParserRegistry {
    parsers: HashMap<FileType, Arc<dyn FileParser>>,
}

impl ParserRegistry {
    pub fn new() -> Self {
        let mut registry = Self {
            parsers: HashMap::new(),
        };
        registry.register_builtin();
        registry
    }

    fn register_builtin(&mut self) {
        self.register(Arc::new(super::archive::ZipParser));
        self.register(Arc::new(super::archive::TarParser));
        self.register(Arc::new(super::pe::PeParser));
        self.register(Arc::new(super::elf::ElfParser));
        self.register(Arc::new(super::pdf::PdfParser));
        self.register(Arc::new(super::ole2::Ole2Parser));
    }

    /// Register a parser (shared via Arc across all supported file types)
    pub fn register(&mut self, parser: Arc<dyn FileParser>) {
        let types: Vec<FileType> = parser.supported_types().to_vec();
        for file_type in types {
            self.parsers.insert(file_type, Arc::clone(&parser));
        }
    }

    pub fn get(&self, file_type: &FileType) -> Option<&dyn FileParser> {
        self.parsers.get(file_type).map(|p| p.as_ref())
    }

    pub fn parse(&self, file_type: &FileType, data: &[u8]) -> Option<ParseResult> {
        self.get(file_type).map(|parser| parser.parse(data))
    }

    pub fn parser_count(&self) -> usize {
        self.parsers.len()
    }

    pub fn supported_types(&self) -> Vec<&FileType> {
        self.parsers.keys().collect()
    }
}

impl Default for ParserRegistry {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_registry_has_builtin_parsers() {
        let registry = ParserRegistry::new();
        assert!(registry.parser_count() >= 6);
    }

    #[test]
    fn test_registry_finds_parser() {
        let registry = ParserRegistry::new();
        assert!(registry.get(&FileType::Zip).is_some());
        assert!(registry.get(&FileType::Pe).is_some());
        assert!(registry.get(&FileType::Elf).is_some());
        assert!(registry.get(&FileType::Pdf).is_some());
        assert!(registry.get(&FileType::Ole2).is_some());
    }

    #[test]
    fn test_registry_returns_none_for_unknown() {
        let registry = ParserRegistry::new();
        assert!(registry.get(&FileType::Unknown).is_none());
    }
}
