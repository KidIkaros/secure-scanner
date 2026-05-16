//! Sandboxed file parsers

pub mod archive;
pub mod elf;
pub mod ole2;
pub mod pdf;
pub mod pe;
pub mod registry;
pub mod types;

pub use registry::{FileParser, ParserRegistry};
pub use types::{
    EmbeddedContent, EmbeddedType, ExtractedFile, FileMetadata, ParseResult, ParserError,
};
