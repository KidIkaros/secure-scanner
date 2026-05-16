//! Scanning pipeline

pub mod file_type;
pub mod hash_scan;
pub mod pipeline;
pub mod result;
pub mod signature;

pub use file_type::FileType;
pub use hash_scan::HashScanner;
pub use pipeline::ScanPipeline;
pub use result::{DetectionEngine, ScanResult, ScanStatus, ScanSummary, ThreatInfo};
pub use signature::SignatureScanner;
