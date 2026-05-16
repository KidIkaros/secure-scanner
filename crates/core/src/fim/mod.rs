//! File Integrity Monitoring - detect unauthorized file changes

pub mod engine;
pub mod snapshot;
pub mod types;
pub mod watcher;

pub use engine::{FimConfig, FimEngine};
pub use snapshot::{Snapshot, SnapshotMetadata};
pub use types::{ChangeType, FileState, FimEvent, FimSeverity, FimSummary};
pub use watcher::{PollingWatcher, WatchEvent, WatcherConfig};
