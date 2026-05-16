//! Secure Scanner UTCP Server - AI agent integration via Universal Tool Calling Protocol
//!
//! Exposes scanner capabilities as UTCP tools so AI agents can discover and
//! call them directly. No wrapper servers needed - agents call native HTTP endpoints.

pub mod manual;
pub mod server;

pub use manual::generate_scanner_manual;
pub use server::{start_utcp_server, ServerConfig};
