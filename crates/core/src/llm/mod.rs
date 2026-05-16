//! LLM-assisted rule generation (plugin harness)
//!
//! The behavioral detection engine works with built-in Sigma rules by default.
//! LLM rule generation is provided as an optional plugin via the `RuleGeneratorPlugin` trait.
//!
//! External harnesses implement this trait to connect to any LLM service
//! (OpenAI, Claude, local models, etc.) without the scanner needing HTTP dependencies.

pub mod plugin;
pub mod types;
pub mod validator;

pub use plugin::RuleGeneratorPlugin;
pub use types::{GenerationRequest, GenerationResult};
pub use validator::RuleValidator;
