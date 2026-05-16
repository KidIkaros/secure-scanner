//! Behavioral detection engine

pub mod default_rules;
pub mod evaluator;
pub mod indicators;
pub mod pe_analyzer;
pub mod sigma;
pub mod types;

pub use default_rules::DefaultRuleSet;
pub use evaluator::{BehavioralEngine, BehavioralSummary};
pub use indicators::IndicatorScanner;
pub use pe_analyzer::PeBehaviorAnalyzer;
pub use sigma::SigmaRule;
pub use types::{BehaviorFinding, MitreTechnique, Severity};
