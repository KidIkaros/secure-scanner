# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- Comprehensive README.md with architecture diagram, CLI reference, and configuration guide
- Enhanced `--version` output showing git commit hash, build date, and enabled features
- Dynamic YARA rules listing via GitHub API (falls back to curated list if API unavailable)
- Progress indicators for `yara-update` downloads ([N/M] format with byte counts)
- Actionable tips in CLI output (e.g., "Run `scanner-cli yara-scan <path> --builtin` to scan")
- `format_bytes()` helper for human-readable file size display
- `yara-update` CLI command to download real-world YARA rules from Neo23x0/signature-base
- `YaraRulesBundle` module for managing downloaded YARA rules with local persistence
- `YaraRuleSource` for configuring known rule repositories
- Exponential backoff retry logic for threat feed fetching
- IOC deduplication across multiple feeds in `IocStore`
- `intel-update` CLI command with feed caching and TTL support
- `intel-store` CLI command for inspecting local IOC database
- `config-init` CLI command to generate `.scanner.toml` configuration
- TOML configuration file support with CLI override precedence
- Structured logging with `tracing` and `--log-level` flag
- `completions` CLI command for shell completion generation (bash, zsh, fish, elvish, powershell)
- Multi-stage Dockerfile (builder, runtime, dev)
- `release.toml` for cargo-release configuration
- CI validation steps for YARA, completions, config, and Docker

### Removed
- `wasm-parsers` feature and `wasmer` dependency (caused linker conflicts with `wasmtime`, was a stub implementation)

### Changed
- Replaced `println!` with structured `tracing` logging throughout pipeline
- CLI arguments now override config file values
- Fixed 54 clippy warnings for clean `cargo clippy -- -D warnings`

### Fixed
- `PathBuf` unused import warning in `ioc_store.rs` (cfg-gated for tests)
- Shell script detection requiring `any` condition instead of `all`

## [0.1.0] - 2026-05-14

### Added
- Initial release with 4-crate Rust workspace (`crypto`, `core`, `cli`, `utcp`)
- Native cryptographic primitives (SHA256, SHA3-256, Argon2, HMAC)
- Multi-stage scanning pipeline (hash, signature, behavioral, YARA, threat intel)
- Behavioral detection engine with Sigma rule parsing
- File integrity monitoring (FIM) with baseline snapshots
- Supply chain scanning (vulnerabilities, typosquatting, SBOM generation)
- Threat intelligence integration (IOC scanning, feed management)
- UTCP server for AI agent integration
- 264 passing tests (191 unit + 30 integration + 26 crypto + 17 UTCP)
- GitHub Actions CI workflow with 6 jobs
