# Secure Scanner

A production-ready, multi-stage security scanning toolkit written in Rust. Combines native cryptographic primitives, behavioral detection, YARA signature scanning, threat intelligence integration, and supply chain analysis into a unified CLI.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                        scanner-cli                          │
│  (CLI interface with tracing, config, and command routing)  │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  ┌────────────┐ │
│  │ crypto   │  │  core    │  │   utcp   │  │  external  │ │
│  │          │  │          │  │          │  │  services  │ │
│  │ SHA256   │  │ Pipeline │  │ AI Agent │  │ YARA rules │ │
│  │ SHA3-256 │  │ Hash     │  │ Protocol │  │ IOC feeds  │ │
│  │ Argon2   │  │ Sig      │  │ Server   │  │ SBOM gen   │ │
│  │ HMAC     │  │ Behavior │  │          │  │            │ │
│  └──────────┘  │ YARA     │  └──────────┘  └────────────┘ │
│                │ Intel    │                                │
│                │ FIM      │                                │
│                │ Supply   │                                │
│                └──────────┘                                │
└─────────────────────────────────────────────────────────────┘
```

### Crate Structure

| Crate | Purpose | Key Features |
|-------|---------|--------------|
| `scanner-crypto` | Native cryptographic primitives | SHA256, SHA3-256, Argon2, HMAC, AEAD |
| `scanner-core` | Multi-stage scanning engine | Pipeline, behavioral, YARA, threat intel, FIM, supply chain |
| `scanner-utcp` | AI agent integration server | UTCP protocol for LLM-based analysis |
| `scanner-cli` | Command-line interface | All commands, config, logging, completions |

## Quick Start

### Build from Source

```bash
# Default build (no optional features)
cargo build --release

# With all features
cargo build --release --features yara,feed-fetch,file-watch

# Install to ~/.cargo/bin
cargo install --path crates/cli --features yara,feed-fetch,file-watch
```

### Feature Flags

| Feature | Description | Dependencies |
|---------|-------------|-------------|
| `yara` | YARA signature scanning with yara-x | `yara-x` |
| `feed-fetch` | Network fetching for threat intel feeds | `ureq` |
| `file-watch` | Real-time FIM with notify | `notify` |

### First Run

```bash
# Initialize configuration
scanner-cli config-init

# Download built-in YARA rules
scanner-cli yara-update --builtin-only

# Scan a directory
scanner-cli scan /path/to/workspace
```

## CLI Reference

### Scanning

```bash
# Full multi-stage scan
scanner-cli scan /path/to/target

# Scan with custom hash database
scanner-cli scan /path --hash-db known-hashes.json

# Quiet mode (only findings)
scanner-cli scan /path --quiet

# Scan with size limit (skip files > 50MB)
scanner-cli scan /path --max-size-mb 50
```

### YARA Rules

```bash
# Download built-in YARA rules
scanner-cli yara-update --builtin-only

# Scan with YARA rules
scanner-cli yara-scan /path --builtin

# Scan with custom rules directory
scanner-cli yara-scan /path --rules-dir ~/.yara-rules
```

### Threat Intelligence

```bash
# Update threat intel feeds
scanner-cli intel-update --output .ioc-store.json

# Scan for IOC indicators
scanner-cli intel-scan /path

# Check a single value
scanner-cli intel-check 192.168.1.100

# View local IOC store
scanner-cli intel-store --verbose
```

### File Integrity Monitoring

```bash
# Create baseline snapshot
scanner-cli fim-init /path --output baseline.json

# Check against baseline
scanner-cli fim-check /path --baseline baseline.json

# Real-time watch (requires file-watch feature)
scanner-cli fim-watch /path
```

### Supply Chain

```bash
# Scan dependencies
scanner-cli supply-chain /path/to/project

# Generate SBOM
scanner-cli sbom /path/to/project --format spdx
```

### Configuration

```bash
# Generate default config
scanner-cli config-init --output .scanner.toml

# Scan respects config file
scanner-cli scan /path  # reads .scanner.toml if present
```

### Shell Completions

```bash
# Bash
scanner-cli completions bash > ~/.local/share/bash-completion/completions/scanner-cli

# Zsh
scanner-cli completions zsh > ~/.zsh/completions/_scanner-cli

# Fish
scanner-cli completions fish > ~/.config/fish/completions/scanner-cli.fish
```

## Configuration File

Create `.scanner.toml` in your project root or `~/.config/scanner/config.toml`:

```toml
[scan]
max_size_mb = 100
skip_extensions = [".log", ".tmp", ".swp"]
ignore_patterns = []

[fim]
ignore_patterns = [".git", ".fim-snapshot", "target"]
poll_interval_secs = 5

[supply_chain]
check_vulnerabilities = true
check_typosquatting = true
include_dev_deps = false

[logging]
level = "warn"  # error, warn, info, debug, trace
```

CLI arguments override config file values.

## Detection Pipeline

1. **Hash Scan** - SHA256/SHA3-256 against known malware database
2. **Signature Scan** - Pattern matching for known threat signatures
3. **Behavioral Analysis** - Sigma rule evaluation for suspicious content
4. **YARA Scan** - Signature-based malware detection (requires `yara` feature)
5. **Threat Intel** - IOC matching against threat intelligence feeds
6. **Supply Chain** - Dependency vulnerability and typosquatting detection

## Testing

```bash
# Run all tests
cargo test --workspace

# With all features
cargo test --workspace --features yara,feed-fetch,file-watch

# Run benchmarks
cargo bench -p scanner-core
```

## Docker

```bash
# Build
docker build -t secure-scanner .

# Run
docker run --rm secure-scanner --help

# Scan a mounted directory
docker run --rm -v /path/to/scan:/mnt secure-scanner scan /mnt
```

## License

OPL-1.1 (Open Public License)
