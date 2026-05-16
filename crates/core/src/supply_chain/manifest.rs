//! Manifest file parsers for extracting dependencies
//!
//! Supports: Cargo.toml, package.json, requirements.txt, go.mod
//! All parsing is done with zero additional dependencies.

use std::path::Path;

use crate::supply_chain::types::{Dependency, Ecosystem};

/// Manifest file type detected by filename
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestType {
    CargoToml,
    PackageJson,
    RequirementsTxt,
    GoMod,
    Unknown,
}

/// Detect manifest type from filename
pub fn detect_manifest_type(path: &Path) -> ManifestType {
    match path.file_name().and_then(|n| n.to_str()) {
        Some("Cargo.toml") => ManifestType::CargoToml,
        Some("package.json") => ManifestType::PackageJson,
        Some("requirements.txt") => ManifestType::RequirementsTxt,
        Some("go.mod") => ManifestType::GoMod,
        _ => ManifestType::Unknown,
    }
}

/// Parse a manifest file and extract dependencies
pub fn parse_manifest(path: &Path, content: &str) -> Result<Vec<Dependency>, String> {
    match detect_manifest_type(path) {
        ManifestType::CargoToml => parse_cargo_toml(content),
        ManifestType::PackageJson => parse_package_json(content),
        ManifestType::RequirementsTxt => parse_requirements_txt(content),
        ManifestType::GoMod => parse_go_mod(content),
        ManifestType::Unknown => Err(format!("Unknown manifest type: {:?}", path)),
    }
}

/// Trait for manifest parsers (allows extension)
pub trait ManifestParser {
    fn can_parse(&self, path: &Path) -> bool;
    fn parse(&self, content: &str) -> Result<Vec<Dependency>, String>;
}

// ─── Cargo.toml Parser ───────────────────────────────────────────────────────

fn parse_cargo_toml(content: &str) -> Result<Vec<Dependency>, String> {
    let mut deps = Vec::new();
    let mut current_section: Option<&str> = None;

    for line in content.lines() {
        let trimmed = line.trim();

        // Skip comments and empty lines
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Detect section headers
        if trimmed.starts_with('[') {
            if trimmed.starts_with("[dependencies]") {
                current_section = Some("dependencies");
            } else if trimmed.starts_with("[dev-dependencies]")
                || trimmed.starts_with("[dev-dependencies.")
            {
                current_section = Some("dev-dependencies");
            } else if trimmed.starts_with("[build-dependencies]") {
                current_section = Some("build-dependencies");
            } else {
                current_section = None;
            }
            continue;
        }

        // Parse dependency lines within relevant sections
        if let Some(section) = current_section {
            if let Some((name, version)) = parse_cargo_dep_line(trimmed) {
                let is_dev = section == "dev-dependencies";
                deps.push(Dependency {
                    name: name.to_string(),
                    version,
                    ecosystem: Ecosystem::Cargo,
                    is_direct: true,
                    is_dev,
                    source_path: None,
                });
            }
        }
    }

    Ok(deps)
}

fn parse_cargo_dep_line(line: &str) -> Option<(&str, String)> {
    // Handle: name = "version"
    // Handle: name = { version = "version", features = [...] }
    // Handle: name = { path = "..." }
    let eq_pos = line.find('=')?;
    let name = line[..eq_pos].trim();
    let value = line[eq_pos + 1..].trim();

    if name.is_empty() || !is_valid_crate_name(name) {
        return None;
    }

    let version = if value.starts_with('"') {
        // Simple string version: "1.2.3"
        extract_quoted_string(value).unwrap_or_else(|| "unknown".to_string())
    } else if value.starts_with('{') {
        // Inline table: { version = "1.2.3", ... }
        extract_version_from_inline_table(value)
    } else {
        "unknown".to_string()
    };

    Some((name, version))
}

fn is_valid_crate_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

fn extract_quoted_string(s: &str) -> Option<String> {
    let s = s.trim_start_matches('"');
    let end = s.find('"')?;
    Some(s[..end].to_string())
}

fn extract_version_from_inline_table(table: &str) -> String {
    if let Some(pos) = table.find("version") {
        let rest = table[pos + 7..].trim_start();
        if let Some(rest) = rest.strip_prefix('=') {
            if let Some(v) = extract_quoted_string(rest.trim_start()) {
                return v;
            }
        }
    }
    if table.contains("path") {
        return "path-only".to_string();
    }
    "unknown".to_string()
}

// ─── package.json Parser ─────────────────────────────────────────────────────

fn parse_package_json(content: &str) -> Result<Vec<Dependency>, String> {
    let mut deps = Vec::new();

    // Handle both multi-line and single-line JSON
    // Find "dependencies" and "devDependencies" blocks
    for (section_name, is_dev) in &[("dependencies", false), ("devDependencies", true)] {
        let search_key = format!("\"{}\"", section_name);
        let mut search_from = 0;

        while let Some(key_pos) = content[search_from..].find(&search_key) {
            let abs_pos = search_from + key_pos;
            search_from = abs_pos + search_key.len();

            // Find the opening brace after the key
            let after_key = &content[abs_pos + search_key.len()..];
            let trimmed_after = after_key.trim_start();

            if !trimmed_after.starts_with(':') {
                continue;
            }

            let after_colon = trimmed_after[1..].trim_start();
            if !after_colon.starts_with('{') {
                continue;
            }

            // Find the matching closing brace
            let block_content = &after_colon[1..]; // skip opening {

            let mut brace_count = 1;
            let mut end_pos = 0;
            let mut in_string = false;
            let mut escape_next = false;

            for (i, c) in block_content.chars().enumerate() {
                if escape_next {
                    escape_next = false;
                    continue;
                }
                if c == '\\' && in_string {
                    escape_next = true;
                    continue;
                }
                if c == '"' {
                    in_string = !in_string;
                    continue;
                }
                if !in_string {
                    if c == '{' {
                        brace_count += 1;
                    } else if c == '}' {
                        brace_count -= 1;
                        if brace_count == 0 {
                            end_pos = i;
                            break;
                        }
                    }
                }
            }

            if end_pos == 0 {
                continue;
            }

            let deps_block = &block_content[..end_pos];

            // Parse key-value pairs from the block
            for line in deps_block.split(',') {
                let trimmed = line.trim();
                if let Some((name, version)) = parse_npm_dep_line(trimmed) {
                    deps.push(Dependency {
                        name,
                        version,
                        ecosystem: Ecosystem::Npm,
                        is_direct: true,
                        is_dev: *is_dev,
                        source_path: None,
                    });
                }
            }

            break; // Only process first occurrence of each section
        }
    }

    Ok(deps)
}

fn parse_npm_dep_line(line: &str) -> Option<(String, String)> {
    // Handle: "package-name": "version"
    // Handle: "package-name": "^1.2.3"
    // Handle: "package-name": "git+https://..."
    let colon_pos = line.find(':')?;
    let name_part = line[..colon_pos]
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .trim_matches(',');
    let value_part = line[colon_pos + 1..].trim();

    if name_part.is_empty() || name_part.starts_with('{') || name_part.starts_with('}') {
        return None;
    }

    let version = extract_quoted_string(value_part).unwrap_or_else(|| "unknown".to_string());

    Some((name_part.to_string(), version))
}

// ─── requirements.txt Parser ─────────────────────────────────────────────────

fn parse_requirements_txt(content: &str) -> Result<Vec<Dependency>, String> {
    let mut deps = Vec::new();

    for line in content.lines() {
        let trimmed = line.trim();

        // Skip comments, empty lines, and options
        if trimmed.is_empty()
            || trimmed.starts_with('#')
            || trimmed.starts_with('-')
            || trimmed.starts_with('[')
        {
            continue;
        }

        // Skip URLs and git repos
        if trimmed.starts_with("http://")
            || trimmed.starts_with("https://")
            || trimmed.starts_with("git+")
        {
            continue;
        }

        if let Some((name, version)) = parse_pip_dep_line(trimmed) {
            deps.push(Dependency {
                name,
                version,
                ecosystem: Ecosystem::Pip,
                is_direct: true,
                is_dev: false,
                source_path: None,
            });
        }
    }

    Ok(deps)
}

fn parse_pip_dep_line(line: &str) -> Option<(String, String)> {
    // Handle: package==1.2.3
    // Handle: package>=1.2.3
    // Handle: package~=1.2.3
    // Handle: package!=1.2.3
    // Handle: package (no version)
    // Handle: package[extra]==1.2.3

    let mut name = String::new();
    let mut version = "any".to_string();

    // Find version specifier
    let mut found_op = false;
    for op in ["==", ">=", "<=", "!=", "~=", ">", "<"] {
        if let Some(pos) = line.find(op) {
            name = line[..pos].trim().to_string();
            let ver_part = line[pos + op.len()..].trim();
            // Take first version if comma-separated
            version = ver_part
                .split(',')
                .next()
                .unwrap_or("any")
                .trim()
                .to_string();
            found_op = true;
            break;
        }
    }

    // No version operator found - entire line is the package name
    if !found_op {
        name = line.trim().to_string();
    }

    // Remove extras from name: package[extra] -> package
    if let Some(pos) = name.find('[') {
        name = name[..pos].to_string();
    }

    if name.is_empty() || !is_valid_pip_name(&name) {
        return None;
    }

    Some((name, version))
}

fn is_valid_pip_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

// ─── go.mod Parser ───────────────────────────────────────────────────────────

fn parse_go_mod(content: &str) -> Result<Vec<Dependency>, String> {
    let mut deps = Vec::new();
    let mut in_require = false;

    for line in content.lines() {
        let trimmed = line.trim();

        // Skip comments and empty lines
        if trimmed.is_empty() || trimmed.starts_with("//") {
            continue;
        }

        // Detect require block
        if trimmed.starts_with("require (") || trimmed == "require (" {
            in_require = true;
            continue;
        }

        if trimmed == ")" {
            in_require = false;
            continue;
        }

        // Single-line require: require module/path v1.2.3
        if trimmed.starts_with("require ") && !trimmed.contains('(') {
            let rest = trimmed["require ".len()..].trim();
            if let Some((name, version)) = parse_go_module_line(rest) {
                deps.push(Dependency {
                    name,
                    version,
                    ecosystem: Ecosystem::Go,
                    is_direct: true,
                    is_dev: false,
                    source_path: None,
                });
            }
            continue;
        }

        // Inside require block
        if in_require {
            if let Some((name, version)) = parse_go_module_line(trimmed) {
                deps.push(Dependency {
                    name,
                    version,
                    ecosystem: Ecosystem::Go,
                    is_direct: true,
                    is_dev: false,
                    source_path: None,
                });
            }
        }
    }

    Ok(deps)
}

fn parse_go_module_line(line: &str) -> Option<(String, String)> {
    // Handle: github.com/user/module v1.2.3
    // Handle: github.com/user/module v1.2.3 // indirect
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return None;
    }

    let name = parts[0].to_string();
    let version = parts[1].to_string();

    if !name.contains('/') {
        return None;
    }

    Some((name, version))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_detect_manifest_type() {
        assert_eq!(
            detect_manifest_type(Path::new("Cargo.toml")),
            ManifestType::CargoToml
        );
        assert_eq!(
            detect_manifest_type(Path::new("package.json")),
            ManifestType::PackageJson
        );
        assert_eq!(
            detect_manifest_type(Path::new("requirements.txt")),
            ManifestType::RequirementsTxt
        );
        assert_eq!(
            detect_manifest_type(Path::new("go.mod")),
            ManifestType::GoMod
        );
        assert_eq!(
            detect_manifest_type(Path::new("unknown.txt")),
            ManifestType::Unknown
        );
    }

    #[test]
    fn test_parse_cargo_toml_simple() {
        let content = r#"
[package]
name = "my-app"
version = "0.1.0"

[dependencies]
serde = "1.0"
tokio = { version = "1.28", features = ["full"] }
rand = "0.8"

[dev-dependencies]
criterion = "0.5"
"#;
        let deps = parse_cargo_toml(content).unwrap();
        assert_eq!(deps.len(), 4);

        let serde_dep = deps.iter().find(|d| d.name == "serde").unwrap();
        assert_eq!(serde_dep.version, "1.0");
        assert!(!serde_dep.is_dev);

        let tokio_dep = deps.iter().find(|d| d.name == "tokio").unwrap();
        assert_eq!(tokio_dep.version, "1.28");

        let rand_dep = deps.iter().find(|d| d.name == "rand").unwrap();
        assert_eq!(rand_dep.version, "0.8");

        let criterion_dep = deps.iter().find(|d| d.name == "criterion").unwrap();
        assert!(criterion_dep.is_dev);
    }

    #[test]
    fn test_parse_cargo_toml_path_dep() {
        let content = r#"
[dependencies]
my-lib = { path = "../my-lib" }
"#;
        let deps = parse_cargo_toml(content).unwrap();
        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, "my-lib");
        assert_eq!(deps[0].version, "path-only");
    }

    #[test]
    fn test_parse_package_json() {
        let content = r#"{
  "name": "my-app",
  "version": "1.0.0",
  "dependencies": {
    "express": "^4.18.0",
    "lodash": "~4.17.21"
  },
  "devDependencies": {
    "jest": "^29.0.0",
    "typescript": "^5.0.0"
  }
}"#;
        let deps = parse_package_json(content).unwrap();
        assert_eq!(deps.len(), 4);

        let express = deps.iter().find(|d| d.name == "express").unwrap();
        assert_eq!(express.version, "^4.18.0");
        assert!(!express.is_dev);

        let jest = deps.iter().find(|d| d.name == "jest").unwrap();
        assert!(jest.is_dev);
    }

    #[test]
    fn test_parse_requirements_txt() {
        let content = r#"
# Core dependencies
requests==2.31.0
flask>=2.3.0
numpy~=1.24.0
pandas
sqlalchemy[asyncio]==2.0.0

# Dev dependencies
-r dev-requirements.txt
pytest>=7.0
"#;
        let deps = parse_requirements_txt(content).unwrap();
        assert_eq!(deps.len(), 6);

        let requests = deps.iter().find(|d| d.name == "requests").unwrap();
        assert_eq!(requests.version, "2.31.0");

        let numpy = deps.iter().find(|d| d.name == "numpy").unwrap();
        assert_eq!(numpy.version, "1.24.0");

        let pandas = deps.iter().find(|d| d.name == "pandas").unwrap();
        assert_eq!(pandas.version, "any");

        let sqlalchemy = deps.iter().find(|d| d.name == "sqlalchemy").unwrap();
        assert_eq!(sqlalchemy.version, "2.0.0");
    }

    #[test]
    fn test_parse_go_mod() {
        let content = r#"
module github.com/my/app

go 1.21

require (
    github.com/gin-gonic/gin v1.9.1
    github.com/stretchr/testify v1.8.4
)

require github.com/google/uuid v1.4.0
"#;
        let deps = parse_go_mod(content).unwrap();
        assert_eq!(deps.len(), 3);

        let gin = deps
            .iter()
            .find(|d| d.name == "github.com/gin-gonic/gin")
            .unwrap();
        assert_eq!(gin.version, "v1.9.1");
        assert_eq!(gin.ecosystem, Ecosystem::Go);
    }

    #[test]
    fn test_parse_unknown_manifest() {
        let result = parse_manifest(Path::new("unknown.txt"), "content");
        assert!(result.is_err());
    }

    #[test]
    fn test_cargo_toml_parser_trait() {
        assert!(detect_manifest_type(Path::new("Cargo.toml")) == ManifestType::CargoToml);
        assert!(detect_manifest_type(Path::new("package.json")) != ManifestType::CargoToml);

        let content = r#"
[dependencies]
serde = "1.0"
"#;
        let deps = parse_cargo_toml(content).unwrap();
        assert_eq!(deps.len(), 1);
    }
}
