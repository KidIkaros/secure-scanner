//! SBOM (Software Bill of Materials) generation
//!
//! Supports two formats:
//! - SPDX 2.3 (Software Package Data Exchange)
//! - CycloneDX 1.4 (OWASP standard)

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::supply_chain::types::{Dependency, Ecosystem};
use crate::supply_chain::{detect_manifest_type, parse_manifest};

/// SBOM output format
#[derive(Debug, Clone, Copy)]
pub enum SbomFormat {
    /// SPDX 2.3 JSON format
    Spdx,
    /// CycloneDX 1.4 JSON format
    CycloneDx,
}

/// Configuration for SBOM generation
#[derive(Debug, Clone)]
pub struct SbomConfig {
    /// Name of the project/component being described
    pub name: String,
    /// Version of the project
    pub version: String,
    /// Supplier/organization name
    pub supplier: Option<String>,
    /// License of the project
    pub license: Option<String>,
    /// Output format
    pub format: SbomFormat,
}

impl Default for SbomConfig {
    fn default() -> Self {
        Self {
            name: "unknown".into(),
            version: "0.0.0".into(),
            supplier: None,
            license: None,
            format: SbomFormat::Spdx,
        }
    }
}

/// SBOM generator
pub struct SbomGenerator {
    config: SbomConfig,
}

impl SbomGenerator {
    pub fn new(config: SbomConfig) -> Self {
        Self { config }
    }

    /// Generate an SBOM from a list of dependencies
    pub fn generate(&self, dependencies: &[Dependency]) -> String {
        match self.config.format {
            SbomFormat::Spdx => self.generate_spdx(dependencies),
            SbomFormat::CycloneDx => self.generate_cyclonedx(dependencies),
        }
    }

    /// Generate SBOM by scanning a project directory for manifests
    pub fn generate_from_directory(&self, dir: &Path) -> Result<String, String> {
        let deps = Self::collect_dependencies(dir)?;
        Ok(self.generate(&deps))
    }

    /// Collect all dependencies from manifests in a directory
    fn collect_dependencies(dir: &Path) -> Result<Vec<Dependency>, String> {
        let mut deps = Vec::new();
        Self::_walk_manifests(dir, &mut deps)?;
        Ok(deps)
    }

    fn _walk_manifests(dir: &Path, deps: &mut Vec<Dependency>) -> Result<(), String> {
        let entries =
            std::fs::read_dir(dir).map_err(|e| format!("Cannot read {:?}: {}", dir, e))?;

        for entry in entries {
            let entry = entry.map_err(|e| format!("Error reading entry: {}", e))?;
            let path = entry.path();

            if path.is_dir() {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if matches!(
                        name,
                        ".git"
                            | "node_modules"
                            | "__pycache__"
                            | ".venv"
                            | "venv"
                            | "target"
                            | "dist"
                            | "build"
                            | ".cache"
                    ) {
                        continue;
                    }
                }
                Self::_walk_manifests(&path, deps)?;
            } else if path.is_file() {
                let manifest_type = detect_manifest_type(&path);
                if manifest_type != crate::supply_chain::ManifestType::Unknown {
                    if let Ok(content) = std::fs::read_to_string(&path) {
                        if let Ok(mut manifest_deps) = parse_manifest(&path, &content) {
                            deps.append(&mut manifest_deps);
                        }
                    }
                }
            }
        }

        Ok(())
    }

    /// Generate SPDX 2.3 JSON
    fn generate_spdx(&self, dependencies: &[Dependency]) -> String {
        let timestamp = Self::iso8601_now();
        let spdx_id = format!("SPDXRef-{}", sanitize_id(&self.config.name));

        let mut json = String::new();
        json.push_str("{\n");
        json.push_str("  \"spdxVersion\": \"SPDX-2.3\",\n");
        json.push_str("  \"dataLicense\": \"CC0-1.0\",\n");
        json.push_str(&format!("  \"SPDXID\": \"{}\",\n", spdx_id));
        json.push_str(&format!(
            "  \"name\": \"{}\",\n",
            escape_json(&self.config.name)
        ));
        json.push_str(&format!(
            "  \"versionInfo\": \"{}\",\n",
            self.config.version
        ));
        json.push_str(&format!(
            "  \"documentNamespace\": \"https://spdx.org/spdxdocs/{}/{}-{}\",\n",
            escape_json(&self.config.name),
            self.config.version,
            timestamp
        ));

        json.push_str("  \"creationInfo\": {\n");
        json.push_str("    \"created\": \"");
        json.push_str(&timestamp);
        json.push_str("\",\n");
        json.push_str("    \"creators\": [\"Tool: secure-scanner\"],\n");
        json.push_str("    \"licenseListVersion\": \"3.24\"\n");
        json.push_str("  },\n");

        if let Some(supplier) = &self.config.supplier {
            json.push_str(&format!(
                "  \"supplier\": \"Organization: {}\",\n",
                escape_json(supplier)
            ));
        }

        json.push_str("  \"packages\": [\n");

        // Root package
        json.push_str("    {\n");
        json.push_str(&format!("      \"SPDXID\": \"{}\",\n", spdx_id));
        json.push_str(&format!(
            "      \"name\": \"{}\",\n",
            escape_json(&self.config.name)
        ));
        json.push_str(&format!(
            "      \"versionInfo\": \"{}\",\n",
            self.config.version
        ));
        json.push_str("      \"filesAnalyzed\": false,\n");
        json.push_str("      \"downloadLocation\": \"NOASSERTION\",\n");
        if let Some(license) = &self.config.license {
            json.push_str(&format!(
                "      \"licenseDeclared\": \"{}\",\n",
                escape_json(license)
            ));
        }
        json.push_str("      \"licenseConcluded\": \"NOASSERTION\",\n");
        json.push_str("      \"copyrightText\": \"NOASSERTION\"\n");
        json.push_str("    }");

        // Dependency packages
        for dep in dependencies.iter() {
            json.push_str(",\n");
            let dep_id = format!("SPDXRef-{}", sanitize_id(&dep.name));

            json.push_str("    {\n");
            json.push_str(&format!("      \"SPDXID\": \"{}\",\n", dep_id));
            json.push_str(&format!(
                "      \"name\": \"{}\",\n",
                escape_json(&dep.name)
            ));
            json.push_str(&format!(
                "      \"versionInfo\": \"{}\",\n",
                escape_json(&dep.version)
            ));
            json.push_str("      \"filesAnalyzed\": false,\n");
            json.push_str("      \"downloadLocation\": \"NOASSERTION\",\n");
            json.push_str("      \"externalRefs\": [\n");
            json.push_str("        {\n");
            json.push_str("          \"referenceCategory\": \"PACKAGE-MANAGER\",\n");
            json.push_str(&format!(
                "          \"referenceType\": \"purl{}\",\n",
                ecosystem_purl_type(&dep.ecosystem)
            ));
            json.push_str(&format!(
                "          \"referenceLocator\": \"pkg:{}/{}@{}\"\n",
                ecosystem_purl_prefix(&dep.ecosystem),
                escape_json(&dep.name),
                escape_json(&dep.version)
            ));
            json.push_str("        }\n");
            json.push_str("      ],\n");
            json.push_str("      \"licenseConcluded\": \"NOASSERTION\",\n");
            json.push_str("      \"copyrightText\": \"NOASSERTION\"\n");
            json.push_str("    }");
        }

        json.push_str("\n  ],\n");

        // Relationships
        json.push_str("  \"relationships\": [\n");
        for (i, dep) in dependencies.iter().enumerate() {
            let dep_id = format!("SPDXRef-{}", sanitize_id(&dep.name));
            json.push_str(&format!(
                "    {{\n      \"spdxElementId\": \"{}\",\n      \"relatedSpdxElement\": \"{}\",\n      \"relationshipType\": \"DEPENDS_ON\"\n    }}",
                spdx_id, dep_id
            ));
            if i < dependencies.len() - 1 {
                json.push(',');
            }
            json.push('\n');
        }
        json.push_str("  ]\n");
        json.push_str("}\n");

        json
    }

    /// Generate CycloneDX 1.4 JSON
    fn generate_cyclonedx(&self, dependencies: &[Dependency]) -> String {
        let timestamp = Self::iso8601_now();
        let serial_number = Self::generate_uuid();

        let mut json = String::new();
        json.push_str("{\n");
        json.push_str("  \"$schema\": \"http://cyclonedx.org/schema/bom-1.4.schema.json\",\n");
        json.push_str("  \"bomFormat\": \"CycloneDX\",\n");
        json.push_str("  \"specVersion\": \"1.4\",\n");
        json.push_str(&format!("  \"serialNumber\": \"{}\",\n", serial_number));
        json.push_str("  \"version\": 1,\n");

        json.push_str("  \"metadata\": {\n");
        json.push_str(&format!("    \"timestamp\": \"{}\",\n", timestamp));
        json.push_str("    \"tools\": [\n");
        json.push_str("      {\n");
        json.push_str("        \"vendor\": \"secure-scanner\",\n");
        json.push_str("        \"name\": \"secure-scanner\",\n");
        json.push_str("        \"version\": \"0.1.0\"\n");
        json.push_str("      }\n");
        json.push_str("    ],\n");

        json.push_str("    \"component\": {\n");
        json.push_str("      \"type\": \"application\",\n");
        json.push_str(&format!(
            "      \"name\": \"{}\",\n",
            escape_json(&self.config.name)
        ));
        json.push_str(&format!(
            "      \"version\": \"{}\",\n",
            self.config.version
        ));
        json.push_str("      \"bom-ref\": \"");
        json.push_str(&escape_json(&self.config.name));
        json.push_str("\"\n");
        if let Some(supplier) = &self.config.supplier {
            json.push_str(",\n");
            json.push_str("      \"supplier\": {\n");
            json.push_str(&format!(
                "        \"name\": \"{}\"\n",
                escape_json(supplier)
            ));
            json.push_str("      }\n");
        }
        json.push_str("    }\n");
        json.push_str("  },\n");

        json.push_str("  \"components\": [\n");
        for (i, dep) in dependencies.iter().enumerate() {
            json.push_str("    {\n");
            json.push_str(&format!(
                "      \"type\": \"{}\",\n",
                ecosystem_component_type(&dep.ecosystem)
            ));
            json.push_str(&format!(
                "      \"name\": \"{}\",\n",
                escape_json(&dep.name)
            ));
            json.push_str(&format!(
                "      \"version\": \"{}\",\n",
                escape_json(&dep.version)
            ));
            json.push_str("      \"bom-ref\": \"");
            json.push_str(&format!(
                "pkg:{}/{}@{}",
                ecosystem_purl_prefix(&dep.ecosystem),
                dep.name,
                dep.version
            ));
            json.push_str("\",\n");
            json.push_str("      \"purl\": \"");
            json.push_str(&format!(
                "pkg:{}/{}@{}",
                ecosystem_purl_prefix(&dep.ecosystem),
                dep.name,
                dep.version
            ));
            json.push_str("\"\n");
            json.push_str("    }");
            if i < dependencies.len() - 1 {
                json.push(',');
            }
            json.push('\n');
        }
        json.push_str("  ],\n");

        json.push_str("  \"dependencies\": [\n");
        json.push_str("    {\n");
        json.push_str("      \"ref\": \"");
        json.push_str(&escape_json(&self.config.name));
        json.push_str("\",\n");
        json.push_str("      \"dependsOn\": [\n");
        for (i, dep) in dependencies.iter().enumerate() {
            json.push_str("        \"");
            json.push_str(&format!(
                "pkg:{}/{}@{}",
                ecosystem_purl_prefix(&dep.ecosystem),
                dep.name,
                dep.version
            ));
            json.push('"');
            if i < dependencies.len() - 1 {
                json.push(',');
            }
            json.push('\n');
        }
        json.push_str("      ]\n");
        json.push_str("    }\n");
        json.push_str("  ]\n");
        json.push_str("}\n");

        json
    }

    fn iso8601_now() -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let year = 1970 + now / 31536000;
        let day_of_year = (now % 31536000) / 86400;
        let month = day_of_year / 30 + 1;
        let day = day_of_year % 30 + 1;
        let hour = (now % 86400) / 3600;
        let minute = (now % 3600) / 60;
        let second = now % 60;
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
            year, month, day, hour, minute, second
        )
    }

    fn generate_uuid() -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        format!(
            "urn:uuid:{:08x}-0000-4000-a000-{:012x}",
            now as u32,
            now.wrapping_mul(0x123456789abcdef0)
        )
    }
}

fn sanitize_id(name: &str) -> String {
    name.chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect()
}

fn escape_json(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

fn ecosystem_purl_prefix(ecosystem: &Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Cargo => "cargo",
        Ecosystem::Npm => "npm",
        Ecosystem::Pip => "pypi",
        Ecosystem::Go => "golang",
        Ecosystem::Maven => "maven",
        Ecosystem::NuGet => "nuget",
        Ecosystem::RubyGems => "gem",
        Ecosystem::Unknown => "generic",
    }
}

fn ecosystem_purl_type(ecosystem: &Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Cargo => "-cargo",
        Ecosystem::Npm => "-npm",
        Ecosystem::Pip => "-pypi",
        Ecosystem::Go => "-golang",
        Ecosystem::Maven => "-maven",
        Ecosystem::NuGet => "-nuget",
        Ecosystem::RubyGems => "-gem",
        Ecosystem::Unknown => "",
    }
}

fn ecosystem_component_type(ecosystem: &Ecosystem) -> &'static str {
    match ecosystem {
        Ecosystem::Cargo
        | Ecosystem::Npm
        | Ecosystem::Pip
        | Ecosystem::Go
        | Ecosystem::Maven
        | Ecosystem::NuGet
        | Ecosystem::RubyGems
        | Ecosystem::Unknown => "library",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_deps() -> Vec<Dependency> {
        vec![
            Dependency {
                name: "serde".into(),
                version: "1.0.197".into(),
                ecosystem: Ecosystem::Cargo,
                is_direct: true,
                is_dev: false,
                source_path: None,
            },
            Dependency {
                name: "express".into(),
                version: "4.18.2".into(),
                ecosystem: Ecosystem::Npm,
                is_direct: true,
                is_dev: false,
                source_path: None,
            },
            Dependency {
                name: "requests".into(),
                version: "2.31.0".into(),
                ecosystem: Ecosystem::Pip,
                is_direct: false,
                is_dev: false,
                source_path: None,
            },
        ]
    }

    #[test]
    fn test_generate_spdx() {
        let config = SbomConfig {
            name: "my-project".into(),
            version: "1.0.0".into(),
            supplier: Some("Acme Corp".into()),
            license: Some("MIT".into()),
            format: SbomFormat::Spdx,
        };
        let generator = SbomGenerator::new(config);
        let deps = sample_deps();
        let output = generator.generate(&deps);

        assert!(output.contains("\"spdxVersion\": \"SPDX-2.3\""));
        assert!(output.contains("\"name\": \"my-project\""));
        assert!(output.contains("\"versionInfo\": \"1.0.0\""));
        assert!(output.contains("\"supplier\": \"Organization: Acme Corp\""));
        assert!(output.contains("\"licenseDeclared\": \"MIT\""));
        assert!(output.contains("\"name\": \"serde\""));
        assert!(output.contains("\"name\": \"express\""));
        assert!(output.contains("\"name\": \"requests\""));
        assert!(output.contains("\"relationshipType\": \"DEPENDS_ON\""));
    }

    #[test]
    fn test_generate_cyclonedx() {
        let config = SbomConfig {
            name: "my-project".into(),
            version: "1.0.0".into(),
            supplier: Some("Acme Corp".into()),
            license: None,
            format: SbomFormat::CycloneDx,
        };
        let generator = SbomGenerator::new(config);
        let deps = sample_deps();
        let output = generator.generate(&deps);

        assert!(output.contains("\"bomFormat\": \"CycloneDX\""));
        assert!(output.contains("\"specVersion\": \"1.4\""));
        assert!(output.contains("\"name\": \"my-project\""));
        assert!(output.contains("\"version\": \"1.0.0\""));
        assert!(output.contains("\"name\": \"Acme Corp\""));
        assert!(output.contains("\"name\": \"serde\""));
        assert!(output.contains("\"name\": \"express\""));
        assert!(output.contains("\"name\": \"requests\""));
        assert!(output.contains("\"type\": \"library\""));
        assert!(output.contains("\"purl\": \"pkg:cargo/serde@1.0.197\""));
        assert!(output.contains("\"purl\": \"pkg:npm/express@4.18.2\""));
        assert!(output.contains("\"purl\": \"pkg:pypi/requests@2.31.0\""));
    }

    #[test]
    fn test_ecosystem_purl_prefix() {
        assert_eq!(ecosystem_purl_prefix(&Ecosystem::Cargo), "cargo");
        assert_eq!(ecosystem_purl_prefix(&Ecosystem::Npm), "npm");
        assert_eq!(ecosystem_purl_prefix(&Ecosystem::Pip), "pypi");
        assert_eq!(ecosystem_purl_prefix(&Ecosystem::Go), "golang");
        assert_eq!(ecosystem_purl_prefix(&Ecosystem::Maven), "maven");
        assert_eq!(ecosystem_purl_prefix(&Ecosystem::NuGet), "nuget");
        assert_eq!(ecosystem_purl_prefix(&Ecosystem::RubyGems), "gem");
    }

    #[test]
    fn test_sanitize_id() {
        assert_eq!(sanitize_id("my-project"), "my_project");
        assert_eq!(sanitize_id("@scope/pkg"), "_scope_pkg");
        assert_eq!(sanitize_id("normal_name"), "normal_name");
    }
}
