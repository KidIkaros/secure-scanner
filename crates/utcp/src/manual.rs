//! UTCP Manual generator for Secure Scanner
//!
//! Generates a UTCP v1.1 manual that describes all scanner capabilities as tools.
//! AI agents fetch this manual to discover and call scanner tools directly.

use serde_json::{json, Value};

/// Generate the complete UTCP manual for the secure scanner
pub fn generate_scanner_manual(base_url: &str, api_key: Option<&str>) -> Value {
    let auth_section = if let Some(key) = api_key {
        json!({
            "auth_type": "api_key",
            "api_key": key,
            "var_name": "X-API-Key",
            "location": "header"
        })
    } else {
        json!(null)
    };

    json!({
        "manual_version": "1.1.0",
        "utcp_version": "1.1",
        "info": {
            "title": "Secure Scanner API",
            "version": "0.1.0",
            "description": "Multi-stage security scanner with native crypto, behavioral detection, supply chain scanning, file integrity monitoring, and threat intelligence."
        },
        "tools": [
            scan_file_tool(base_url),
            scan_directory_tool(base_url),
            check_hash_tool(base_url),
            analyze_behavior_tool(base_url),
            supply_chain_scan_tool(base_url),
            fim_init_tool(base_url),
            fim_check_tool(base_url),
            intel_check_tool(base_url),
            intel_scan_tool(base_url),
            create_blob_tool(base_url),
            recover_blob_tool(base_url),
        ],
        "auth": auth_section,
        "variables": {
            "base_url": base_url
        }
    })
}

fn scan_file_tool(base_url: &str) -> Value {
    json!({
        "name": "scan_file",
        "description": "Scan a single file through the multi-stage detection pipeline (file type, hash, signature, behavioral analysis). Returns clean/infected/suspicious status with threat details.",
        "tags": ["scanner", "file", "malware"],
        "inputs": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute path to the file to scan"
                }
            },
            "required": ["path"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "status": { "type": "string", "enum": ["clean", "infected", "suspicious", "error", "skipped"] },
                "path": { "type": "string" },
                "file_type": { "type": "string" },
                "threat": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "severity": { "type": "string" },
                        "engine": { "type": "string" }
                    }
                },
                "scan_time_ms": { "type": "integer" },
                "behavioral_findings": { "type": "integer" },
                "behavioral_summary": {
                    "type": "object",
                    "properties": {
                        "threat_level": { "type": "string" },
                        "total_findings": { "type": "integer" },
                        "critical": { "type": "integer" },
                        "high": { "type": "integer" },
                        "medium": { "type": "integer" },
                        "low": { "type": "integer" }
                    }
                }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/scan/file", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn scan_directory_tool(base_url: &str) -> Value {
    json!({
        "name": "scan_directory",
        "description": "Recursively scan a directory through the multi-stage detection pipeline. Returns summary with per-file results.",
        "tags": ["scanner", "directory", "recursive"],
        "inputs": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Absolute path to the directory to scan"
                },
                "max_depth": {
                    "type": "integer",
                    "description": "Maximum directory traversal depth (default: 10)"
                },
                "max_file_size_mb": {
                    "type": "integer",
                    "description": "Maximum file size in MB to scan (default: 100)"
                }
            },
            "required": ["path"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "total_files": { "type": "integer" },
                "clean_files": { "type": "integer" },
                "infected_files": { "type": "integer" },
                "suspicious_files": { "type": "integer" },
                "error_files": { "type": "integer" },
                "skipped_files": { "type": "integer" },
                "total_scan_time_ms": { "type": "integer" },
                "threats": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "path": { "type": "string" },
                            "name": { "type": "string" },
                            "severity": { "type": "string" },
                            "engine": { "type": "string" }
                        }
                    }
                }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/scan/directory", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn check_hash_tool(base_url: &str) -> Value {
    json!({
        "name": "check_hash",
        "description": "Check a SHA256 or SHA3-256 hash against the known malware database. Returns threat information if the hash is known.",
        "tags": ["hash", "lookup", "malware"],
        "inputs": {
            "type": "object",
            "properties": {
                "hash": {
                    "type": "string",
                    "description": "SHA256 or SHA3-256 hash to check (hex-encoded)"
                }
            },
            "required": ["hash"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "found": { "type": "boolean" },
                "threat": {
                    "type": "object",
                    "properties": {
                        "name": { "type": "string" },
                        "severity": { "type": "string" },
                        "type": { "type": "string" }
                    }
                }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/hash/check", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn analyze_behavior_tool(base_url: &str) -> Value {
    json!({
        "name": "analyze_behavior",
        "description": "Analyze file content for behavioral indicators of compromise using Sigma rules and MITRE ATT&CK mapping. Returns findings with severity levels and technique mappings.",
        "tags": ["behavior", "sigma", "mitre-attack"],
        "inputs": {
            "type": "object",
            "properties": {
                "content": {
                    "type": "string",
                    "description": "File content to analyze (UTF-8 text)"
                },
                "verbose": {
                    "type": "boolean",
                    "description": "Include detailed finding evidence (default: false)"
                }
            },
            "required": ["content"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "threat_level": { "type": "string" },
                "total_findings": { "type": "integer" },
                "critical": { "type": "integer" },
                "high": { "type": "integer" },
                "medium": { "type": "integer" },
                "low": { "type": "integer" },
                "max_risk": { "type": "number" },
                "avg_risk": { "type": "number" },
                "techniques": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": { "type": "string" },
                            "name": { "type": "string" },
                            "tactic": { "type": "string" }
                        }
                    }
                },
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "severity": { "type": "string" },
                            "description": { "type": "string" },
                            "source": { "type": "string" },
                            "confidence": { "type": "integer" },
                            "risk_score": { "type": "number" }
                        }
                    }
                }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/analyze/behavior", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn supply_chain_scan_tool(base_url: &str) -> Value {
    json!({
        "name": "supply_chain_scan",
        "description": "Scan project dependencies for known vulnerabilities and typosquatting. Supports Cargo.toml, package.json, requirements.txt, and go.mod.",
        "tags": ["supply-chain", "dependencies", "vulnerability", "typosquat"],
        "inputs": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to project directory"
                },
                "check_vulnerabilities": {
                    "type": "boolean",
                    "description": "Check for known CVEs (default: true)"
                },
                "check_typosquatting": {
                    "type": "boolean",
                    "description": "Check for typosquatting (default: true)"
                },
                "include_dev_deps": {
                    "type": "boolean",
                    "description": "Include dev dependencies (default: true)"
                }
            },
            "required": ["path"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "total_dependencies": { "type": "integer" },
                "ecosystems": { "type": "array", "items": { "type": "string" } },
                "overall_risk": { "type": "string", "enum": ["LOW", "MEDIUM", "HIGH", "CRITICAL"] },
                "critical_count": { "type": "integer" },
                "high_count": { "type": "integer" },
                "medium_count": { "type": "integer" },
                "low_count": { "type": "integer" },
                "findings": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "title": { "type": "string" },
                            "description": { "type": "string" },
                            "level": { "type": "string" },
                            "dependency_name": { "type": "string" },
                            "cve_id": { "type": "string" },
                            "recommendation": { "type": "string" }
                        }
                    }
                }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/supply-chain/scan", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn fim_init_tool(base_url: &str) -> Value {
    json!({
        "name": "fim_init",
        "description": "Create a file integrity monitoring baseline snapshot. Captures SHA256+SHA3-256 hashes, permissions, and metadata for all files in a directory.",
        "tags": ["fim", "baseline", "integrity"],
        "inputs": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to directory to snapshot"
                },
                "label": {
                    "type": "string",
                    "description": "Optional label for the snapshot"
                }
            },
            "required": ["path"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "file_count": { "type": "integer" },
                "root_path": { "type": "string" },
                "created_at": { "type": "integer" },
                "label": { "type": "string" },
                "snapshot_id": { "type": "string" }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/fim/init", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn fim_check_tool(base_url: &str) -> Value {
    json!({
        "name": "fim_check",
        "description": "Check current filesystem state against a FIM baseline. Detects created, modified, deleted files and permission changes.",
        "tags": ["fim", "check", "integrity", "changes"],
        "inputs": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to directory to check"
                },
                "snapshot_id": {
                    "type": "string",
                    "description": "Snapshot ID from fim_init"
                }
            },
            "required": ["path", "snapshot_id"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "baseline_file_count": { "type": "integer" },
                "current_file_count": { "type": "integer" },
                "total_changes": { "type": "integer" },
                "created_count": { "type": "integer" },
                "modified_count": { "type": "integer" },
                "deleted_count": { "type": "integer" },
                "permissions_changed_count": { "type": "integer" },
                "overall_severity": { "type": "string", "enum": ["INFO", "WARNING", "HIGH", "CRITICAL"] },
                "is_clean": { "type": "boolean" },
                "events": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "change_type": { "type": "string" },
                            "path": { "type": "string" },
                            "severity": { "type": "string" },
                            "description": { "type": "string" }
                        }
                    }
                }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/fim/check", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn intel_check_tool(base_url: &str) -> Value {
    json!({
        "name": "intel_check",
        "description": "Check a single value (IP, domain, URL, hash, email) against threat intelligence feeds. Returns threat actor, campaign, and MITRE ATT&CK mapping if found.",
        "tags": ["threat-intel", "ioc", "lookup"],
        "inputs": {
            "type": "object",
            "properties": {
                "value": {
                    "type": "string",
                    "description": "Value to check (IP address, domain, URL, SHA256 hash, or email)"
                }
            },
            "required": ["value"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "found": { "type": "boolean" },
                "ioc_type": { "type": "string" },
                "severity": { "type": "string" },
                "reputation": { "type": "integer" },
                "description": { "type": "string" },
                "threat_actor": { "type": "string" },
                "campaign": { "type": "string" },
                "techniques": { "type": "array", "items": { "type": "string" } },
                "tags": { "type": "array", "items": { "type": "string" } },
                "source": { "type": "string" }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/intel/check", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn intel_scan_tool(base_url: &str) -> Value {
    json!({
        "name": "intel_scan",
        "description": "Scan file content or directory for threat intelligence indicators (malicious IPs, domains, URLs, hashes, emails). Extracts IOCs using regex and matches against threat feeds.",
        "tags": ["threat-intel", "scan", "ioc", "extraction"],
        "inputs": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Path to file or directory to scan"
                }
            },
            "required": ["path"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "total_indicators_scanned": { "type": "integer" },
                "total_matches": { "type": "integer" },
                "critical_count": { "type": "integer" },
                "high_count": { "type": "integer" },
                "medium_count": { "type": "integer" },
                "low_count": { "type": "integer" },
                "info_count": { "type": "integer" },
                "unique_threat_actors": { "type": "array", "items": { "type": "string" } },
                "unique_campaigns": { "type": "array", "items": { "type": "string" } },
                "results": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "matched_value": { "type": "string" },
                            "ioc_type": { "type": "string" },
                            "severity": { "type": "string" },
                            "reputation": { "type": "integer" },
                            "description": { "type": "string" },
                            "threat_actor": { "type": "string" },
                            "campaign": { "type": "string" },
                            "context": { "type": "string" }
                        }
                    }
                }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/intel/scan", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn create_blob_tool(base_url: &str) -> Value {
    json!({
        "name": "create_blob",
        "description": "Create an encrypted seed blob using XChaCha20-Poly1305 AEAD with Argon2id KDF. Used for secure seed storage and rotation.",
        "tags": ["crypto", "seed", "encryption"],
        "inputs": {
            "type": "object",
            "properties": {
                "passphrase": {
                    "type": "string",
                    "description": "Passphrase for encryption"
                },
                "tier": {
                    "type": "string",
                    "enum": ["nano", "standard", "sovereign"],
                    "description": "Memory tier for Argon2id (default: standard)"
                }
            },
            "required": ["passphrase"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "blob_hex": { "type": "string" },
                "blob_size": { "type": "integer" },
                "tier": { "type": "string" }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/crypto/blob/create", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

fn recover_blob_tool(base_url: &str) -> Value {
    json!({
        "name": "recover_blob",
        "description": "Recover a seed from an encrypted blob using XChaCha20-Poly1305 AEAD with Argon2id KDF.",
        "tags": ["crypto", "seed", "decryption"],
        "inputs": {
            "type": "object",
            "properties": {
                "blob_hex": {
                    "type": "string",
                    "description": "Hex-encoded encrypted blob"
                },
                "passphrase": {
                    "type": "string",
                    "description": "Passphrase for decryption"
                },
                "tier": {
                    "type": "string",
                    "enum": ["nano", "standard", "sovereign"],
                    "description": "Memory tier (must match creation tier)"
                }
            },
            "required": ["blob_hex", "passphrase"]
        },
        "outputs": {
            "type": "object",
            "properties": {
                "seed_hex": { "type": "string" },
                "success": { "type": "boolean" }
            }
        },
        "tool_call_template": {
            "call_template_type": "http",
            "url": format!("{}/api/v1/crypto/blob/recover", base_url),
            "http_method": "POST",
            "body_field": "input"
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_manual_structure() {
        let manual = generate_scanner_manual("http://localhost:8080", None);
        assert_eq!(manual["manual_version"], "1.1.0");
        assert_eq!(manual["utcp_version"], "1.1");
        assert!(manual["tools"].is_array());
        assert_eq!(manual["tools"].as_array().unwrap().len(), 11);
    }

    #[test]
    fn test_manual_with_auth() {
        let manual = generate_scanner_manual("http://localhost:8080", Some("test-key"));
        assert_eq!(manual["auth"]["auth_type"], "api_key");
        assert_eq!(manual["auth"]["api_key"], "test-key");
    }

    #[test]
    fn test_tool_has_required_fields() {
        let manual = generate_scanner_manual("http://localhost:8080", None);
        let tools = manual["tools"].as_array().unwrap();

        for tool in tools {
            assert!(tool["name"].is_string(), "Tool missing name");
            assert!(
                tool["description"].is_string(),
                "Tool {} missing description",
                tool["name"]
            );
            assert!(
                tool["inputs"].is_object(),
                "Tool {} missing inputs",
                tool["name"]
            );
            assert!(
                tool["outputs"].is_object(),
                "Tool {} missing outputs",
                tool["name"]
            );
            assert!(
                tool["tool_call_template"].is_object(),
                "Tool {} missing template",
                tool["name"]
            );
            assert!(
                tool["tool_call_template"]["call_template_type"].is_string(),
                "Tool {} missing call_template_type",
                tool["name"]
            );
            assert!(
                tool["tool_call_template"]["url"].is_string(),
                "Tool {} missing url",
                tool["name"]
            );
            assert!(
                tool["tool_call_template"]["http_method"].is_string(),
                "Tool {} missing http_method",
                tool["name"]
            );
        }
    }

    #[test]
    fn test_tool_names() {
        let manual = generate_scanner_manual("http://localhost:8080", None);
        let tools = manual["tools"].as_array().unwrap();
        let names: Vec<_> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();

        assert!(names.contains(&"scan_file"));
        assert!(names.contains(&"scan_directory"));
        assert!(names.contains(&"check_hash"));
        assert!(names.contains(&"analyze_behavior"));
        assert!(names.contains(&"supply_chain_scan"));
        assert!(names.contains(&"fim_init"));
        assert!(names.contains(&"fim_check"));
        assert!(names.contains(&"intel_check"));
        assert!(names.contains(&"intel_scan"));
        assert!(names.contains(&"create_blob"));
        assert!(names.contains(&"recover_blob"));
    }

    #[test]
    fn test_urls_use_base_url() {
        let manual = generate_scanner_manual("https://scanner.example.com", None);
        let tools = manual["tools"].as_array().unwrap();

        for tool in tools {
            let url = tool["tool_call_template"]["url"].as_str().unwrap();
            assert!(
                url.starts_with("https://scanner.example.com"),
                "Tool {} URL doesn't use base_url: {}",
                tool["name"],
                url
            );
        }
    }
}
