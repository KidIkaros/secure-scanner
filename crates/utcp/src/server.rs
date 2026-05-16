//! UTCP HTTP server - serves the UTCP manual and executes tool calls
//!
//! Lightweight HTTP server using std::net::TcpListener (no async runtime).
//! Serves the UTCP manual at GET /utcp and executes scanner tools at POST /api/v1/*

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Instant;

use scanner_core::{
    BehavioralEngine, FileWalker, FimConfig, FimEngine, HashDatabase, IocScanner, ScanConfig,
    ScanPipeline, ScanStatus, ScanSummary, Snapshot, SupplyChainConfig, SupplyChainScanner,
};
use scanner_crypto::blob::{create_blob, recover_seed};
use scanner_crypto::MemoryTier;
use serde_json::{json, Value};

use crate::manual::generate_scanner_manual;

/// Server configuration
#[derive(Debug, Clone)]
pub struct ServerConfig {
    pub host: String,
    pub port: u16,
    pub api_key: Option<String>,
    pub base_url: String,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".to_string(),
            port: 8765,
            api_key: None,
            base_url: "http://127.0.0.1:8765".to_string(),
        }
    }
}

/// In-memory FIM snapshot store
struct SnapshotStore {
    snapshots: HashMap<String, Snapshot>,
    counter: u64,
}

impl SnapshotStore {
    fn new() -> Self {
        Self {
            snapshots: HashMap::new(),
            counter: 0,
        }
    }

    fn store(&mut self, snapshot: Snapshot) -> String {
        self.counter += 1;
        let id = format!("snap-{:06}", self.counter);
        self.snapshots.insert(id.clone(), snapshot);
        id
    }

    fn get(&self, id: &str) -> Option<&Snapshot> {
        self.snapshots.get(id)
    }
}

/// Start the UTCP server (blocking)
pub fn start_utcp_server(config: ServerConfig, shutdown: Arc<AtomicBool>) -> Result<(), String> {
    let addr = format!("{}:{}", config.host, config.port);
    let listener = TcpListener::bind(&addr).map_err(|e| format!("Failed to bind: {}", e))?;

    println!("UTCP Server listening on {}", addr);
    println!("UTCP Manual: {}/utcp", config.base_url);
    println!(
        "API Key: {}",
        if config.api_key.is_some() {
            "enabled"
        } else {
            "disabled"
        }
    );

    let store = Arc::new(Mutex::new(SnapshotStore::new()));

    while !shutdown.load(Ordering::Relaxed) {
        // Set a timeout on accept by using a non-blocking approach
        match listener.accept() {
            Ok((stream, _)) => {
                let config = config.clone();
                let store = Arc::clone(&store);
                thread::spawn(move || {
                    if let Err(e) = handle_connection(stream, &config, &store) {
                        eprintln!("Connection error: {}", e);
                    }
                });
            }
            Err(e) => {
                if shutdown.load(Ordering::Relaxed) {
                    break;
                }
                eprintln!("Accept error: {}", e);
                thread::sleep(std::time::Duration::from_millis(100));
            }
        }
    }

    println!("UTCP Server shutting down");
    Ok(())
}

fn handle_connection(
    stream: TcpStream,
    config: &ServerConfig,
    store: &Arc<Mutex<SnapshotStore>>,
) -> Result<(), String> {
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(30)))
        .ok();

    let mut reader = BufReader::new(stream);

    // Read request line
    let mut request_line = String::new();
    reader
        .read_line(&mut request_line)
        .map_err(|e| format!("Read error: {}", e))?;

    let parts: Vec<&str> = request_line.split_whitespace().collect();
    if parts.len() < 2 {
        let mut stream = reader.into_inner();
        send_response(&mut stream, 400, "Bad Request")?;
        return Ok(());
    }

    let method = parts[0];
    let path = parts[1];

    // Read headers
    let mut headers: HashMap<String, String> = HashMap::new();
    let mut content_length: usize = 0;

    loop {
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("Header read error: {}", e))?;
        let line = line.trim();
        if line.is_empty() {
            break;
        }
        if let Some((key, value)) = line.split_once(": ") {
            if key.to_lowercase() == "content-length" {
                content_length = value.parse().unwrap_or(0);
            }
            headers.insert(key.to_lowercase(), value.to_string());
        }
    }

    // Check API key
    if let Some(required_key) = &config.api_key {
        let provided_key = headers.get("x-api-key").map(|s| s.as_str());
        if provided_key != Some(required_key.as_str()) {
            let mut stream = reader.into_inner();
            send_response(&mut stream, 401, "Unauthorized")?;
            return Ok(());
        }
    }

    // Read body if present
    let body = if content_length > 0 {
        let mut buf = vec![0u8; content_length];
        let mut total = 0;
        while total < content_length {
            match reader.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&buf[..total]).to_string()
    } else {
        String::new()
    };

    // Route request
    let mut stream = reader.into_inner();
    let (status, response_body) = route_request(method, path, &body, config, store);

    send_response_with_body(&mut stream, status, &response_body)
}

fn route_request(
    method: &str,
    path: &str,
    body: &str,
    config: &ServerConfig,
    store: &Arc<Mutex<SnapshotStore>>,
) -> (u16, String) {
    match (method, path) {
        // UTCP discovery endpoint
        ("GET", "/utcp") => {
            let manual = generate_scanner_manual(&config.base_url, config.api_key.as_deref());
            (
                200,
                serde_json::to_string_pretty(&manual).unwrap_or_default(),
            )
        }

        // Health check
        ("GET", "/health") => (
            200,
            json!({"status": "ok", "service": "secure-scanner-utcp"}).to_string(),
        ),

        // ─── Scanner API ───────────────────────────────────────────────
        ("POST", "/api/v1/scan/file") => handle_scan_file(body),
        ("POST", "/api/v1/scan/directory") => handle_scan_directory(body),
        ("POST", "/api/v1/hash/check") => handle_check_hash(body),
        ("POST", "/api/v1/analyze/behavior") => handle_analyze_behavior(body),

        // ─── Supply Chain API ──────────────────────────────────────────
        ("POST", "/api/v1/supply-chain/scan") => handle_supply_chain_scan(body),

        // ─── FIM API ───────────────────────────────────────────────────
        ("POST", "/api/v1/fim/init") => handle_fim_init(body, store),
        ("POST", "/api/v1/fim/check") => handle_fim_check(body, store),

        // ─── Threat Intel API ──────────────────────────────────────────
        ("POST", "/api/v1/intel/check") => handle_intel_check(body),
        ("POST", "/api/v1/intel/scan") => handle_intel_scan(body),

        // ─── Crypto API ────────────────────────────────────────────────
        ("POST", "/api/v1/crypto/blob/create") => handle_create_blob(body),
        ("POST", "/api/v1/crypto/blob/recover") => handle_recover_blob(body),

        // ─── Not Found ─────────────────────────────────────────────────
        _ => (
            404,
            json!({
                "error": "Not Found",
                "message": format!("{} {} not found", method, path),
                "available_endpoints": [
                    "GET /utcp",
                    "GET /health",
                    "POST /api/v1/scan/file",
                    "POST /api/v1/scan/directory",
                    "POST /api/v1/hash/check",
                    "POST /api/v1/analyze/behavior",
                    "POST /api/v1/supply-chain/scan",
                    "POST /api/v1/fim/init",
                    "POST /api/v1/fim/check",
                    "POST /api/v1/intel/check",
                    "POST /api/v1/intel/scan",
                    "POST /api/v1/crypto/blob/create",
                    "POST /api/v1/crypto/blob/recover"
                ]
            })
            .to_string(),
        ),
    }
}

fn parse_input(body: &str) -> Result<Value, String> {
    let parsed: Value = serde_json::from_str(body).map_err(|e| format!("Invalid JSON: {}", e))?;

    // UTCP wraps input in {"input": {...}}
    if let Some(input) = parsed.get("input") {
        Ok(input.clone())
    } else {
        Ok(parsed)
    }
}

fn error_response(status: u16, message: &str) -> (u16, String) {
    (status, json!({ "error": message }).to_string())
}

// ─── Handler: scan_file ─────────────────────────────────────────────────

fn handle_scan_file(body: &str) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let path_str = match input.get("path").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return error_response(400, "Missing 'path' parameter"),
    };

    let path = PathBuf::from(path_str);
    if !path.exists() {
        return error_response(404, &format!("Path not found: {}", path.display()));
    }

    let start = Instant::now();
    let config = ScanConfig::default();
    let pipeline = ScanPipeline::new(config);
    let result = pipeline.scan_file(&path);
    let scan_time_ms = start.elapsed().as_millis() as u64;

    let status_str = match &result.status {
        ScanStatus::Clean => "clean",
        ScanStatus::Infected(_) => "infected",
        ScanStatus::Suspicious(_) => "suspicious",
        ScanStatus::Error(_) => "error",
        ScanStatus::Skipped(_) => "skipped",
    };

    let mut response = json!({
        "status": status_str,
        "path": result.path.display().to_string(),
        "file_type": result.file_type,
        "file_size": result.file_size,
        "scan_time_ms": scan_time_ms,
        "sha256": result.sha256,
        "sha3_256": result.sha3_256,
    });

    if let ScanStatus::Infected(threat) = &result.status {
        response["threat"] = json!({
            "name": threat.name,
            "severity": threat.severity,
            "engine": format!("{:?}", threat.engine),
        });
    }

    (200, response.to_string())
}

// ─── Handler: scan_directory ────────────────────────────────────────────

fn handle_scan_directory(body: &str) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let path_str = match input.get("path").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return error_response(400, "Missing 'path' parameter"),
    };

    let max_size_mb = input
        .get("max_file_size_mb")
        .and_then(|v| v.as_u64())
        .unwrap_or(100);
    let path = PathBuf::from(path_str);

    if !path.is_dir() {
        return error_response(400, "Path is not a directory");
    }

    let config = ScanConfig {
        max_file_size: max_size_mb * 1024 * 1024,
        ..Default::default()
    };

    let pipeline = ScanPipeline::new(config);
    let walker = FileWalker::new(&path);
    let mut summary = ScanSummary::default();

    match walker.collect() {
        Ok(files) => {
            for file in &files {
                let result = pipeline.scan_file(file);
                summary.add(&result);
            }
        }
        Err(e) => return error_response(500, &e.to_string()),
    }

    let threats: Vec<Value> = summary
        .threats
        .iter()
        .map(|(path, threat)| {
            json!({
                "path": path.display().to_string(),
                "name": threat.name,
                "severity": threat.severity,
                "engine": format!("{:?}", threat.engine),
            })
        })
        .collect();

    (
        200,
        json!({
            "total_files": summary.total_files,
            "clean_files": summary.clean_files,
            "infected_files": summary.infected_files,
            "suspicious_files": summary.suspicious_files,
            "error_files": summary.error_files,
            "skipped_files": summary.skipped_files,
            "total_scan_time_ms": summary.total_scan_time_ms,
            "threats": threats,
        })
        .to_string(),
    )
}

// ─── Handler: check_hash ────────────────────────────────────────────────

fn handle_check_hash(body: &str) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let hash = match input.get("hash").and_then(|v| v.as_str()) {
        Some(h) => h,
        None => return error_response(400, "Missing 'hash' parameter"),
    };

    let db = HashDatabase::new();

    match db.lookup(hash) {
        Some(name) => (
            200,
            json!({
                "found": true,
                "threat": {
                    "name": name,
                }
            })
            .to_string(),
        ),
        None => (200, json!({ "found": false }).to_string()),
    }
}

// ─── Handler: analyze_behavior ──────────────────────────────────────────

fn handle_analyze_behavior(body: &str) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let content = match input.get("content").and_then(|v| v.as_str()) {
        Some(c) => c,
        None => return error_response(400, "Missing 'content' parameter"),
    };

    let verbose = input
        .get("verbose")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    let engine = BehavioralEngine::new();
    let findings = engine.analyze(content);
    let summary = engine.summarize(&findings);

    let mut response = json!({
        "threat_level": summary.threat_level(),
        "total_findings": summary.total_findings,
        "critical": summary.critical,
        "high": summary.high,
        "medium": summary.medium,
        "low": summary.low,
        "max_risk": summary.max_risk,
        "avg_risk": summary.avg_risk,
    });

    let techniques: Vec<Value> = summary
        .techniques
        .iter()
        .map(|(id, tech)| {
            json!({
                "id": id,
                "name": tech.name,
                "tactic": tech.tactic,
            })
        })
        .collect();
    response["techniques"] = json!(techniques);

    if verbose {
        let findings_json: Vec<Value> = findings
            .iter()
            .map(|f| {
                json!({
                    "severity": format!("{:?}", f.severity),
                    "description": f.description,
                    "source": f.source,
                    "confidence": f.confidence,
                    "risk_score": f.risk_score(),
                })
            })
            .collect();
        response["findings"] = json!(findings_json);
    }

    (200, response.to_string())
}

// ─── Handler: supply_chain_scan ─────────────────────────────────────────

fn handle_supply_chain_scan(body: &str) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let path_str = match input.get("path").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return error_response(400, "Missing 'path' parameter"),
    };

    let config = SupplyChainConfig {
        check_vulnerabilities: input
            .get("check_vulnerabilities")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        check_typosquatting: input
            .get("check_typosquatting")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        include_dev_deps: input
            .get("include_dev_deps")
            .and_then(|v| v.as_bool())
            .unwrap_or(true),
        ..Default::default()
    };

    let scanner = SupplyChainScanner::new(config);

    match scanner.scan_directory(&PathBuf::from(path_str)) {
        Ok(result) => {
            let findings: Vec<Value> = result
                .findings
                .iter()
                .map(|f| {
                    json!({
                        "title": f.title,
                        "description": f.description,
                        "level": format!("{}", f.level),
                        "dependency_name": f.dependency_name,
                        "ecosystem": format!("{}", f.ecosystem),
                        "cve_id": f.cve_id,
                        "recommendation": f.recommendation,
                    })
                })
                .collect();

            let ecosystems: Vec<String> =
                result.ecosystems.iter().map(|e| format!("{}", e)).collect();

            (
                200,
                json!({
                    "total_dependencies": result.total_dependencies,
                    "ecosystems": ecosystems,
                    "overall_risk": format!("{}", result.overall_risk()),
                    "critical_count": result.critical_count,
                    "high_count": result.high_count,
                    "medium_count": result.medium_count,
                    "low_count": result.low_count,
                    "findings": findings,
                })
                .to_string(),
            )
        }
        Err(e) => error_response(500, &e),
    }
}

// ─── Handler: fim_init ──────────────────────────────────────────────────

fn handle_fim_init(body: &str, store: &Arc<Mutex<SnapshotStore>>) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let path_str = match input.get("path").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return error_response(400, "Missing 'path' parameter"),
    };

    let label = input
        .get("label")
        .and_then(|v| v.as_str())
        .map(String::from);

    match Snapshot::capture(&PathBuf::from(path_str), label.clone()) {
        Ok(snapshot) => {
            let mut store = store.lock().unwrap();
            let id = store.store(snapshot.clone());

            (
                200,
                json!({
                    "file_count": snapshot.metadata.file_count,
                    "root_path": snapshot.metadata.root_path,
                    "created_at": snapshot.metadata.created_at,
                    "label": label,
                    "snapshot_id": id,
                })
                .to_string(),
            )
        }
        Err(e) => error_response(500, &e),
    }
}

// ─── Handler: fim_check ─────────────────────────────────────────────────

fn handle_fim_check(body: &str, store: &Arc<Mutex<SnapshotStore>>) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let path_str = match input.get("path").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return error_response(400, "Missing 'path' parameter"),
    };

    let snapshot_id = match input.get("snapshot_id").and_then(|v| v.as_str()) {
        Some(s) => s,
        None => return error_response(400, "Missing 'snapshot_id' parameter"),
    };

    let store = store.lock().unwrap();
    let baseline = match store.get(snapshot_id) {
        Some(s) => s.clone(),
        None => return error_response(404, &format!("Snapshot not found: {}", snapshot_id)),
    };
    drop(store);

    let config = FimConfig::default();
    let engine = FimEngine::new(config);

    match engine.check(&baseline, &PathBuf::from(path_str)) {
        Ok(summary) => {
            let events: Vec<Value> = summary
                .events
                .iter()
                .map(|e| {
                    json!({
                        "change_type": format!("{}", e.change_type),
                        "path": e.path.display().to_string(),
                        "severity": format!("{}", e.severity),
                        "description": e.description,
                    })
                })
                .collect();

            (
                200,
                json!({
                    "baseline_file_count": summary.baseline_file_count,
                    "current_file_count": summary.current_file_count,
                    "total_changes": summary.total_changes,
                    "created_count": summary.created_count,
                    "modified_count": summary.modified_count,
                    "deleted_count": summary.deleted_count,
                    "permissions_changed_count": summary.permissions_changed_count,
                    "overall_severity": format!("{}", summary.overall_severity()),
                    "is_clean": summary.is_clean(),
                    "events": events,
                })
                .to_string(),
            )
        }
        Err(e) => error_response(500, &e),
    }
}

// ─── Handler: intel_check ───────────────────────────────────────────────

fn handle_intel_check(body: &str) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let value = match input.get("value").and_then(|v| v.as_str()) {
        Some(v) => v,
        None => return error_response(400, "Missing 'value' parameter"),
    };

    let scanner = IocScanner::new();

    match scanner.check_value(value) {
        Some(result) => (
            200,
            json!({
                "found": true,
                "ioc_type": format!("{}", result.ioc_type),
                "severity": format!("{}", result.severity),
                "reputation": result.reputation.0,
                "description": result.description,
                "threat_actor": result.threat_actor,
                "campaign": result.campaign,
                "techniques": result.techniques,
                "tags": result.tags,
                "source": result.source,
            })
            .to_string(),
        ),
        None => (200, json!({ "found": false }).to_string()),
    }
}

// ─── Handler: intel_scan ────────────────────────────────────────────────

fn handle_intel_scan(body: &str) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let path_str = match input.get("path").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return error_response(400, "Missing 'path' parameter"),
    };

    let scanner = IocScanner::new();
    let path = PathBuf::from(path_str);

    let summary = if path.is_file() {
        let results = scanner.scan_file(&path);
        build_intel_summary(results, 1)
    } else if path.is_dir() {
        match scanner.scan_directory(&path) {
            Ok(s) => s,
            Err(e) => return error_response(500, &e),
        }
    } else {
        return error_response(404, &format!("Path not found: {}", path_str));
    };

    let results: Vec<Value> = summary
        .results
        .iter()
        .map(|r| {
            json!({
                "matched_value": r.matched_value,
                "ioc_type": format!("{}", r.ioc_type),
                "severity": format!("{}", r.severity),
                "reputation": r.reputation.0,
                "description": r.description,
                "threat_actor": r.threat_actor,
                "campaign": r.campaign,
                "context": r.context,
            })
        })
        .collect();

    (
        200,
        json!({
            "total_indicators_scanned": summary.total_indicators_scanned,
            "total_matches": summary.total_matches,
            "critical_count": summary.critical_count,
            "high_count": summary.high_count,
            "medium_count": summary.medium_count,
            "low_count": summary.low_count,
            "info_count": summary.info_count,
            "unique_threat_actors": summary.unique_threat_actors,
            "unique_campaigns": summary.unique_campaigns,
            "results": results,
        })
        .to_string(),
    )
}

fn build_intel_summary(
    results: Vec<scanner_core::IntelResult>,
    file_count: usize,
) -> scanner_core::IntelSummary {
    use scanner_core::IntelSeverity;
    let mut critical = 0;
    let mut high = 0;
    let mut medium = 0;
    let mut low = 0;
    let mut info = 0;
    let mut actors = std::collections::HashSet::new();
    let mut campaigns = std::collections::HashSet::new();

    for r in &results {
        match r.severity {
            IntelSeverity::Critical => critical += 1,
            IntelSeverity::High => high += 1,
            IntelSeverity::Medium => medium += 1,
            IntelSeverity::Low => low += 1,
            IntelSeverity::Info => info += 1,
        }
        if let Some(a) = &r.threat_actor {
            actors.insert(a.clone());
        }
        if let Some(c) = &r.campaign {
            campaigns.insert(c.clone());
        }
    }

    scanner_core::IntelSummary {
        total_indicators_scanned: file_count,
        total_matches: results.len(),
        critical_count: critical,
        high_count: high,
        medium_count: medium,
        low_count: low,
        info_count: info,
        results,
        unique_threat_actors: actors.into_iter().collect(),
        unique_campaigns: campaigns.into_iter().collect(),
    }
}

// ─── Handler: create_blob ───────────────────────────────────────────────

fn handle_create_blob(body: &str) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let passphrase = match input.get("passphrase").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return error_response(400, "Missing 'passphrase' parameter"),
    };

    let tier_str = input
        .get("tier")
        .and_then(|v| v.as_str())
        .unwrap_or("standard");

    let tier = match tier_str {
        "nano" => MemoryTier::Nano,
        "standard" => MemoryTier::Standard,
        "sovereign" => MemoryTier::Sovereign,
        _ => return error_response(400, "Invalid tier. Use nano, standard, or sovereign"),
    };

    match create_blob(passphrase.as_bytes(), tier, None) {
        Ok(blob) => (
            200,
            json!({
                "blob_hex": hex::encode(&blob),
                "blob_size": blob.len(),
                "tier": tier_str,
            })
            .to_string(),
        ),
        Err(e) => error_response(500, &e.to_string()),
    }
}

// ─── Handler: recover_blob ──────────────────────────────────────────────

fn handle_recover_blob(body: &str) -> (u16, String) {
    let input = match parse_input(body) {
        Ok(v) => v,
        Err(e) => return error_response(400, &e),
    };

    let blob_hex = match input.get("blob_hex").and_then(|v| v.as_str()) {
        Some(b) => b,
        None => return error_response(400, "Missing 'blob_hex' parameter"),
    };

    let passphrase = match input.get("passphrase").and_then(|v| v.as_str()) {
        Some(p) => p,
        None => return error_response(400, "Missing 'passphrase' parameter"),
    };

    let tier_str = input
        .get("tier")
        .and_then(|v| v.as_str())
        .unwrap_or("standard");

    let tier = match tier_str {
        "nano" => MemoryTier::Nano,
        "standard" => MemoryTier::Standard,
        "sovereign" => MemoryTier::Sovereign,
        _ => return error_response(400, "Invalid tier. Use nano, standard, or sovereign"),
    };

    let blob = match hex::decode(blob_hex) {
        Ok(b) => b,
        Err(e) => return error_response(400, &format!("Invalid hex: {}", e)),
    };

    match recover_seed(&blob, passphrase.as_bytes(), tier) {
        Ok(seed) => (
            200,
            json!({
                "seed_hex": hex::encode(seed),
                "success": true,
            })
            .to_string(),
        ),
        Err(e) => error_response(401, &e.to_string()),
    }
}

// ─── HTTP Response Helpers ──────────────────────────────────────────────

fn send_response(stream: &mut TcpStream, status: u16, message: &str) -> Result<(), String> {
    send_response_with_body(stream, status, message)
}

fn send_response_with_body(stream: &mut TcpStream, status: u16, body: &str) -> Result<(), String> {
    let status_text = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "Unknown",
    };

    let response = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status, status_text, body.len(), body
    );

    stream
        .write_all(response.as_bytes())
        .map_err(|e| format!("Write error: {}", e))?;
    stream.flush().map_err(|e| format!("Flush error: {}", e))?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_input_wrapped() {
        let body = r#"{"input": {"path": "/test"}}"#;
        let input = parse_input(body).unwrap();
        assert_eq!(input["path"], "/test");
    }

    #[test]
    fn test_parse_input_unwrapped() {
        let body = r#"{"path": "/test"}"#;
        let input = parse_input(body).unwrap();
        assert_eq!(input["path"], "/test");
    }

    #[test]
    fn test_parse_input_invalid() {
        let result = parse_input("not json");
        assert!(result.is_err());
    }

    #[test]
    fn test_error_response() {
        let (status, body) = error_response(400, "test error");
        assert_eq!(status, 400);
        let parsed: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(parsed["error"], "test error");
    }

    #[test]
    fn test_handle_scan_file_missing_path() {
        let (status, _) = handle_scan_file(r#"{"input": {}}"#);
        assert_eq!(status, 400);
    }

    #[test]
    fn test_handle_scan_file_not_found() {
        let (status, _) = handle_scan_file(r#"{"input": {"path": "/nonexistent/file.txt"}}"#);
        assert_eq!(status, 404);
    }

    #[test]
    fn test_handle_check_hash_missing() {
        let (status, _) = handle_check_hash(r#"{"input": {}}"#);
        assert_eq!(status, 400);
    }

    #[test]
    fn test_handle_intel_check_missing() {
        let (status, _) = handle_intel_check(r#"{"input": {}}"#);
        assert_eq!(status, 400);
    }

    #[test]
    fn test_handle_create_blob_missing_passphrase() {
        let (status, _) = handle_create_blob(r#"{"input": {}}"#);
        assert_eq!(status, 400);
    }

    #[test]
    fn test_handle_recover_blob_missing_params() {
        let (status, _) = handle_recover_blob(r#"{"input": {}}"#);
        assert_eq!(status, 400);
    }

    #[test]
    fn test_handle_fim_init_missing_path() {
        let store = Arc::new(Mutex::new(SnapshotStore::new()));
        let (status, _) = handle_fim_init(r#"{"input": {}}"#, &store);
        assert_eq!(status, 400);
    }

    #[test]
    fn test_handle_fim_check_missing_params() {
        let store = Arc::new(Mutex::new(SnapshotStore::new()));
        let (status, _) = handle_fim_check(r#"{"input": {}}"#, &store);
        assert_eq!(status, 400);
    }
}
