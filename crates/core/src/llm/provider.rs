//! LLM provider abstraction


/// Configuration for an LLM provider
#[derive(Debug, Clone)]
pub struct LlmConfig {
    /// API endpoint URL
    pub endpoint: String,
    /// API key (if required)
    pub api_key: Option<String>,
    /// Model name
    pub model: String,
    /// Maximum tokens for response
    pub max_tokens: u32,
    /// Temperature (0.0-1.0)
    pub temperature: f32,
    /// Request timeout in seconds
    pub timeout_secs: u64,
}

impl Default for LlmConfig {
    fn default() -> Self {
        Self {
            endpoint: "http://localhost:11434/api/generate".into(), // Ollama default
            api_key: None,
            model: "llama3.2".into(),
            max_tokens: 2048,
            temperature: 0.1, // Low temperature for deterministic rule generation
            timeout_secs: 30,
        }
    }
}

impl LlmConfig {
    /// Create config for OpenAI-compatible API
    pub fn openai_compatible(endpoint: &str, model: &str, api_key: &str) -> Self {
        Self {
            endpoint: format!("{}/v1/chat/completions", endpoint.trim_end_matches('/')),
            api_key: Some(api_key.to_string()),
            model: model.to_string(),
            max_tokens: 4096,
            temperature: 0.1,
            timeout_secs: 60,
        }
    }

    /// Create config for Ollama local instance
    pub fn ollama(model: &str) -> Self {
        Self {
            endpoint: "http://localhost:11434/api/generate".into(),
            api_key: None,
            model: model.to_string(),
            max_tokens: 2048,
            temperature: 0.1,
            timeout_secs: 30,
        }
    }

    /// Create config for OpenAI
    pub fn openai(model: &str, api_key: &str) -> Self {
        Self::openai_compatible("https://api.openai.com", model, api_key)
    }
}

/// Response from an LLM provider
#[derive(Debug, Clone)]
pub struct LlmResponse {
    /// Generated text content
    pub content: String,
    /// Number of tokens used
    pub tokens_used: u32,
    /// Whether the response was truncated
    pub truncated: bool,
}

/// Trait for LLM providers
pub trait LlmProvider: Send + Sync {
    /// Generate text from a prompt
    fn generate(&self, prompt: &str) -> Result<LlmResponse, String>;

    /// Provider name
    fn name(&self) -> &str;
}

/// HTTP-based LLM provider (default implementation)
pub struct HttpLlmProvider {
    config: LlmConfig,
}

impl HttpLlmProvider {
    pub fn new(config: LlmConfig) -> Self {
        Self { config }
    }

    /// Build the request body for OpenAI-compatible API
    fn build_openai_request(&self, prompt: &str) -> serde_json::Value {
        serde_json::json!({
            "model": self.config.model,
            "messages": [
                {"role": "system", "content": "You are a cybersecurity expert that generates detection rules. Output ONLY valid YAML rule content, no explanations."},
                {"role": "user", "content": prompt}
            ],
            "max_tokens": self.config.max_tokens,
            "temperature": self.config.temperature,
        })
    }

    /// Build the request body for Ollama API
    fn build_ollama_request(&self, prompt: &str) -> serde_json::Value {
        serde_json::json!({
            "model": self.config.model,
            "prompt": prompt,
            "stream": false,
            "options": {
                "temperature": self.config.temperature,
                "num_predict": self.config.max_tokens as i64,
            }
        })
    }

    /// Detect API format and build appropriate request
    fn build_request(&self, prompt: &str) -> serde_json::Value {
        if self.config.endpoint.contains("chat/completions") {
            self.build_openai_request(prompt)
        } else {
            self.build_ollama_request(prompt)
        }
    }

    /// Parse response based on API format
    fn parse_response(&self, body: &str) -> Result<LlmResponse, String> {
        let json: serde_json::Value = serde_json::from_str(body)
            .map_err(|e| format!("Failed to parse response JSON: {}", e))?;

        if self.config.endpoint.contains("chat/completions") {
            // OpenAI format
            let content = json["choices"][0]["message"]["content"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let tokens = json["usage"]["total_tokens"].as_u64().unwrap_or(0) as u32;
            Ok(LlmResponse {
                content,
                tokens_used: tokens,
                truncated: false,
            })
        } else {
            // Ollama format
            let content = json["response"]
                .as_str()
                .unwrap_or("")
                .to_string();
            let tokens = json.get("eval_count")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            Ok(LlmResponse {
                content,
                tokens_used: tokens,
                truncated: json.get("done_reason").map(|v| v.as_str() == Some("length")).unwrap_or(false),
            })
        }
    }
}

impl LlmProvider for HttpLlmProvider {
    fn generate(&self, prompt: &str) -> Result<LlmResponse, String> {
        let request_body = self.build_request(prompt);
        let body_str = serde_json::to_string(&request_body)
            .map_err(|e| format!("Failed to serialize request: {}", e))?;

        // Use ureq for HTTP request
        let mut req = ureq::post(&self.config.endpoint)
            .timeout(std::time::Duration::from_secs(self.config.timeout_secs))
            .set("Content-Type", "application/json");

        if let Some(ref key) = self.config.api_key {
            req = req.set("Authorization", &format!("Bearer {}", key));
        }

        let response = req.send_string(&body_str)
            .map_err(|e| format!("HTTP request failed: {}", e))?;

        let body = response.into_string()
            .map_err(|e| format!("Failed to read response: {}", e))?;

        self.parse_response(&body)
    }

    fn name(&self) -> &str {
        &self.config.model
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_defaults() {
        let config = LlmConfig::default();
        assert!(config.endpoint.contains("11434"));
        assert_eq!(config.temperature, 0.1);
    }

    #[test]
    fn test_openai_config() {
        let config = LlmConfig::openai("gpt-4", "sk-test");
        assert!(config.endpoint.contains("openai.com"));
        assert_eq!(config.api_key, Some("sk-test".to_string()));
    }

    #[test]
    fn test_ollama_config() {
        let config = LlmConfig::ollama("mistral");
        assert_eq!(config.model, "mistral");
        assert!(config.api_key.is_none());
    }

    #[test]
    fn test_build_ollama_request() {
        let config = LlmConfig::ollama("llama3");
        let provider = HttpLlmProvider::new(config);
        let req = provider.build_ollama_request("test prompt");
        assert_eq!(req["model"], "llama3");
        assert_eq!(req["prompt"], "test prompt");
        assert_eq!(req["stream"], false);
    }

    #[test]
    fn test_build_openai_request() {
        let config = LlmConfig::openai("gpt-4", "sk-test");
        let provider = HttpLlmProvider::new(config);
        let req = provider.build_openai_request("test prompt");
        assert_eq!(req["model"], "gpt-4");
        assert_eq!(req["messages"][0]["role"], "system");
        assert_eq!(req["messages"][1]["content"], "test prompt");
    }
}
