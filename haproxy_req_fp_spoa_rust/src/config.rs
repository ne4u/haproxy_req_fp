use std::collections::HashMap;

use clap::Parser;
use serde::{Deserialize, Serialize};

fn default_host() -> String {
    "0.0.0.0".to_string()
}

fn default_port() -> u16 {
    9002
}

fn default_batch_size() -> usize {
    100
}

fn default_max_age_ms() -> f64 {
    100.0
}

fn default_timeout() -> f64 {
    5.0
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_host")]
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub http: HttpConfig,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            http: HttpConfig::default(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpConfig {
    pub endpoint: Option<String>,
    #[serde(default = "default_batch_size")]
    pub batch_size: usize,
    #[serde(default = "default_max_age_ms")]
    pub max_age_ms: f64,
    #[serde(default = "default_timeout")]
    pub timeout: f64,
    #[serde(default)]
    pub insecure: bool,
    #[serde(default)]
    pub headers: HashMap<String, String>,
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            endpoint: None,
            batch_size: default_batch_size(),
            max_age_ms: default_max_age_ms(),
            timeout: default_timeout(),
            insecure: false,
            headers: HashMap::new(),
        }
    }
}

#[derive(Parser, Debug)]
#[command(name = "haproxy_req_fp_spoa", about = "HAProxy SPOE agent for request fingerprinting (Rust)")]
pub struct Cli {
    #[arg(long, help = "Address to bind the SPOA")]
    pub host: Option<String>,
    #[arg(long, help = "Port to listen on")]
    pub port: Option<u16>,
    #[arg(long, help = "Path to TOML configuration file")]
    pub config: Option<String>,
    #[arg(long = "http-endpoint", help = "JSON endpoint URL to POST fingerprints to")]
    pub http_endpoint: Option<String>,
    #[arg(long = "http-batch-size", help = "Max records per HTTP batch")]
    pub http_batch_size: Option<usize>,
    #[arg(long = "http-max-age-ms", help = "Max milliseconds to buffer records before flushing")]
    pub http_max_age_ms: Option<f64>,
    #[arg(long = "http-timeout", help = "HTTP request timeout in seconds")]
    pub http_timeout: Option<f64>,
    #[arg(long = "http-insecure", help = "Disable TLS certificate verification")]
    pub http_insecure: bool,
    #[arg(long = "http-header", value_parser = parse_header, help = "Extra HTTP header in 'Name: Value' format (repeatable)")]
    pub http_headers: Vec<(String, String)>,
}

fn parse_header(s: &str) -> Result<(String, String), String> {
    let Some(pos) = s.find(':') else {
        return Err(format!("Invalid header {s:?}, expected 'Name: Value'"));
    };
    let (name, value) = (&s[..pos], &s[pos + 1..]);
    Ok((name.trim().to_string(), value.trim().to_string()))
}

impl Config {
    pub fn from_cli() -> anyhow::Result<Self> {
        let cli = Cli::parse();

        let mut cfg = if let Some(path) = &cli.config {
            let text = std::fs::read_to_string(path)?;
            toml::from_str(&text)?
        } else {
            Config::default()
        };

        if let Some(host) = cli.host {
            cfg.host = host;
        }
        if let Some(port) = cli.port {
            cfg.port = port;
        }
        if let Some(endpoint) = cli.http_endpoint {
            cfg.http.endpoint = Some(endpoint);
        }
        if let Some(batch_size) = cli.http_batch_size {
            cfg.http.batch_size = batch_size;
        }
        if let Some(max_age_ms) = cli.http_max_age_ms {
            cfg.http.max_age_ms = max_age_ms;
        }
        if let Some(timeout) = cli.http_timeout {
            cfg.http.timeout = timeout;
        }
        if cli.http_insecure {
            cfg.http.insecure = true;
        }
        for (name, value) in cli.http_headers {
            cfg.http.headers.insert(name, value);
        }

        Ok(cfg)
    }
}
