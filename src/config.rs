use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Result, YoujuError};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_hostname")]
    pub hostname: String,
    #[serde(default = "default_bind")]
    pub bind: String,
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    #[serde(default = "default_submission_port")]
    pub submission_port: u16,
    #[serde(default = "default_pop3_port")]
    pub pop3_port: u16,
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
    #[serde(default = "default_domains")]
    pub domains: Vec<String>,
    #[serde(default = "default_max_message_bytes")]
    pub max_message_bytes: usize,
    #[serde(default)]
    pub tls_cert: Option<PathBuf>,
    #[serde(default)]
    pub tls_key: Option<PathBuf>,
}

fn default_hostname() -> String {
    "localhost".into()
}
fn default_bind() -> String {
    "127.0.0.1".into()
}
fn default_smtp_port() -> u16 {
    2525
}
fn default_submission_port() -> u16 {
    2587
}
fn default_pop3_port() -> u16 {
    1110
}
fn default_data_dir() -> PathBuf {
    PathBuf::from("./data")
}
fn default_domains() -> Vec<String> {
    vec!["localhost".into()]
}
fn default_max_message_bytes() -> usize {
    10 * 1024 * 1024
}

impl Default for Config {
    fn default() -> Self {
        Self {
            hostname: default_hostname(),
            bind: default_bind(),
            smtp_port: default_smtp_port(),
            submission_port: default_submission_port(),
            pop3_port: default_pop3_port(),
            data_dir: default_data_dir(),
            domains: default_domains(),
            max_message_bytes: default_max_message_bytes(),
            tls_cert: None,
            tls_key: None,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|e| {
            YoujuError::msg(format!("failed to read config {}: {e}", path.display()))
        })?;
        let mut cfg: Config = toml::from_str(&text)?;
        cfg.normalize()?;
        Ok(cfg)
    }

    pub fn normalize(&mut self) -> Result<()> {
        self.hostname = self.hostname.trim().to_ascii_lowercase();
        if self.hostname.is_empty() {
            return Err(YoujuError::msg("hostname must not be empty"));
        }
        if self.bind.trim().is_empty() {
            return Err(YoujuError::msg("bind must not be empty"));
        }
        if self.domains.is_empty() {
            return Err(YoujuError::msg("at least one local domain is required"));
        }
        self.domains = self
            .domains
            .iter()
            .map(|d| d.trim().to_ascii_lowercase())
            .filter(|d| !d.is_empty())
            .collect();
        if self.domains.is_empty() {
            return Err(YoujuError::msg("at least one local domain is required"));
        }
        if self.max_message_bytes == 0 {
            return Err(YoujuError::msg("max_message_bytes must be greater than 0"));
        }
        match (&self.tls_cert, &self.tls_key) {
            (Some(_), None) | (None, Some(_)) => {
                return Err(YoujuError::msg(
                    "tls_cert and tls_key must both be set, or both omitted",
                ));
            }
            _ => {}
        }
        Ok(())
    }

    pub fn default_domain(&self) -> &str {
        &self.domains[0]
    }

    pub fn is_local_domain(&self, domain: &str) -> bool {
        self.domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain.trim()))
    }

    pub fn tls_enabled(&self) -> bool {
        self.tls_cert.is_some() && self.tls_key.is_some()
    }

    pub fn users_path(&self) -> PathBuf {
        self.data_dir.join("users.toml")
    }

    pub fn mailboxes_dir(&self) -> PathBuf {
        self.data_dir.join("mailboxes")
    }

    pub fn example_toml() -> String {
        toml::to_string_pretty(&Config::default()).unwrap_or_else(|_| String::new())
    }
}

pub fn find_config(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return Ok(path.to_path_buf());
    }
    let local = PathBuf::from("youju.toml");
    if local.exists() {
        return Ok(local);
    }
    let system = PathBuf::from("/etc/youju/youju.toml");
    if system.exists() {
        return Ok(system);
    }
    Err(YoujuError::msg(
        "no config file found; pass --config, create ./youju.toml, or run `youju init`",
    ))
}

pub fn write_default_config(path: &Path, data_dir: &Path, domain: &str) -> Result<Config> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    let mut cfg = Config {
        data_dir: data_dir.to_path_buf(),
        domains: vec![domain.to_ascii_lowercase()],
        hostname: domain.to_ascii_lowercase(),
        ..Config::default()
    };
    cfg.normalize()?;
    let text = toml::to_string_pretty(&cfg)?;
    fs::write(path, text)?;
    Ok(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_bind_localhost() {
        let cfg = Config::default();
        assert_eq!(cfg.bind, "127.0.0.1");
        assert_eq!(cfg.smtp_port, 2525);
        assert_eq!(cfg.pop3_port, 1110);
    }

    #[test]
    fn local_domain_match_is_case_insensitive() {
        let cfg = Config::default();
        assert!(cfg.is_local_domain("LocalHost"));
        assert!(!cfg.is_local_domain("example.com"));
    }
}
