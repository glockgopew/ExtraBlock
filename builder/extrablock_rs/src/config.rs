use crate::error::{CombinerError, Result};
use serde_json::Value;
use std::collections::HashSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

pub const DEFAULT_CONFIG_NAME: &str = "config.json";
pub const CISCO_TOP_1M_URL: &str =
    "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip";
pub const DEFAULT_DNS_MAX_DOMAINS_PER_SEC: f64 = 2000.0;
pub const BLOCKLISTS_CACHE_DIR_NAME: &str = "blocklists";
pub const DEFAULT_BLOCKLIST_CACHE_MAX_AGE_HOURS: f64 = 3.0;
pub const DEFAULT_BLOCKLIST_STALE_MAX_AGE_DAYS: f64 = 7.0;
pub const DEFAULT_DNS_CONCURRENCY: usize = 512;
pub const DEFAULT_DNS_CACHE_FILE: &str = "dns_cache.json";
pub const DEFAULT_DNS_CACHE_TTL_DAYS: f64 = 7.0;
pub const DEFAULT_DNS_DEAD_CACHE_TTL_DAYS: f64 = 2.0;
pub const DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS: usize = 3;

/// Supported output formats for generated blocklists.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OutputFormat {
    #[default]
    Domains,
    Hosts,
    Adblock,
}

impl OutputFormat {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "domains" => Ok(Self::Domains),
            "hosts" => Ok(Self::Hosts),
            "adblock" => Ok(Self::Adblock),
            other => Err(CombinerError::InvalidConfig(format!(
                "Unsupported output_format '{other}'. Use 'domains', 'hosts', or 'adblock'."
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Domains => "domains",
            Self::Hosts => "hosts",
            Self::Adblock => "adblock",
        }
    }
}

/// DNS lookup transport mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DnsMode {
    #[default]
    Auto,
    Udp,
    Doh,
}

impl DnsMode {
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "udp" => Ok(Self::Udp),
            "doh" => Ok(Self::Doh),
            other => Err(CombinerError::InvalidConfig(format!(
                "Unsupported dns_mode '{other}'. Use 'auto', 'udp', or 'doh'."
            ))),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Udp => "udp",
            Self::Doh => "doh",
        }
    }
}

/// Normalized Plus or TIF blocklist source entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceEntry {
    pub name: String,
    pub url: String,
    pub skip_dns_check: bool,
}

/// Normalized Lite blocklist source entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiteEntry {
    pub name: String,
    pub url: String,
    pub skip_top_check: bool,
}

/// Resolve the application root directory (directory containing the executable).
pub fn resolve_app_dir() -> PathBuf {
    if Path::new(DEFAULT_CONFIG_NAME).is_file() {
        if let Ok(cwd) = std::env::current_dir() {
            return cwd;
        }
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Load and validate `config.json` as a JSON object containing a `blocklists` array.
pub fn load_config(config_path: &Path) -> Result<serde_json::Map<String, Value>> {
    let text = match fs::read_to_string(config_path) {
        Ok(t) => t,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(CombinerError::ConfigNotFound(config_path.to_path_buf()));
        }
        Err(err) => return Err(err.into()),
    };
    let value: Value = serde_json::from_str(&text)?;
    let Value::Object(obj) = value else {
        return Err(CombinerError::InvalidConfig(
            "Config must be a JSON object containing a 'blocklists' list.".to_string(),
        ));
    };
    if !obj.get("blocklists").is_some_and(Value::is_array) {
        return Err(CombinerError::InvalidConfig(
            "Config must be a JSON object containing a 'blocklists' list.".to_string(),
        ));
    }
    Ok(obj)
}

/// Normalize a path lexically without requiring the target to already exist on disk.
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if matches!(out.components().next_back(), None | Some(Component::ParentDir)) {
                    out.push(Component::ParentDir);
                } else if !matches!(
                    out.components().next_back(),
                    Some(Component::RootDir | Component::Prefix(_))
                ) {
                    out.pop();
                }
            }
            c => out.push(c.as_os_str()),
        }
    }
    out
}

/// Resolve a relative path under `base_dir` and ensure it does not escape `base_dir`.
pub fn resolve_confined_path(base_dir: &Path, parts: &[&str], label: &str) -> Result<PathBuf> {
    let base_resolved = fs::canonicalize(base_dir).unwrap_or_else(|_| lexical_normalize(base_dir));
    let mut joined = base_resolved.clone();
    for part in parts {
        let p = Path::new(part);
        if p.components()
            .any(|c| matches!(c, Component::RootDir | Component::Prefix(_)))
        {
            return Err(CombinerError::PathEscape {
                label: label.to_string(),
                path: parts.join("/"),
            });
        }
        joined.push(p);
    }
    let norm = lexical_normalize(&joined);
    let target = if let Ok(canon) = fs::canonicalize(&norm) {
        canon
    } else {
        let mut tail: Vec<std::ffi::OsString> = Vec::new();
        let mut cursor = norm.as_path();
        let resolved_ancestor = loop {
            if let Ok(canon) = fs::canonicalize(cursor) {
                break canon;
            }
            match (cursor.file_name(), cursor.parent()) {
                (Some(name), Some(parent)) => {
                    tail.push(name.to_os_string());
                    cursor = parent;
                }
                _ => break norm.clone(),
            }
        };
        let mut rebuilt = resolved_ancestor;
        for seg in tail.into_iter().rev() {
            rebuilt.push(seg);
        }
        rebuilt
    };
    if !target.starts_with(&base_resolved) {
        return Err(CombinerError::PathEscape {
            label: label.to_string(),
            path: parts.join("/"),
        });
    }
    Ok(target)
}

/// Parse a JSON value as a boolean, accepting `bool`, `0`/`1`, or `"true"`/`"false"` strings.
pub fn as_bool(value: &Value, key: &str) -> Result<bool> {
    match value {
        Value::Bool(b) => Ok(*b),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                if i == 0 {
                    return Ok(false);
                }
                if i == 1 {
                    return Ok(true);
                }
            }
            Err(CombinerError::InvalidConfig(format!(
                "Config key '{key}' must be true or false (got {value})."
            )))
        }
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "yes" | "on" | "1" => Ok(true),
            "false" | "no" | "off" | "0" => Ok(false),
            _ => Err(CombinerError::InvalidConfig(format!(
                "Config key '{key}' must be true or false (got {value})."
            ))),
        },
        _ => Err(CombinerError::InvalidConfig(format!(
            "Config key '{key}' must be true or false (got {value})."
        ))),
    }
}

/// Parse a JSON value as `usize` within `[minimum, maximum]`.
pub fn as_usize(
    value: &Value,
    key: &str,
    minimum: usize,
    maximum: Option<usize>,
) -> Result<usize> {
    if value.is_boolean() {
        return Err(CombinerError::InvalidConfig(format!(
            "Config key '{key}' must be a number (got {value})."
        )));
    }
    let parsed: Option<usize> = match value {
        Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                usize::try_from(u).ok()
            } else if let Some(i) = n.as_i64() {
                usize::try_from(i).ok()
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f >= 0.0 && f.fract() == 0.0 && f <= (usize::MAX as f64) {
                    Some(f as usize)
                } else {
                    None
                }
            } else {
                None
            }
        }
        Value::String(s) => s.trim().parse::<usize>().ok(),
        _ => None,
    };
    let num = parsed.ok_or_else(|| {
        CombinerError::InvalidConfig(format!(
            "Config key '{key}' must be a non-negative integer (got {value})."
        ))
    })?;
    if num < minimum || maximum.is_some_and(|m| num > m) {
        let limit = match maximum {
            Some(m) => format!("between {minimum} and {m}"),
            None => format!(">= {minimum}"),
        };
        return Err(CombinerError::InvalidConfig(format!(
            "Config key '{key}' must be {limit} (got {value})."
        )));
    }
    Ok(num)
}

/// Parse a JSON value as `f64` with `>= minimum`.
pub fn as_f64(value: &Value, key: &str, minimum: f64) -> Result<f64> {
    if value.is_boolean() {
        return Err(CombinerError::InvalidConfig(format!(
            "Config key '{key}' must be a number (got {value})."
        )));
    }
    let parsed: Option<f64> = match value {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    let num = parsed.ok_or_else(|| {
        CombinerError::InvalidConfig(format!(
            "Config key '{key}' must be a number (got {value})."
        ))
    })?;
    if !num.is_finite() || num < minimum {
        return Err(CombinerError::InvalidConfig(format!(
            "Config key '{key}' must be >= {minimum} (got {value})."
        )));
    }
    Ok(if num == 0.0 { 0.0 } else { num })
}

/// Extract accepted Adblock option names from `config["adblock_accept_options"]`.
pub fn load_accepted_options(
    config: &serde_json::Map<String, Value>,
    defaults: &[&str],
) -> Result<HashSet<String>> {
    match config.get("adblock_accept_options") {
        None => Ok(defaults.iter().map(|s| (*s).to_string()).collect()),
        Some(Value::Array(arr)) => {
            let mut out = HashSet::new();
            for item in arr {
                let s = item.as_str().ok_or_else(|| {
                    CombinerError::InvalidConfig(
                        "Config key 'adblock_accept_options' must be a list of strings.".into(),
                    )
                })?;
                let trimmed = s.trim().to_ascii_lowercase();
                if !trimmed.is_empty() {
                    out.insert(trimmed);
                }
            }
            Ok(out)
        }
        Some(_) => Err(CombinerError::InvalidConfig(
            "Config key 'adblock_accept_options' must be a list of strings.".into(),
        )),
    }
}

/// Normalize Plus or TIF blocklist entries.
pub fn normalize_plus_entries(raw_entries: &[Value]) -> Result<Vec<SourceEntry>> {
    let mut entries = Vec::new();
    for (i, item) in raw_entries.iter().enumerate() {
        let idx = i + 1;
        match item {
            Value::String(s) => {
                let url = s.trim();
                if !url.is_empty() {
                    entries.push(SourceEntry {
                        name: format!("List {idx}"),
                        url: url.to_string(),
                        skip_dns_check: false,
                    });
                }
            }
            Value::Object(map) => {
                if let Some(en) = map.get("enabled") {
                    if !as_bool(en, &format!("blocklists[{idx}].enabled"))? {
                        continue;
                    }
                }
                let url = map
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let raw_name = map
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let name = if raw_name.is_empty() {
                    format!("List {idx}")
                } else {
                    raw_name.to_string()
                };
                let skip_dns_check = match map.get("skip_dns_check") {
                    Some(v) => as_bool(v, &format!("blocklists[{idx}].skip_dns_check"))?,
                    None => false,
                };
                if !url.is_empty() {
                    entries.push(SourceEntry {
                        name,
                        url,
                        skip_dns_check,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(entries)
}

/// Normalize `lite_blocklists` entries.
pub fn normalize_lite_entries(raw_entries: &[Value]) -> Result<Vec<LiteEntry>> {
    let mut entries = Vec::new();
    for (i, item) in raw_entries.iter().enumerate() {
        let idx = i + 1;
        match item {
            Value::String(s) => {
                let url = s.trim();
                if !url.is_empty() {
                    entries.push(LiteEntry {
                        name: format!("Lite List {idx}"),
                        url: url.to_string(),
                        skip_top_check: false,
                    });
                }
            }
            Value::Object(map) => {
                if let Some(en) = map.get("enabled") {
                    if !as_bool(en, &format!("lite_blocklists[{idx}].enabled"))? {
                        continue;
                    }
                }
                let url = map
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let raw_name = map
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim();
                let name = if raw_name.is_empty() {
                    format!("Lite List {idx}")
                } else {
                    raw_name.to_string()
                };
                let skip_top_check = match map.get("skip_top_check") {
                    Some(v) => as_bool(v, &format!("lite_blocklists[{idx}].skip_top_check"))?,
                    None => false,
                };
                if !url.is_empty() {
                    entries.push(LiteEntry {
                        name,
                        url,
                        skip_top_check,
                    });
                }
            }
            _ => {}
        }
    }
    Ok(entries)
}


/// Select TIF domains that are not already present in the Plus output set.
pub fn select_tif_domains(tif_all: &[String], plus_set: &HashSet<String>) -> (Vec<String>, usize) {
    let mut selected = Vec::with_capacity(tif_all.len());
    let mut seen: HashSet<&str> = HashSet::with_capacity(tif_all.len());
    let mut overlap = 0usize;
    for d in tif_all {
        if !seen.insert(d.as_str()) {
            continue;
        }
        if plus_set.contains(d) {
            overlap += 1;
        } else {
            selected.push(d.clone());
        }
    }
    (selected, overlap)
}

/// Zero-clone variant using sorted slices instead of materializing a `HashSet<String>`.
pub fn select_tif_domains_sorted(
    tif_all: &[String],
    plus_sorted: &[String],
    dead_sorted: &[String],
) -> (Vec<String>, usize) {
    let mut selected = Vec::with_capacity(tif_all.len());
    let mut seen: HashSet<&str> = HashSet::with_capacity(tif_all.len());
    let mut overlap = 0usize;
    for d in tif_all {
        if !seen.insert(d.as_str()) {
            continue;
        }
        if plus_sorted.binary_search(d).is_ok() || dead_sorted.binary_search(d).is_ok() {
            overlap += 1;
        } else {
            selected.push(d.clone());
        }
    }
    (selected, overlap)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn test_as_bool_variants() {
        assert!(as_bool(&json!(true), "k").unwrap());
        assert!(!as_bool(&json!("off"), "k").unwrap());
        assert!(as_bool(&json!(1), "k").unwrap());
        assert!(as_bool(&json!("maybe"), "k").is_err());
    }

    #[test]
    fn test_resolve_confined_path_rejects_escape() {
        let base = std::env::temp_dir();
        assert!(resolve_confined_path(&base, &["..", "etc", "passwd"], "test").is_err());
    }
}
