use crate::error::{CombinerError, Result};
use regex::{Captures, Regex};
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};
use url::Url;

const ENTRY_LIST_KEYS: &[&str] = &["blocklists", "lite_blocklists", "tif_blocklists"];

pub const KNOWN_SECRET_VARS: &[&str] = &[
    "UMBRELLA_TOP1M_URL",
    "TRANCO_TOP1M_URL",
    "BUILTWITH_TOP1M_URL",
    "OPENPAGERANK_TOP10M_URL",
    "PGL_YOYO_URL",
    "NETAPI_TIF_URL",
    "CLOUDFLARE_RADAR_TOKEN",
];

fn placeholder_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}").expect("valid placeholder regex"))
}

/// Load secrets from `SECRETS_JSON` if valid, otherwise fall back to `KNOWN_SECRET_VARS` env vars.
pub fn load_secrets() -> HashMap<String, String> {
    if let Ok(raw) = env::var("SECRETS_JSON") {
        if !raw.is_empty() {
            match serde_json::from_str::<Value>(&raw) {
                Ok(Value::Object(map)) => {
                    let mut out = HashMap::new();
                    for (name, val) in map {
                        if let Some(s) = val.as_str() {
                            let trimmed = s.trim();
                            if !trimmed.is_empty() {
                                out.insert(name.to_ascii_uppercase(), trimmed.to_string());
                            }
                        }
                    }
                    return out;
                }
                Ok(_) => {
                    println!(
                        "::warning::SECRETS_JSON is not a JSON object; falling back to individual env vars."
                    );
                }
                Err(err) => {
                    println!(
                        "::warning::SECRETS_JSON is not valid JSON ({err}); falling back to individual env vars."
                    );
                }
            }
        }
    }

    let mut out = HashMap::new();
    for name in KNOWN_SECRET_VARS {
        if let Ok(val) = env::var(name) {
            let trimmed = val.trim();
            if !trimmed.is_empty() {
                out.insert((*name).to_string(), trimmed.to_string());
            }
        }
    }
    out
}

fn fill_text(
    text: &str,
    secrets: &HashMap<String, String>,
    missing: &mut Vec<String>,
) -> Option<String> {
    let re = placeholder_re();
    let mut has_missing = false;
    for cap in re.captures_iter(text) {
        let key = cap[1].to_ascii_uppercase();
        if !secrets.contains_key(&key) {
            has_missing = true;
            if !missing.iter().any(|m| m == &key) {
                missing.push(key);
            }
        }
    }
    if has_missing {
        return None;
    }
    let replaced = re.replace_all(text, |caps: &Captures| {
        let key = caps[1].to_ascii_uppercase();
        secrets.get(&key).map(String::as_str).unwrap_or("")
    });
    Some(replaced.into_owned())
}

fn walk_value(
    node: &mut Value,
    in_entry_list: bool,
    secrets: &HashMap<String, String>,
    missing: &mut Vec<String>,
) {
    match node {
        Value::Object(map) => {
            let is_entry = in_entry_list || map.contains_key("url");
            let mut disable_entry = false;
            let keys: Vec<String> = map.keys().cloned().collect();
            for key in keys {
                let child_in_entry_list = ENTRY_LIST_KEYS.contains(&key.as_str());
                if let Some(val) = map.get_mut(&key) {
                    if let Value::String(s) = val {
                        match fill_text(s, secrets, missing) {
                            Some(filled) => *s = filled,
                            None => {
                                s.clear();
                                if is_entry {
                                    disable_entry = true;
                                }
                            }
                        }
                    } else {
                        walk_value(val, child_in_entry_list, secrets, missing);
                    }
                }
            }
            if disable_entry {
                map.insert("enabled".to_string(), Value::Bool(false));
            }
        }
        Value::Array(arr) => {
            let mut kept = Vec::with_capacity(arr.len());
            for mut item in arr.drain(..) {
                if let Value::String(s) = item {
                    if let Some(filled) = fill_text(&s, secrets, missing) {
                        kept.push(Value::String(filled));
                    }
                } else {
                    walk_value(&mut item, in_entry_list, secrets, missing);
                    kept.push(item);
                }
            }
            *arr = kept;
        }
        _ => {}
    }
}

fn atomic_write_text(path: &Path, content: &str) -> Result<()> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".{fname}.{}.{nanos}.tmp", std::process::id()));

    let write_res = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(content.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(CombinerError::Io(err));
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(CombinerError::Io(err));
    }
    Ok(())
}

/// Fill `${NAME}` placeholders in `config.json` atomically and return missing secret names.
pub fn fill_config(path: &Path, secrets: &HashMap<String, String>) -> Result<Vec<String>> {
    let raw = fs::read_to_string(path)?;
    let mut config: Value = serde_json::from_str(&raw).map_err(|err| {
        CombinerError::InvalidConfig(format!("Invalid JSON in {}: {err}", path.display()))
    })?;

    let mut missing = Vec::new();
    walk_value(&mut config, false, secrets, &mut missing);

    let mut serialized = serde_json::to_string_pretty(&config)
        .map_err(|err| CombinerError::Runtime(format!("Failed to serialize config.json: {err}")))?;
    serialized.push('\n');
    atomic_write_text(path, &serialized)?;
    Ok(missing)
}

fn percent_encode(input: &str, plus_for_space: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len() * 2);
    for b in input.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else if plus_for_space && b == b' ' {
            out.push('+');
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

fn secret_variants(secrets: &HashMap<String, String>) -> Vec<String> {
    let mut variants = HashSet::new();
    for raw in secrets.values() {
        let v = raw.trim();
        if v.len() < 6 {
            continue;
        }
        variants.insert(v.to_string());
        let stripped = v.trim_end_matches('/');
        if stripped.len() >= 6 {
            variants.insert(stripped.to_string());
        }
        variants.insert(percent_encode(v, false));
        variants.insert(percent_encode(v, true));
        if v.contains("://") {
            if let Ok(parsed) = Url::parse(v) {
                let pq = match parsed.query() {
                    Some(q) => format!("{}?{q}", parsed.path()),
                    None => parsed.path().to_string(),
                };
                if pq.len() >= 10 {
                    variants.insert(pq.clone());
                    let pq_stripped = pq.trim_end_matches('/');
                    if pq_stripped.len() >= 10 {
                        variants.insert(pq_stripped.to_string());
                    }
                }
            }
        }
    }
    // Longest first so overlapping variants are masked completely.
    let mut list: Vec<String> = variants.into_iter().collect();
    list.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    list
}

/// Replace every secret value/variant in the given files with `***` atomically.
pub fn redact_files(paths: &[PathBuf], secrets: &HashMap<String, String>) -> usize {
    let values = secret_variants(secrets);
    if values.is_empty() {
        return 0;
    }
    let pattern = values
        .iter()
        .map(|v| regex::escape(v))
        .collect::<Vec<_>>()
        .join("|");
    let Ok(re) = Regex::new(&pattern) else {
        println!("::warning::Failed to compile secret redaction pattern.");
        return 0;
    };

    let mut changed = 0usize;
    for path in paths {
        if !path.is_file() {
            continue;
        }
        let bytes = match fs::read(path) {
            Ok(b) => b,
            Err(err) => {
                println!("::warning::Could not redact {}: {err}", path.display());
                continue;
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        if !re.is_match(&text) {
            continue;
        }
        let scrubbed = re.replace_all(&text, "***");
        if let Err(err) = atomic_write_text(path, &scrubbed) {
            println!("::warning::Could not redact {}: {err}", path.display());
            continue;
        }
        changed += 1;
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn fill_config_replaces_present_and_disables_missing() {
        let dir = TempDir::new().unwrap();
        let cfg_path = dir.path().join("config.json");
        let cfg = serde_json::json!({
            "blocklists": [
                {"name": "Present", "url": "${SECRET_ONE}"},
                {"name": "Missing", "url": "${SECRET_MISSING}"}
            ],
            "top_domains_files": [
                "${SECRET_ONE}",
                "${SECRET_MISSING}",
                "https://example.com/public.txt"
            ]
        });
        fs::write(&cfg_path, serde_json::to_string_pretty(&cfg).unwrap()).unwrap();

        let mut secrets = HashMap::new();
        secrets.insert(
            "SECRET_ONE".to_string(),
            "https://private.example/list.txt".to_string(),
        );

        let missing = fill_config(&cfg_path, &secrets).unwrap();
        assert_eq!(missing, vec!["SECRET_MISSING".to_string()]);

        let updated: Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(
            updated["blocklists"][0]["url"].as_str().unwrap(),
            "https://private.example/list.txt"
        );
        assert_eq!(updated["blocklists"][1]["url"].as_str().unwrap(), "");
        assert_eq!(updated["blocklists"][1]["enabled"].as_bool().unwrap(), false);
        assert_eq!(updated["top_domains_files"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn redact_files_masks_raw_encoded_and_path_query() {
        let dir = TempDir::new().unwrap();
        let log_path = dir.path().join("combine.log");
        let secret = "https://private.example/secret/path?token=abcdef123456";
        let encoded = percent_encode(secret, false);
        fs::write(
            &log_path,
            format!(
                "url={secret}\nenc={encoded}\npq=/secret/path?token=abcdef123456\nsafe=hello\n"
            ),
        )
        .unwrap();

        let mut secrets = HashMap::new();
        secrets.insert("NETAPI_TIF_URL".to_string(), secret.to_string());

        let changed = redact_files(&[log_path.clone()], &secrets);
        assert_eq!(changed, 1);

        let scrubbed = fs::read_to_string(&log_path).unwrap();
        assert!(!scrubbed.contains("abcdef123456"));
        assert!(!scrubbed.contains("private.example"));
        assert!(scrubbed.contains("safe=hello"));
    }
}
