use crate::config::{
    resolve_confined_path, BLOCKLISTS_CACHE_DIR_NAME, DEFAULT_BLOCKLIST_CACHE_MAX_AGE_HOURS,
    DEFAULT_BLOCKLIST_STALE_MAX_AGE_DAYS, load_config,
};
use crate::dns_cache::atomic_replace;
use crate::error::{CombinerError, Result};
use crate::ui::CliStyle;
use flate2::read::{DeflateDecoder, GzDecoder, ZlibDecoder};
use regex::Regex;
use reqwest::blocking::Client;
use reqwest::header::{CONTENT_ENCODING, CONTENT_TYPE, RANGE, USER_AGENT};
use reqwest::redirect::Policy;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::net::{IpAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, SystemTime};
use url::Url;

pub const MAX_SOURCE_BYTES: usize = 250 * 1024 * 1024;
pub const MAX_DECOMPRESSED_BYTES: usize = 500 * 1024 * 1024;

fn safe_ident_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"[^a-zA-Z0-9._-]+").unwrap())
}

static NEXT_TMP_ID: AtomicU64 = AtomicU64::new(1);

pub fn unique_tmp_path(target: &Path, fallback_prefix: &str) -> PathBuf {
    let pid = std::process::id();
    let seq = NEXT_TMP_ID.fetch_add(1, Ordering::Relaxed);
    let base = target
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| fallback_prefix.to_string());
    target.with_file_name(format!("{base}.{pid}.{seq}.tmp"))
}

/// Return `true` if `ip` is loopback, private, link-local, unspecified, or multicast.
fn is_non_global_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || v4.is_documentation()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0b1100_0000) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_non_global_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
        }
    }
}

/// Return `true` if `host` is empty, `localhost`, or resolves to a non-global IP.
pub fn is_forbidden_redirect_host(host: &str) -> bool {
    let normalized = host
        .trim()
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host.trim())
        .split('%')
        .next()
        .unwrap_or("")
        .trim_end_matches('.');
    if normalized.is_empty()
        || normalized.eq_ignore_ascii_case("localhost")
        || (normalized.len() >= 10 && normalized.as_bytes()[normalized.len() - 10..].eq_ignore_ascii_case(b".localhost"))
    {
        return true;
    }
    if let Ok(ip) = normalized.parse::<IpAddr>() {
        return is_non_global_ip(ip);
    }
    match (normalized, 80u16).to_socket_addrs() {
        Ok(addrs) => {
            let mut any = false;
            for addr in addrs {
                any = true;
                if is_non_global_ip(addr.ip()) {
                    return true;
                }
            }
            !any
        }
        Err(_) => true,
    }
}

/// Validate an outbound HTTP/HTTPS URL against SSRF rules before sending.
pub fn validate_outbound_url(raw_url: &str) -> Result<Url> {
    let url = Url::parse(raw_url)
        .map_err(|e| CombinerError::Runtime(format!("Invalid URL '{raw_url}': {e}")))?;
    let scheme = url.scheme();
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CombinerError::Runtime(format!(
            "Blocked URL with embedded credentials: {raw_url}"
        )));
    }
    if scheme != "http" && scheme != "https" {
        return Err(CombinerError::Runtime(format!(
            "Blocked disallowed URL scheme '{scheme}' in {raw_url}"
        )));
    }
    let host = url.host_str().unwrap_or("");
    if is_forbidden_redirect_host(host) {
        return Err(CombinerError::Runtime(format!(
            "Blocked private/loopback host '{host}' in {raw_url}"
        )));
    }
    Ok(url)
}

/// Build a blocking HTTP client with SSRF-safe redirect validation.
pub fn build_safe_http_client(timeout: Duration) -> Result<Client> {
    let policy = Policy::custom(|attempt| {
        if attempt.previous().len() >= 10 {
            return attempt.error("Too many redirects");
        }
        let (scheme, host) = {
            let url = attempt.url();
            (
                url.scheme().to_ascii_lowercase(),
                url.host_str().unwrap_or("").to_string(),
            )
        };
        if scheme != "http" && scheme != "https" {
            return attempt.error(format!("Blocked redirect to disallowed scheme: {scheme}"));
        }
        if is_forbidden_redirect_host(&host) {
            return attempt.error(format!("Blocked redirect to private/loopback host: {host}"));
        }
        attempt.follow()
    });
    Ok(Client::builder()
        .timeout(timeout)
        .redirect(policy)
        .no_proxy()
        .no_gzip()
        .no_deflate()
        .build()?)
}

/// Read at most `limit` bytes from a reader; return `SizeLimitExceeded` if exceeded.
pub fn read_bounded<R: Read>(reader: R, limit: usize) -> Result<Vec<u8>> {
    read_bounded_with_hint(reader, limit, None)
}

/// Read at most `limit` bytes from a reader, pre-allocating up to `hint` when known.
pub fn read_bounded_with_hint<R: Read>(
    mut reader: R,
    limit: usize,
    hint: Option<usize>,
) -> Result<Vec<u8>> {
    let cap = hint.unwrap_or(0).min(limit).min(64 * 1024 * 1024);
    let mut buf = Vec::with_capacity(cap);
    let mut chunk = [0u8; 65536];
    loop {
        let n = reader.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        if buf.len() + n > limit {
            return Err(CombinerError::SizeLimitExceeded { limit });
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

/// Decode HTTP body bytes according to `Content-Encoding` with a strict size cap.
pub fn decode_http_body(
    raw_bytes: &[u8],
    content_encoding: Option<&str>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let layers: Vec<String> = content_encoding
        .unwrap_or("")
        .split(',')
        .map(|part| part.trim().to_ascii_lowercase())
        .filter(|part| !part.is_empty() && part != "identity")
        .collect();

    if layers.is_empty() {
        if raw_bytes.len() > max_bytes {
            return Err(CombinerError::SizeLimitExceeded { limit: max_bytes });
        }
        return Ok(raw_bytes.to_vec());
    }

    let mut owned: Option<Vec<u8>> = None;
    if layers.len() > 3 {
        return Err(CombinerError::Runtime(format!(
            "Too many Content-Encoding layers ({})",
            layers.len()
        )));
    }
    for layer in layers.into_iter().rev() {
        let input: &[u8] = owned.as_deref().unwrap_or(raw_bytes);
        let next = match layer.as_str() {
            "gzip" | "x-gzip" => {
                let dec = GzDecoder::new(input);
                read_bounded(dec, max_bytes)?
            }
            "deflate" => {
                let dec = ZlibDecoder::new(input);
                match read_bounded(dec, max_bytes) {
                    Ok(out) => out,
                    Err(CombinerError::SizeLimitExceeded { limit }) => {
                        return Err(CombinerError::SizeLimitExceeded { limit });
                    }
                    Err(_) => {
                        let raw_dec = DeflateDecoder::new(input);
                        read_bounded(raw_dec, max_bytes)?
                    }
                }
            }
            other => {
                return Err(CombinerError::Runtime(format!(
                    "Unsupported Content-Encoding '{other}'"
                )));
            }
        };
        owned = Some(next);
    }
    Ok(owned.unwrap_or_else(|| raw_bytes.to_vec()))
}

/// Sanitize a cache filename component.
pub fn sanitize_cache_filename(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    let mut prev_underscore = false;
    for ch in name.chars() {
        let bad = matches!(ch, '\\' | '/' | ':' | '*' | '?' | '"' | '<' | '>' | '|')
            || (ch as u32) < 0x20;
        if bad {
            if !prev_underscore {
                out.push('_');
                prev_underscore = true;
            }
        } else {
            out.push(ch);
            prev_underscore = false;
        }
    }
    let trimmed = out.trim().trim_end_matches(['.', ' ']);
    if trimmed.is_empty() {
        "list".to_string()
    } else {
        trimmed.to_string()
    }
}

/// Compute the confined cache path under `cache_dir` for a remote source URL.
pub fn blocklist_cache_path(
    source_url: &str,
    cache_dir: &Path,
    cache_name: Option<&str>,
) -> Result<PathBuf> {
    let mut hasher = Sha256::new();
    hasher.update(source_url.as_bytes());
    let url_hash = format!("{:x}", hasher.finalize());
    let short_hash = &url_hash[..10];

    let filename = if let Some(name) = cache_name.filter(|s| !s.trim().is_empty()) {
        format!("{}_{}", sanitize_cache_filename(name), short_hash)
    } else {
        let parsed = Url::parse(source_url).ok();
        let raw_host = parsed
            .as_ref()
            .and_then(|u| u.host_str())
            .unwrap_or("remote");
        let safe_host = safe_ident_re()
            .replace_all(raw_host, "_")
            .trim_matches('_')
            .to_string();
        let safe_host = if safe_host.is_empty() {
            "remote".to_string()
        } else {
            safe_host
        };
        let raw_name = parsed
            .as_ref()
            .and_then(|u| u.path_segments().and_then(|mut s| s.next_back()))
            .filter(|s| !s.is_empty())
            .unwrap_or("list.txt");
        let safe_name = safe_ident_re()
            .replace_all(raw_name, "_")
            .trim_matches('_')
            .to_string();
        let safe_name = if safe_name.is_empty() {
            "list.txt".to_string()
        } else {
            safe_name
        };
        format!("{safe_host}_{short_hash}_{safe_name}")
    };

    resolve_confined_path(cache_dir, &[&filename], "blocklists_cache")
}

fn file_age_seconds(path: &Path) -> Option<f64> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    match SystemTime::now().duration_since(mtime) {
        Ok(elapsed) => Some(elapsed.as_secs_f64()),
        Err(_) => Some(0.0),
    }
}

fn decode_text_bytes_owned(mut bytes: Vec<u8>) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) || bytes.starts_with(&[0xFE, 0xFF]) {
        return decode_text_bytes(&bytes);
    }
    if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        bytes.drain(..3);
    }
    match String::from_utf8(bytes) {
        Ok(mut s) => {
            if s.starts_with('\u{feff}') {
                s.drain(..3);
            }
            s
        }
        Err(err) => {
            let raw = err.into_bytes();
            let lossy = String::from_utf8_lossy(&raw);
            lossy.strip_prefix('\u{feff}').unwrap_or(&lossy).to_string()
        }
    }
}

fn decode_text_bytes(bytes: &[u8]) -> String {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        let units = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]));
        let mut out: String = char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        if let Some(rest) = out.strip_prefix('\u{feff}') {
            out = rest.to_string();
        }
        return out;
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        let units = bytes[2..]
            .chunks_exact(2)
            .map(|c| u16::from_be_bytes([c[0], c[1]]));
        let mut out: String = char::decode_utf16(units)
            .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        if let Some(rest) = out.strip_prefix('\u{feff}') {
            out = rest.to_string();
        }
        return out;
    }
    let slice = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    let text = String::from_utf8_lossy(slice);
    text.strip_prefix('\u{feff}').unwrap_or(&text).to_string()
}

/// Options controlling `fetch_source`.
#[derive(Debug, Clone)]
pub struct FetchOptions<'a> {
    pub timeout_secs: u64,
    pub retries: usize,
    pub cache_dir: Option<&'a Path>,
    pub cache_max_age_hours: f64,
    pub cache_name: Option<&'a str>,
    pub stale_max_age_hours: f64,
}

impl<'a> Default for FetchOptions<'a> {
    fn default() -> Self {
        Self {
            timeout_secs: 120,
            retries: 3,
            cache_dir: None,
            cache_max_age_hours: DEFAULT_BLOCKLIST_CACHE_MAX_AGE_HOURS,
            cache_name: None,
            stale_max_age_hours: DEFAULT_BLOCKLIST_STALE_MAX_AGE_DAYS * 24.0,
        }
    }
}

/// Download a remote blocklist (with local cache & stale fallback) or read a local file.
pub fn fetch_source(
    source: &str,
    base_dir: &Path,
    opts: &FetchOptions<'_>,
) -> Result<(Vec<String>, usize)> {
    let (text, len) = fetch_source_text(source, base_dir, opts)?;
    let lines = text.lines().map(|l| l.to_string()).collect();
    Ok((lines, len))
}

/// Download a remote blocklist (with local cache & stale fallback) or read a local file as a single `String`.
pub fn fetch_source_text(
    source: &str,
    base_dir: &Path,
    opts: &FetchOptions<'_>,
) -> Result<(String, usize)> {
    if source.starts_with("http://") || source.starts_with("https://") {
        let _ = validate_outbound_url(source)?;
        let blocklists_dir = match opts.cache_dir {
            Some(dir) => dir.to_path_buf(),
            None => resolve_confined_path(base_dir, &[BLOCKLISTS_CACHE_DIR_NAME], "blocklists")?,
        };
        fs::create_dir_all(&blocklists_dir)?;
        let cache_path = blocklist_cache_path(source, &blocklists_dir, opts.cache_name)?;

        if opts.cache_max_age_hours > 0.0 && cache_path.is_file() {
            if let Some(age) = file_age_seconds(&cache_path) {
                if age >= 0.0 && age < opts.cache_max_age_hours * 3600.0 {
                    if let Ok(meta) = fs::metadata(&cache_path) {
                        if meta.len() <= MAX_DECOMPRESSED_BYTES as u64 {
                            let raw = fs::read(&cache_path)?;
                            let len = raw.len();
                            return Ok((decode_text_bytes_owned(raw), len));
                        }
                    }
                }
            }
        }

        let try_stale = |reason: &str| -> Option<(String, usize)> {
            if opts.stale_max_age_hours <= 0.0 || !cache_path.is_file() {
                return None;
            }
            let age = file_age_seconds(&cache_path)?;
            if !(0.0..opts.stale_max_age_hours * 3600.0).contains(&age) {
                return None;
            }
            let meta = fs::metadata(&cache_path).ok()?;
            if meta.len() > MAX_DECOMPRESSED_BYTES as u64 {
                return None;
            }
            let raw = fs::read(&cache_path).ok()?;
            eprintln!(
                "  Download failed for {} ({}); using cached copy from {:.1} h ago",
                source,
                reason,
                age / 3600.0
            );
            let len = raw.len();
            Some((decode_text_bytes_owned(raw), len))
        };

        let client = build_safe_http_client(Duration::from_secs(opts.timeout_secs))?;
        let attempts = opts.retries.max(1);
        let mut last_err: Option<CombinerError> = None;

        for attempt in 1..=attempts {
            let resp_res = client
                .get(source)
                .header(USER_AGENT, "BlocklistCombiner/1.0 (+https://github.com)")
                .header("Accept-Encoding", "gzip, deflate")
                .send();

            match resp_res {
                Ok(resp) => {
                    let status = resp.status();
                    if status.is_client_error()
                        && status.as_u16() != 408
                        && status.as_u16() != 429
                    {
                        let msg = format!("HTTP {status}");
                        if let Some(stale) = try_stale(&msg) {
                            return Ok(stale);
                        }
                        return Err(CombinerError::Runtime(format!(
                            "HTTP error {status} fetching {source}"
                        )));
                    }
                    if status.as_u16() != 200 {
                        last_err = Some(CombinerError::Runtime(format!(
                            "HTTP error {status} fetching {source}"
                        )));
                    } else {
                        let enc_values: Vec<String> = resp
                            .headers()
                            .get_all(CONTENT_ENCODING)
                            .iter()
                            .filter_map(|v| v.to_str().ok())
                            .map(|v| v.to_string())
                            .collect();
                        let content_encoding = if enc_values.is_empty() {
                            None
                        } else {
                            Some(enc_values.join(", "))
                        };
                        let ctype = resp
                            .headers()
                            .get(CONTENT_TYPE)
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_ascii_lowercase();
                        let expected_len = resp
                            .headers()
                            .get(reqwest::header::CONTENT_LENGTH)
                            .and_then(|v| v.to_str().ok())
                            .and_then(|s| s.parse::<usize>().ok());
                        if let Some(exp) = expected_len {
                            if exp > MAX_SOURCE_BYTES {
                                last_err = Some(CombinerError::SizeLimitExceeded {
                                    limit: MAX_SOURCE_BYTES,
                                });
                                break;
                            }
                        }

                        match read_bounded_with_hint(resp, MAX_SOURCE_BYTES, expected_len) {
                            Ok(raw_bytes) => {
                                if let Some(exp) = expected_len {
                                    if raw_bytes.len() < exp {
                                        last_err = Some(CombinerError::Runtime(format!(
                                            "Incomplete read for {source}: got {} of {exp} bytes",
                                            raw_bytes.len()
                                        )));
                                        if attempt < attempts {
                                            thread::sleep(Duration::from_millis(1500 * attempt as u64));
                                        }
                                        continue;
                                    }
                                }
                                let body = match decode_http_body(
                                    &raw_bytes,
                                    content_encoding.as_deref(),
                                    MAX_DECOMPRESSED_BYTES,
                                ) {
                                    Ok(b) => b,
                                    Err(err) => {
                                        let is_size_err = matches!(err, CombinerError::SizeLimitExceeded { .. });
                                        last_err = Some(err);
                                        if is_size_err {
                                            break;
                                        }
                                        if attempt < attempts {
                                            thread::sleep(Duration::from_millis(1500 * attempt as u64));
                                        }
                                        continue;
                                    }
                                };
                                drop(raw_bytes);
                                let clean = decode_text_bytes_owned(body);
                                if ctype.contains("text/html") {
                                    let trimmed_start = clean.trim_start();
                                    let head_end = trimmed_start
                                        .char_indices()
                                        .map(|(i, _)| i)
                                        .take_while(|&i| i <= 64)
                                        .last()
                                        .unwrap_or(0);
                                    let head = trimmed_start[..head_end].to_ascii_lowercase();
                                    if head.starts_with("<!doctype html") || head.starts_with("<html") {
                                        last_err = Some(CombinerError::Runtime(format!(
                                            "Received HTML page instead of blocklist from {source}"
                                        )));
                                        if attempt < attempts {
                                            thread::sleep(Duration::from_millis(1500 * attempt as u64));
                                        }
                                        continue;
                                    }
                                }
                                let encoded_len = clean.len();
                                let tmp_path = unique_tmp_path(&cache_path, "cache");
                                if let Err(err) = fs::write(&tmp_path, clean.as_bytes()).and_then(|()| {
                                    atomic_replace(
                                        &tmp_path,
                                        &cache_path,
                                        3,
                                        Duration::from_millis(150),
                                    )
                                }) {
                                    let _ = fs::remove_file(&tmp_path);
                                    return Err(err.into());
                                }
                                return Ok((clean, encoded_len));
                            }
                            Err(err) => {
                                let is_size_err = matches!(err, CombinerError::SizeLimitExceeded { .. });
                                last_err = Some(err);
                                if is_size_err {
                                    break;
                                }
                            }
                        }
                    }
                }
                Err(err) => {
                    last_err = Some(err.into());
                }
            }
            if attempt < attempts {
                thread::sleep(Duration::from_millis(1500 * attempt as u64));
            }
        }

        let err = last_err.unwrap_or_else(|| CombinerError::Runtime("Download failed".into()));
        if let Some(stale) = try_stale(&err.to_string()) {
            return Ok(stale);
        }
        return Err(err);
    }

    let local_path = resolve_confined_path(base_dir, &[source], "local blocklist")?;
    if !local_path.is_file() {
        return Err(CombinerError::FileNotFound(local_path));
    }
    let meta = fs::metadata(&local_path)?;
    if meta.len() > MAX_DECOMPRESSED_BYTES as u64 {
        return Err(CombinerError::SizeLimitExceeded {
            limit: MAX_DECOMPRESSED_BYTES,
        });
    }
    let raw_bytes = fs::read(&local_path)?;
    let len = raw_bytes.len();
    Ok((decode_text_bytes_owned(raw_bytes), len))
}

/// Probe a single blocklist URL or local path for reachability.
pub fn probe_single_source(source: &str, base_dir: &Path, timeout_secs: f64) -> (bool, String) {
    if !source.starts_with("http://") && !source.starts_with("https://") {
        match resolve_confined_path(base_dir, &[source], "local blocklist") {
            Err(_) => return (false, "path outside application directory".to_string()),
            Ok(p) if p.is_file() => return (true, "local file".to_string()),
            Ok(_) => return (false, "file not found".to_string()),
        }
    }

    if let Err(err) = validate_outbound_url(source) {
        return (false, err.to_string());
    }
    let safe_timeout = if timeout_secs.is_finite() {
        timeout_secs.clamp(1.0, 300.0)
    } else {
        15.0
    };
    let Ok(client) = build_safe_http_client(Duration::from_secs_f64(safe_timeout)) else {
        return (false, "http client error".to_string());
    };

    for method in ["HEAD", "GET"] {
        let builder = if method == "HEAD" {
            client.head(source)
        } else {
            client.get(source).header(RANGE, "bytes=0-511")
        };
        let resp = builder
            .header(USER_AGENT, "BlocklistCombiner/1.0 (+https://github.com)")
            .send();
        match resp {
            Ok(r) => {
                let status = r.status();
                let ctype = r
                    .headers()
                    .get(CONTENT_TYPE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if method == "HEAD" && (status.as_u16() == 400 || status.as_u16() == 403 || status.as_u16() == 405 || status.as_u16() == 501 || ctype.contains("text/html")) {
                    continue;
                }
                if method == "GET" && ctype.contains("text/html") {
                    if let Ok(bytes) = read_bounded(r, 4096) {
                        let lower = String::from_utf8_lossy(&bytes).trim_start().to_ascii_lowercase();
                        if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
                            return (false, "HTML page (not a blocklist)".to_string());
                        }
                    }
                    return (status.is_success() || status.is_redirection(), format!("HTTP {}", status.as_u16()));
                }
                if status.is_success() || status.is_redirection() {
                    return (true, format!("HTTP {}", status.as_u16()));
                }
                return (false, format!("HTTP {}", status.as_u16()));
            }
            Err(err) => {
                if method == "HEAD" {
                    continue;
                }
                return (false, err.to_string());
            }
        }
    }
    (false, "unreachable".to_string())
}

/// Check all configured `blocklists` URLs for reachability and optionally prune dead ones.
pub fn check_sources_reachability(config_path: &Path, prune: bool) -> Result<(usize, usize)> {
    let app_dir = config_path
        .canonicalize()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let mut config = load_config(config_path)?;
    let raw_entries = config
        .get("blocklists")
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();
    if raw_entries.is_empty() {
        return Err(CombinerError::InvalidConfig(
            "No blocklists found in config.json.".to_string(),
        ));
    }

    let timeout = match config.get("source_check_timeout_seconds") {
        Some(v) => crate::config::as_f64(v, "source_check_timeout_seconds", 0.1)?.min(300.0),
        None => 15.0,
    };

    let mut urls_to_check: Vec<(usize, String, String)> = Vec::new();
    let mut preserved_indices: HashSet<usize> = HashSet::new();
    for (idx, item) in raw_entries.iter().enumerate() {
        let (url, name, enabled) = match item {
            Value::String(s) => (s.trim().to_string(), format!("List {}", idx + 1), true),
            Value::Object(map) => {
                let en = map
                    .get("enabled")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                let u = map
                    .get("url")
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .trim()
                    .to_string();
                let n = map
                    .get("name")
                    .and_then(Value::as_str)
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("List {}", idx + 1));
                (u, n, en)
            }
            _ => {
                preserved_indices.insert(idx);
                continue;
            }
        };
        if !enabled || url.is_empty() {
            preserved_indices.insert(idx);
        } else {
            urls_to_check.push((idx, name, url));
        }
    }

    println!(
        "Checking reachability of {} configured blocklist URLs...",
        urls_to_check.len()
    );

    let mut results: HashMap<usize, (bool, String)> = HashMap::new();
    let chunk_size = urls_to_check.len().div_ceil(16).max(1);
    let handles: Vec<_> = urls_to_check
        .chunks(chunk_size)
        .map(|chunk| {
            let items = chunk.to_vec();
            let dir = app_dir.clone();
            thread::spawn(move || {
                items
                    .into_iter()
                    .map(|(idx, _name, url)| {
                        let (ok, detail) = probe_single_source(&url, &dir, timeout);
                        (idx, ok, detail)
                    })
                    .collect::<Vec<_>>()
            })
        })
        .collect();

    for h in handles {
        let list = h.join().map_err(|_| {
            CombinerError::Runtime("Source reachability worker thread panicked".to_string())
        })?;
        for (idx, ok, detail) in list {
            results.insert(idx, (ok, detail));
        }
    }

    let style = CliStyle::detect();
    let mut alive_indices: HashSet<usize> = HashSet::new();
    let mut dead_count = 0usize;
    for (idx, name, url) in &urls_to_check {
        let (ok, detail) = results
            .get(idx)
            .cloned()
            .unwrap_or((false, "unknown".to_string()));
        if ok {
            alive_indices.insert(*idx);
            println!("  {}   {} ({})", style.green("[OK]"), name, detail);
        } else {
            dead_count += 1;
            println!("  {} {} -> {} ({})", style.red("[DEAD]"), name, url, detail);
        }
    }

    if prune && dead_count > 0 {
        let kept: Vec<Value> = raw_entries
            .into_iter()
            .enumerate()
            .filter(|(idx, _)| alive_indices.contains(idx) || preserved_indices.contains(idx))
            .map(|(_, item)| item)
            .collect();
        let kept_len = kept.len();
        config.insert("blocklists".to_string(), Value::Array(kept));
        let tmp_cfg = unique_tmp_path(config_path, "config.json");
        let json_out = serde_json::to_string_pretty(&Value::Object(config))? + "\n";
        fs::write(&tmp_cfg, json_out.as_bytes())?;
        atomic_replace(&tmp_cfg, config_path, 3, Duration::from_millis(150))?;
        println!(
            "\nPruned {} dead source(s) from {}. {} remaining.",
            dead_count,
            config_path.display(),
            kept_len
        );
    } else if prune {
        println!(
            "\nAll {} sources are reachable; {} unchanged.",
            alive_indices.len(),
            config_path.display()
        );
    } else {
        println!(
            "\nReachable: {} | Dead: {}",
            alive_indices.len(),
            dead_count
        );
    }

    Ok((alive_indices.len(), dead_count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn forbidden_redirect_hosts_blocked() {
        assert!(is_forbidden_redirect_host("localhost"));
        assert!(is_forbidden_redirect_host("127.0.0.1"));
        assert!(is_forbidden_redirect_host("10.0.0.1"));
        assert!(is_forbidden_redirect_host("192.168.1.1"));
        assert!(is_forbidden_redirect_host("::1"));
        assert!(!is_forbidden_redirect_host("1.1.1.1"));
    }

    #[test]
    fn sanitize_and_cache_path_confined() {
        assert_eq!(sanitize_cache_filename("a/b:c*d"), "a_b_c_d");
        let dir = TempDir::new().unwrap();
        let path = blocklist_cache_path(
            "https://example.com/list.txt",
            dir.path(),
            Some("My List"),
        )
        .unwrap();
        assert!(path.starts_with(fs::canonicalize(dir.path()).unwrap()));
    }

    #[test]
    fn fetch_local_file_works() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("local.txt");
        fs::write(&file, "\u{feff}ads.example.com\ntracker.example.org\n").unwrap();
        let (lines, bytes) = fetch_source("local.txt", dir.path(), &FetchOptions::default()).unwrap();
        assert!(bytes > 0);
        assert_eq!(lines, vec!["ads.example.com", "tracker.example.org"]);
    }
}
