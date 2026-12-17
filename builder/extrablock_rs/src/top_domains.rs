use crate::config::{resolve_confined_path, CISCO_TOP_1M_URL};
use crate::dns_cache::atomic_replace;
use crate::error::{CombinerError, Result};
use crate::fetch::{build_safe_http_client, sanitize_cache_filename, unique_tmp_path, validate_outbound_url, MAX_DECOMPRESSED_BYTES};
use crate::parser::is_valid_domain;
use crc32fast::Hasher as Crc32;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use reqwest::header::USER_AGENT;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use zip::ZipArchive;

pub const OFFLINE_CHECK_DIR_NAME: &str = "offlinecheck";
pub const OFFLINE_CHECK_EXTENSIONS: &[&str] = &[".csv", ".txt", ".gz", ".zip"];
pub const TOP_DOMAINS_DOWNLOAD_SUBDIR: &str = "downloads";
pub const TOP_EXTRACTED_SUBDIR: &str = "_extracted";
pub const TOP_EXTRACTED_FORMAT: &str = "v1";
pub const TOP_EXTRACTED_UNUSED_DAYS: f64 = 14.0;
pub const MAX_TOP_DOMAINS_BYTES: usize = 512 * 1024 * 1024;

/// Return every domain plus each non-TLD ancestor (what a top-list lookup can match).
pub fn build_needed_names<'a, I>(domains: I) -> HashSet<String>
where
    I: IntoIterator<Item = &'a str>,
{
    let mut needed = HashSet::new();
    for d in domains {
        needed.insert(d.to_string());
        if let Some(last_dot) = d.rfind('.') {
            let mut search_from = 0usize;
            while let Some(rel) = d[search_from..].find('.') {
                let dot = search_from + rel;
                if dot >= last_dot {
                    break;
                }
                needed.insert(d[dot + 1..].to_string());
                search_from = dot + 1;
            }
        }
    }
    needed
}

/// Download a remote top-domains file to `cache_path` if missing or older than `max_age_hours`.
pub fn download_top_domains_cached(
    url: &str,
    cache_path: &Path,
    timeout_secs: u64,
    max_age_hours: f64,
    retries: usize,
) -> Result<PathBuf> {
    if cache_path.is_file() {
        if let Ok(meta) = fs::metadata(cache_path) {
            if let Ok(mtime) = meta.modified() {
                if let Ok(age) = SystemTime::now().duration_since(mtime) {
                    if age.as_secs_f64() < max_age_hours * 3600.0 {
                        return Ok(cache_path.to_path_buf());
                    }
                }
            }
        }
    }

    let _ = validate_outbound_url(url)?;
    let client = build_safe_http_client(Duration::from_secs(timeout_secs))?;
    let attempts = retries.max(1);
    let mut last_err: Option<CombinerError> = None;

    for attempt in 1..=attempts {
        let tmp_path = unique_tmp_path(cache_path, "top_domains");

        let mut non_retryable = false;
        let res = (|| -> Result<()> {
            let resp = client
                .get(url)
                .header(USER_AGENT, "BlocklistCombiner/1.0 (+https://github.com)")
                .send()?;
            let status = resp.status();
            if status.is_client_error() && status.as_u16() != 408 && status.as_u16() != 429 {
                non_retryable = true;
                return Err(CombinerError::Runtime(format!("HTTP {status} for {url}")));
            }
            if !status.is_success() {
                return Err(CombinerError::Runtime(format!("HTTP {status} for {url}")));
            }
            let expected_len = resp
                .headers()
                .get(reqwest::header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<usize>().ok());
            if let Some(parent) = cache_path.parent() {
                fs::create_dir_all(parent)?;
            }
            let out_file = File::create(&tmp_path)?;
            let mut out_writer = BufWriter::with_capacity(256 * 1024, out_file);
            let mut bounded_reader = resp.take((MAX_TOP_DOMAINS_BYTES as u64) + 1);
            let written = std::io::copy(&mut bounded_reader, &mut out_writer)?;
            if written > MAX_TOP_DOMAINS_BYTES as u64 {
                return Err(CombinerError::SizeLimitExceeded {
                    limit: MAX_TOP_DOMAINS_BYTES,
                });
            }
            out_writer.flush()?;
            if let Some(exp) = expected_len {
                if (written as usize) < exp {
                    return Err(CombinerError::Runtime(format!(
                        "Incomplete read for {url}: got {written} of {exp}"
                    )));
                }
            }
            atomic_replace(&tmp_path, cache_path, 3, Duration::from_millis(150))?;
            Ok(())
        })();

        match res {
            Ok(()) => return Ok(cache_path.to_path_buf()),
            Err(err) => {
                let _ = fs::remove_file(&tmp_path);
                last_err = Some(err);
            }
        }
        if non_retryable {
            break;
        }
        if attempt < attempts {
            thread::sleep(Duration::from_millis(1500 * attempt as u64));
        }
    }

    if cache_path.is_file() {
        eprintln!(
            "  Top domains download failed for {} ({}); using cached copy.",
            url,
            last_err
                .as_ref()
                .map(|e| e.to_string())
                .unwrap_or_default()
        );
        return Ok(cache_path.to_path_buf());
    }
    Err(last_err.unwrap_or_else(|| CombinerError::Runtime("Top domains download failed".into())))
}

pub fn top_extracted_path(offline_dir: &Path, source_path: &Path) -> PathBuf {
    let resolved = fs::canonicalize(source_path).unwrap_or_else(|_| source_path.to_path_buf());
    let mut hasher = Sha256::new();
    hasher.update(resolved.to_string_lossy().as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    offline_dir
        .join(TOP_DOMAINS_DOWNLOAD_SUBDIR)
        .join(TOP_EXTRACTED_SUBDIR)
        .join(format!("{}.txt.gz", &hex[..20]))
}

pub fn top_extracted_header(source_path: &Path) -> Result<Vec<u8>> {
    let meta = fs::metadata(source_path)?;
    let size = meta.len();
    let mtime_s = meta
        .modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map(|d| d.as_secs())
        .unwrap_or(0);
    Ok(format!("#extracted {TOP_EXTRACTED_FORMAT} {size} {mtime_s}\n").into_bytes())
}

/// Read matching `needed` domains from a gzipped extracted-names cache file.
pub fn read_top_extracted(
    path: &Path,
    expected_header: &[u8],
    needed: &HashSet<String>,
) -> Option<HashSet<String>> {
    let file = File::open(path).ok()?;
    let gz = GzDecoder::new(file);
    let mut reader = BufReader::with_capacity(256 * 1024, gz);
    let mut first_line = Vec::new();
    reader.read_until(b'\n', &mut first_line).ok()?;
    if first_line != expected_header {
        return None;
    }

    let mut found = HashSet::new();
    let mut line = String::new();
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => break,
            Ok(_) => {
                let trimmed = line.trim_end_matches(['\r', '\n']);
                if needed.contains(trimmed) {
                    found.insert(trimmed.to_string());
                }
            }
            Err(_) => return None,
        }
    }
    if let Ok(f) = OpenOptions::new().write(true).open(path) {
        let _ = f.set_modified(SystemTime::now());
    }
    Some(found)
}

/// Delete extracted-name files unused for `max_unused_days`. Returns removed count.
pub fn cleanup_top_extracted(offline_dir: &Path, max_unused_days: f64) -> usize {
    let folder = offline_dir
        .join(TOP_DOMAINS_DOWNLOAD_SUBDIR)
        .join(TOP_EXTRACTED_SUBDIR);
    let Ok(entries) = fs::read_dir(&folder) else {
        return 0;
    };
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs_f64(max_unused_days.max(0.0) * 86_400.0))
        .unwrap_or(UNIX_EPOCH);
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        if let Ok(meta) = fs::metadata(&path) {
            if let Ok(mtime) = meta.modified() {
                if mtime < cutoff && fs::remove_file(&path).is_ok() {
                    removed += 1;
                }
            }
        }
    }
    removed
}

/// Return `(combined_path, header_bytes)` for the union of all resolved top-list files.
pub fn combined_top_extracted_spec(
    offline_dir: &Path,
    source_paths: &[PathBuf],
) -> Option<(PathBuf, Vec<u8>)> {
    if source_paths.len() < 2 {
        return None;
    }
    let mut resolved_items: Vec<(String, u64, u64)> = Vec::with_capacity(source_paths.len());
    for sp in source_paths {
        let resolved = fs::canonicalize(sp).ok()?;
        let meta = fs::metadata(&resolved).ok()?;
        let mtime_s = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        resolved_items.push((
            resolved.to_string_lossy().to_string(),
            meta.len(),
            mtime_s,
        ));
    }
    resolved_items.sort_by(|a, b| a.0.cmp(&b.0));
    let manifest: Vec<String> = resolved_items
        .iter()
        .map(|(p, sz, ns)| format!("{p}:{sz}:{ns}"))
        .collect();
    let mut hasher = Sha256::new();
    hasher.update(manifest.join("\n").as_bytes());
    let hex = format!("{:x}", hasher.finalize());
    let manifest_key = &hex[..20];
    let path = offline_dir
        .join(TOP_DOMAINS_DOWNLOAD_SUBDIR)
        .join(TOP_EXTRACTED_SUBDIR)
        .join(format!("combined_{manifest_key}.txt.gz"));
    let header = format!("#extracted-combined {TOP_EXTRACTED_FORMAT} {manifest_key}\n").into_bytes();
    Some((path, header))
}

/// Merge per-source extracted caches into one deduplicated gzip file via 16 CRC32 buckets.
pub fn build_combined_top_extracted(
    offline_dir: &Path,
    source_paths: &[PathBuf],
    combined_path: &Path,
    combined_header: &[u8],
) -> bool {
    let mut per_source_files = Vec::with_capacity(source_paths.len());
    for sp in source_paths {
        let ep = top_extracted_path(offline_dir, sp);
        if !ep.is_file() {
            return false;
        }
        per_source_files.push(ep);
    }

    const NUM_BUCKETS: usize = 16;
    let tid = format!("{:?}", thread::current().id());
    if let Some(parent) = combined_path.parent() {
        if fs::create_dir_all(parent).is_err() {
            return false;
        }
    }
    let cname = combined_path
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .unwrap_or_else(|| "combined.txt.gz".to_string());
    let bucket_paths: Vec<PathBuf> = (0..NUM_BUCKETS)
        .map(|i| combined_path.with_file_name(format!("{cname}.{tid}.b{i}.tmp")))
        .collect();
    let tmp_out = combined_path.with_file_name(format!("{cname}.{tid}.tmp"));

    let cleanup = || {
        for bp in &bucket_paths {
            let _ = fs::remove_file(bp);
        }
        let _ = fs::remove_file(&tmp_out);
    };

    let build_res: std::io::Result<()> = (|| {
        {
            let mut bucket_writers: Vec<BufWriter<File>> = Vec::with_capacity(NUM_BUCKETS);
            for bp in &bucket_paths {
                bucket_writers.push(BufWriter::with_capacity(64 * 1024, File::create(bp)?));
            }
            for ep in &per_source_files {
                let f = File::open(ep)?;
                let mut reader = BufReader::with_capacity(256 * 1024, GzDecoder::new(f));
                let mut hdr = String::new();
                let _ = reader.read_line(&mut hdr)?;
                let mut line = String::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line)? == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if trimmed.is_empty() {
                        continue;
                    }
                    let mut h = Crc32::new();
                    h.update(trimmed.as_bytes());
                    let b_idx = (h.finalize() & 15) as usize;
                    bucket_writers[b_idx].write_all(trimmed.as_bytes())?;
                    bucket_writers[b_idx].write_all(b"\n")?;
                }
            }
            for w in &mut bucket_writers {
                w.flush()?;
            }
        }

        {
            let out_file = File::create(&tmp_out)?;
            let mut gz_out = GzEncoder::new(BufWriter::with_capacity(256 * 1024, out_file), Compression::fast());
            gz_out.write_all(combined_header)?;
            let mut line = String::new();
            for bp in &bucket_paths {
                let bf = File::open(bp)?;
                let mut reader = BufReader::with_capacity(128 * 1024, bf);
                let mut seen: HashSet<String> = HashSet::new();
                loop {
                    line.clear();
                    if reader.read_line(&mut line)? == 0 {
                        break;
                    }
                    let trimmed = line.trim_end_matches(['\r', '\n']);
                    if !trimmed.is_empty() && !seen.contains(trimmed) {
                        gz_out.write_all(trimmed.as_bytes())?;
                        gz_out.write_all(b"\n")?;
                        seen.insert(trimmed.to_string());
                    }
                }
                let _ = fs::remove_file(bp);
            }
            gz_out.finish()?;
        }

        atomic_replace(&tmp_out, combined_path, 3, Duration::from_millis(150))?;
        Ok(())
    })();

    if build_res.is_err() {
        cleanup();
        return false;
    }
    true
}

struct TopExtractedWriter {
    path: PathBuf,
    tmp_path: PathBuf,
    gz: Option<GzEncoder<BufWriter<File>>>,
    failed: bool,
}

impl TopExtractedWriter {
    fn new(path: PathBuf, header: &[u8]) -> Result<Self> {
        let tid = format!("{:?}", thread::current().id());
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "extracted.txt.gz".to_string());
        let tmp_path = path.with_file_name(format!("{name}.{tid}.tmp"));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(&tmp_path)?;
        let mut gz = GzEncoder::new(BufWriter::with_capacity(256 * 1024, file), Compression::fast());
        gz.write_all(header)?;
        Ok(Self {
            path,
            tmp_path,
            gz: Some(gz),
            failed: false,
        })
    }

    fn add(&mut self, name: &str) {
        if self.failed {
            return;
        }
        if let Some(gz) = self.gz.as_mut() {
            if gz.write_all(name.as_bytes()).is_err() || gz.write_all(b"\n").is_err() {
                self.abort();
            }
        }
    }

    fn commit(&mut self) {
        if self.failed {
            return;
        }
        if let Some(gz) = self.gz.take() {
            if gz.finish().is_err() {
                let _ = fs::remove_file(&self.tmp_path);
                self.failed = true;
                return;
            }
            if atomic_replace(&self.tmp_path, &self.path, 3, Duration::from_millis(150)).is_err() {
                let _ = fs::remove_file(&self.tmp_path);
                self.failed = true;
            }
        }
    }

    fn abort(&mut self) {
        self.failed = true;
        self.gz.take();
        let _ = fs::remove_file(&self.tmp_path);
    }
}

enum ExtractedCand<'a> {
    Borrowed(&'a str),
    Scratch,
}

fn extract_candidate_into<'a>(raw_val: &'a str, scratch: &mut String) -> ExtractedCand<'a> {
    let trimmed = raw_val.trim().trim_matches('"');
    let without_scheme = if trimmed.len() >= 8
        && trimmed.is_char_boundary(8)
        && trimmed[..8].eq_ignore_ascii_case("https://")
    {
        &trimmed[8..]
    } else if trimmed.len() >= 7
        && trimmed.is_char_boundary(7)
        && trimmed[..7].eq_ignore_ascii_case("http://")
    {
        &trimmed[7..]
    } else {
        trimmed
    };
    let authority = without_scheme
        .split(['/', '?', '#'])
        .next()
        .unwrap_or("");
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, h)| h)
        .unwrap_or(authority);
    let host = if let Some(after_open) = host_port.strip_prefix('[') {
        after_open.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    let host = host.trim_end_matches('.');
    if host.bytes().any(|b| b.is_ascii_uppercase()) {
        scratch.clear();
        scratch.push_str(host);
        scratch.make_ascii_lowercase();
        ExtractedCand::Scratch
    } else {
        ExtractedCand::Borrowed(host)
    }
}

fn parse_csv_row(line: &str) -> Vec<String> {
    if !line.contains('"') {
        return line.split(',').map(|s| s.to_string()).collect();
    }
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                fields.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    fields.push(cur);
    fields
}

fn parse_top_stream<R: BufRead>(
    mut reader: R,
    needed: Option<&HashSet<String>>,
    mut extract_writer: Option<&mut TopExtractedWriter>,
) -> (HashSet<String>, usize) {
    let mut found = HashSet::new();
    let mut plausible_rows = 0usize;
    let mut domain_col_idx: Option<usize> = None;
    let mut first_data_line = true;
    let mut raw_line = String::with_capacity(256);
    let mut scratch = String::with_capacity(128);

    loop {
        raw_line.clear();
        match reader.read_line(&mut raw_line) {
            Ok(0) => break,
            Ok(_) => {}
            Err(_) => break,
        }
        let line_no_bom = raw_line.trim().trim_start_matches('\u{feff}').trim();
        if line_no_bom.is_empty() || matches!(line_no_bom.as_bytes()[0], b'#' | b'!' | b';') {
            continue;
        }
        let owned_parts: Vec<String>;
        let cand_kind: ExtractedCand<'_> = if line_no_bom.contains(',') {
            if !line_no_bom.contains('"') {
                if first_data_line {
                    first_data_line = false;
                    let mut header_idx = None;
                    for (pos, p) in line_no_bom.split(',').enumerate() {
                        let norm = p.trim().trim_start_matches('\u{feff}').trim();
                        if norm.eq_ignore_ascii_case("domain") || norm.eq_ignore_ascii_case("origin") {
                            header_idx = Some(pos);
                            break;
                        }
                    }
                    if let Some(pos) = header_idx {
                        domain_col_idx = Some(pos);
                        continue;
                    }
                }
                if let Some(idx) = domain_col_idx {
                    match line_no_bom.split(',').nth(idx) {
                        Some(field) => extract_candidate_into(field, &mut scratch),
                        None => ExtractedCand::Borrowed(""),
                    }
                } else {
                    let mut it = line_no_bom.split(',');
                    let p0 = it.next().unwrap_or("");
                    let p1 = it.next();
                    let p2 = it.next();
                    if p2.is_none() {
                        extract_candidate_into(p1.unwrap_or(p0), &mut scratch)
                    } else {
                        let mut matched = ExtractedCand::Borrowed("");
                        for f in [p0, p1.unwrap_or(""), p2.unwrap_or("")].into_iter().chain(it) {
                            let kind = extract_candidate_into(f, &mut scratch);
                            let c = match kind {
                                ExtractedCand::Borrowed(s) => s,
                                ExtractedCand::Scratch => scratch.as_str(),
                            };
                            if is_valid_domain(c) {
                                matched = kind;
                                break;
                            }
                        }
                        matched
                    }
                }
            } else {
                owned_parts = parse_csv_row(line_no_bom);
                if first_data_line {
                    first_data_line = false;
                    let mut header_idx = None;
                    for (pos, p) in owned_parts.iter().enumerate() {
                        let norm = p.trim().trim_start_matches('\u{feff}').trim_matches('"').trim();
                        if norm.eq_ignore_ascii_case("domain") || norm.eq_ignore_ascii_case("origin") {
                            header_idx = Some(pos);
                            break;
                        }
                    }
                    if let Some(pos) = header_idx {
                        domain_col_idx = Some(pos);
                        continue;
                    }
                }
                if let Some(idx) = domain_col_idx.filter(|&i| i < owned_parts.len()) {
                    extract_candidate_into(&owned_parts[idx], &mut scratch)
                } else if owned_parts.len() == 2 {
                    extract_candidate_into(&owned_parts[1], &mut scratch)
                } else {
                    let mut matched = ExtractedCand::Borrowed("");
                    for p in &owned_parts {
                        let kind = extract_candidate_into(p, &mut scratch);
                        let c = match kind {
                            ExtractedCand::Borrowed(s) => s,
                            ExtractedCand::Scratch => scratch.as_str(),
                        };
                        if is_valid_domain(c) {
                            matched = kind;
                            break;
                        }
                    }
                    matched
                }
            }
        } else {
            first_data_line = false;
            extract_candidate_into(line_no_bom, &mut scratch)
        };
        let cand: &str = match cand_kind {
            ExtractedCand::Borrowed(s) => s,
            ExtractedCand::Scratch => scratch.as_str(),
        };

        if cand.is_empty() {
            continue;
        }
        if cand.contains('.') {
            plausible_rows += 1;
        }
        let need_valid = extract_writer.is_some() || needed.is_none();
        let valid = if need_valid { is_valid_domain(cand) } else { false };
        if let Some(w) = extract_writer.as_deref_mut() {
            if valid {
                w.add(cand);
            }
        }
        if let Some(need) = needed {
            if need.contains(cand) && !found.contains(cand) {
                found.insert(cand.to_string());
            }
        } else if valid && !found.contains(cand) {
            found.insert(cand.to_string());
        }
    }

    (found, plausible_rows)
}

/// Load a top-domains list (`.txt`, `.csv`, `.gz`, or `.zip`) from a local file or URL.
pub fn load_top_domains(
    source: &str,
    base_dir: &Path,
    timeout_secs: u64,
    cache_dir: Option<&Path>,
    cache_max_age_hours: f64,
    needed: Option<&HashSet<String>>,
    confine: bool,
) -> Result<(HashSet<String>, PathBuf)> {
    let offline_dir = match cache_dir {
        Some(d) => d.to_path_buf(),
        None => resolve_confined_path(base_dir, &[OFFLINE_CHECK_DIR_NAME], "offlinecheck")?,
    };
    let trimmed = source.trim();
    let resolved_source = if trimmed.eq_ignore_ascii_case("cisco")
        || trimmed.eq_ignore_ascii_case("auto")
    {
        CISCO_TOP_1M_URL.to_string()
    } else {
        trimmed.to_string()
    };

    let mut downloaded_cache: Option<PathBuf> = None;
    let local_path = if resolved_source.starts_with("http://")
        || resolved_source.starts_with("https://")
    {
        fs::create_dir_all(&offline_dir)?;
        let download_dir = offline_dir.join(TOP_DOMAINS_DOWNLOAD_SUBDIR);
        fs::create_dir_all(&download_dir)?;
        let parsed = Url::parse(&resolved_source)?;
        let url_name = parsed
            .path_segments()
            .and_then(|mut s| s.next_back())
            .filter(|s| !s.is_empty())
            .unwrap_or("top-1m.csv.zip");
        let host_prefix = sanitize_cache_filename(parsed.host_str().unwrap_or("remote"));
        let safe_url_name = sanitize_cache_filename(url_name);
        let cache_name = format!("{host_prefix}_{safe_url_name}");
        let cache_path = resolve_confined_path(&download_dir, &[&cache_name], "top_domains_file")?;
        let dl = download_top_domains_cached(
            &resolved_source,
            &cache_path,
            timeout_secs,
            cache_max_age_hours,
            3,
        )?;
        downloaded_cache = Some(dl.clone());
        dl
    } else {
        let mut lp = PathBuf::from(&resolved_source);
        if !lp.is_absolute() {
            let cand = base_dir.join(&lp);
            if cand.is_file() {
                lp = cand;
            } else {
                let off_cand = offline_dir.join(&lp);
                if off_cand.is_file() {
                    lp = off_cand;
                } else {
                    lp = cand;
                }
            }
        }
        if !lp.is_file() {
            return Err(CombinerError::FileNotFound(lp));
        }
        if confine {
            let base_res = fs::canonicalize(base_dir)?;
            let lp_res = fs::canonicalize(&lp)?;
            if !lp_res.starts_with(&base_res) {
                return Err(CombinerError::PathEscape {
                    label: "top_domains_file".into(),
                    path: lp.display().to_string(),
                });
            }
        }
        lp
    };

    let resolved_path = fs::canonicalize(&local_path).unwrap_or_else(|_| local_path.clone());
    let mut extracted_path: Option<PathBuf> = None;
    let mut extract_writer: Option<TopExtractedWriter> = None;

    if let Some(need) = needed {
        if let Ok(hdr) = top_extracted_header(&local_path) {
            let ep = top_extracted_path(&offline_dir, &local_path);
            if let Some(cached) = read_top_extracted(&ep, &hdr, need) {
                return Ok((cached, resolved_path));
            }
            extracted_path = Some(ep.clone());
            extract_writer = TopExtractedWriter::new(ep, &hdr).ok();
        }
    }

    let read_res = (|| -> Result<(HashSet<String>, usize)> {
        let mut magic = [0u8; 4];
        {
            let mut probe = File::open(&local_path)?;
            let _ = probe.read(&mut magic)?;
        }
        let ext = local_path
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| format!(".{}", e.to_ascii_lowercase()))
            .unwrap_or_default();
        let is_zip = ext == ".zip" || magic == *b"PK\x03\x04";
        let is_gz = ext == ".gz" || magic[..2] == [0x1f, 0x8b];

        if is_zip {
            let file = File::open(&local_path)?;
            let mut archive = ZipArchive::new(BufReader::with_capacity(256 * 1024, file))?;
            let mut best_idx: Option<(usize, bool, u64)> = None;
            for i in 0..archive.len() {
                let entry = archive.by_index(i)?;
                let name = entry.name();
                if entry.is_dir() || name.ends_with('/') || name.contains("__MACOSX/") {
                    continue;
                }
                let fname = Path::new(name)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("");
                if fname.starts_with('.') {
                    continue;
                }
                let is_text = Path::new(name)
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "csv" | "txt"));
                let sz = entry.size();
                match best_idx {
                    None => best_idx = Some((i, is_text, sz)),
                    Some((_, best_text, best_sz)) => {
                        if (is_text && !best_text) || (is_text == best_text && sz > best_sz) {
                            best_idx = Some((i, is_text, sz));
                        }
                    }
                }
            }
            let (idx, _, _) = best_idx.ok_or_else(|| {
                CombinerError::Runtime(format!(
                    "Top domains zip archive is empty: {}",
                    local_path.display()
                ))
            })?;
            let member = archive.by_index(idx)?;
            if member.size() > MAX_DECOMPRESSED_BYTES as u64 {
                return Err(CombinerError::SizeLimitExceeded {
                    limit: MAX_DECOMPRESSED_BYTES,
                });
            }
            let bounded = member.take(MAX_DECOMPRESSED_BYTES as u64 + 1);
            let reader = BufReader::with_capacity(256 * 1024, bounded);
            return Ok(parse_top_stream(reader, needed, extract_writer.as_mut()));
        }

        if is_gz {
            let file = File::open(&local_path)?;
            let bounded = GzDecoder::new(file).take(MAX_DECOMPRESSED_BYTES as u64 + 1);
            let reader = BufReader::with_capacity(256 * 1024, bounded);
            return Ok(parse_top_stream(reader, needed, extract_writer.as_mut()));
        }

        let file = File::open(&local_path)?;
        let reader = BufReader::with_capacity(256 * 1024, file);
        Ok(parse_top_stream(reader, needed, extract_writer.as_mut()))
    })();

    match read_res {
        Ok((parsed, plausible_rows)) => {
            if downloaded_cache.is_some() && plausible_rows == 0 {
                if let Some(w) = extract_writer.as_mut() {
                    w.abort();
                }
                if let Some(dl) = downloaded_cache {
                    let _ = fs::remove_file(dl);
                }
                return Err(CombinerError::Runtime(format!(
                    "Top domains download contained no domain rows: {}",
                    local_path.display()
                )));
            }
            if let Some(w) = extract_writer.as_mut() {
                w.commit();
            }
            Ok((parsed, resolved_path))
        }
        Err(err) => {
            if let Some(w) = extract_writer.as_mut() {
                w.abort();
            }
            if let Some(ep) = extracted_path {
                let _ = fs::remove_file(ep);
            }
            if let Some(dl) = downloaded_cache {
                let _ = fs::remove_file(dl);
            }
            Err(err)
        }
    }
}

/// Split `domains` into `(matched_in_top_list, remaining_for_dns_check)`.
pub fn partition_known_alive_domains(
    domains: &[String],
    top_domains: &HashSet<String>,
) -> (Vec<String>, Vec<String>) {
    if top_domains.is_empty() || domains.is_empty() {
        return (Vec::new(), domains.to_vec());
    }
    let mut known_alive = Vec::new();
    let mut needs_dns = Vec::new();

    for domain in domains {
        if top_domains.contains(domain) {
            known_alive.push(domain.clone());
            continue;
        }
        let mut matched = false;
        if let Some(last_dot) = domain.rfind('.') {
            let mut search_from = 0usize;
            while let Some(rel) = domain[search_from..].find('.') {
                let dot = search_from + rel;
                if dot >= last_dot {
                    break;
                }
                if top_domains.contains(&domain[dot + 1..]) {
                    matched = true;
                    break;
                }
                search_from = dot + 1;
            }
        }
        if matched {
            known_alive.push(domain.clone());
        } else {
            needs_dns.push(domain.clone());
        }
    }
    (known_alive, needs_dns)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn needed_names_includes_non_tld_ancestors() {
        let needed = build_needed_names(["sub.a.example.com", "solo.org"]);
        assert!(needed.contains("sub.a.example.com"));
        assert!(needed.contains("a.example.com"));
        assert!(needed.contains("example.com"));
        assert!(!needed.contains("com"));
        assert!(needed.contains("solo.org"));
        assert!(!needed.contains("org"));
    }

    #[test]
    fn partition_matches_ancestor() {
        let top: HashSet<String> = ["example.com".into()].into_iter().collect();
        let (alive, rest) = partition_known_alive_domains(
            &["cdn.example.com".into(), "unknown.invalid".into()],
            &top,
        );
        assert_eq!(alive, vec!["cdn.example.com"]);
        assert_eq!(rest, vec!["unknown.invalid"]);
    }

    #[test]
    fn unified_combined_cache_merges_multiple_sources() {
        let dir = TempDir::new().unwrap();
        let f1 = dir.path().join("list1.csv");
        let f2 = dir.path().join("list2.txt");
        fs::write(&f1, "1,example.com\n2,shared.org\n").unwrap();
        fs::write(&f2, "shared.org\nanother.net\n").unwrap();

        let needed = build_needed_names(["sub.example.com", "shared.org", "another.net"]);
        let (s1, p1) = load_top_domains(
            f1.to_str().unwrap(),
            dir.path(),
            10,
            Some(dir.path()),
            24.0,
            Some(&needed),
            true,
        )
        .unwrap();
        let (s2, p2) = load_top_domains(
            f2.to_str().unwrap(),
            dir.path(),
            10,
            Some(dir.path()),
            24.0,
            Some(&needed),
            true,
        )
        .unwrap();
        assert!(s1.contains("example.com"));
        assert!(s2.contains("another.net"));

        let (combined_path, combined_hdr) =
            combined_top_extracted_spec(dir.path(), &[p1.clone(), p2.clone()]).unwrap();
        assert!(build_combined_top_extracted(
            dir.path(),
            &[p1, p2],
            &combined_path,
            &combined_hdr
        ));
        let merged = read_top_extracted(&combined_path, &combined_hdr, &needed).unwrap();
        assert!(merged.contains("example.com"));
        assert!(merged.contains("shared.org"));
        assert!(merged.contains("another.net"));
    }
}
