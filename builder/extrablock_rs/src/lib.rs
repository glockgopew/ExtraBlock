pub mod config;
pub mod dns;
pub mod dns_cache;
pub mod error;
pub mod fetch;
pub mod output;
pub mod parser;
pub mod private_links;
pub mod top_domains;
pub mod ui;

use crate::config::{
    as_bool, as_f64, as_usize, load_accepted_options, load_config, normalize_lite_entries,
    normalize_plus_entries, resolve_confined_path, DnsMode, LiteEntry,
    OutputFormat, SourceEntry, BLOCKLISTS_CACHE_DIR_NAME, DEFAULT_BLOCKLIST_CACHE_MAX_AGE_HOURS,
    DEFAULT_BLOCKLIST_STALE_MAX_AGE_DAYS, DEFAULT_DNS_CACHE_FILE, DEFAULT_DNS_CACHE_TTL_DAYS,
    DEFAULT_DNS_CONCURRENCY, DEFAULT_DNS_DEAD_CACHE_TTL_DAYS, DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS,
    DEFAULT_DNS_MAX_DOMAINS_PER_SEC,
};
use crate::dns::{
    confirm_dead_domains, filter_dead_domains, DnsFilterOptions, DEFAULT_DNS_SERVERS,
};
use crate::dns_cache::DnsCache;
use crate::error::{CombinerError, Result};
use crate::fetch::{fetch_source_text, FetchOptions};
use crate::output::{
    write_blocklist_file, write_bundle_zip, write_extrablock_formats, ExtraBlockHeaderMeta,
};
use crate::parser::{
    apply_exceptions, apply_path_exceptions, collapse_redundant_subdomains,
    parse_lines_single_pass_with_flags, ParsedSource, DEFAULT_ACCEPTED_OPTIONS,
};
use crate::top_domains::{
    build_combined_top_extracted, build_needed_names, cleanup_top_extracted,
    combined_top_extracted_spec, load_top_domains, partition_known_alive_domains,
    read_top_extracted, OFFLINE_CHECK_DIR_NAME, OFFLINE_CHECK_EXTENSIONS,
};
use crate::ui::{
    format_commas, print_banner, print_summary, render_download_progress, CliStyle, SummaryStats,
};
use chrono::Utc;
use indexmap::IndexSet;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

/// Runtime options overriding `config.json` settings.
#[derive(Debug, Clone, Default)]
pub struct CombineOptions {
    pub no_dns: bool,
    pub dns_mode: Option<DnsMode>,
    pub output_format: Option<OutputFormat>,
    pub strict: bool,
    pub log_level: Option<String>,
    pub top_domains_file: Option<String>,
}

fn string_list_from_config(config: &serde_json::Map<String, Value>, key: &str) -> Vec<String> {
    config
        .get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// Confirm candidate dead domains against multiple independent DNS resolvers and update `DnsCache`.
#[allow(clippy::too_many_arguments)]
fn recheck_dead_and_cache(
    candidates: &[String],
    dns_cache: &DnsCache,
    dns_servers: &[String],
    timeout_secs: f64,
    required_resolvers: usize,
    concurrency: usize,
    drop_nodata: bool,
    prior_nx_groups: Option<&HashMap<String, HashSet<String>>>,
    style: &CliStyle,
) -> (Vec<String>, Vec<String>) {
    if candidates.is_empty() {
        return (Vec::new(), Vec::new());
    }
    let (cached_dead, to_recheck) = dns_cache.split_dead(candidates);
    if to_recheck.is_empty() {
        return (Vec::new(), cached_dead);
    }
    match confirm_dead_domains(
        &to_recheck,
        dns_servers,
        timeout_secs,
        required_resolvers,
        concurrency,
        drop_nodata,
        prior_nx_groups,
    ) {
        Ok(res) => {
            if let Some(reason) = &res.skipped_reason {
                println!(
                    "  {} Dead-domain re-check skipped ({reason}).",
                    style.yellow("[WARN]")
                );
                let mut rescued = res.inconclusive;
                rescued.extend(res.alive);
                return (rescued, cached_dead);
            }
            if !res.alive.is_empty() {
                dns_cache.mark_alive(res.alive.iter().cloned());
            }
            if !res.confirmed_dead.is_empty() {
                dns_cache.mark_dead(res.confirmed_dead.iter().cloned());
            }
            let mut rescued = res.alive;
            rescued.extend(res.inconclusive);
            let mut all_dead = cached_dead;
            all_dead.extend(res.confirmed_dead);
            (rescued, all_dead)
        }
        Err(err) => {
            println!(
                "  {} Dead-domain re-check failed ({err}); keeping candidates.",
                style.yellow("[WARN]")
            );
            (to_recheck, cached_dead)
        }
    }
}

/// Load and merge all configured top-domains sources using the unified combined cache when available.
fn resolve_top_domains(
    sources: &[String],
    app_dir: &Path,
    offline_dir: &Path,
    timeout_secs: u64,
    max_age_hours: f64,
    needed: &HashSet<String>,
    style: &CliStyle,
) -> HashSet<String> {
    if sources.is_empty() || needed.is_empty() {
        return HashSet::new();
    }

    let mut pre_resolved: Vec<PathBuf> = Vec::new();
    for src in sources {
        let trimmed = src.trim();
        if !trimmed.starts_with("http://")
            && !trimmed.starts_with("https://")
            && !trimmed.eq_ignore_ascii_case("cisco")
            && !trimmed.eq_ignore_ascii_case("auto")
        {
            let p = PathBuf::from(trimmed);
            let cand = if p.is_absolute() {
                p
            } else {
                let b = app_dir.join(&p);
                if b.is_file() {
                    b
                } else {
                    offline_dir.join(&p)
                }
            };
            if cand.is_file() {
                pre_resolved.push(cand);
            }
        }
    }

    if pre_resolved.len() == sources.len() && pre_resolved.len() >= 2 {
        if let Some((combined_path, combined_hdr)) =
            combined_top_extracted_spec(offline_dir, &pre_resolved)
        {
            if let Some(hit) = read_top_extracted(&combined_path, &combined_hdr, needed) {
                println!(
                    "  {} Loaded {} matching domain(s) from unified top-list cache.",
                    style.green("[OK]"),
                    format_commas(hit.len())
                );
                return hit;
            } else if combined_path.is_file() {
                let _ = fs::remove_file(&combined_path);
            }
        }
    }

    let mut merged = HashSet::new();
    let mut resolved_paths: Vec<PathBuf> = Vec::new();

    for src in sources {
        match load_top_domains(
            src,
            app_dir,
            timeout_secs,
            Some(offline_dir),
            max_age_hours,
            Some(needed),
            true,
        ) {
            Ok((found, resolved_path)) => {
                merged.extend(found);
                resolved_paths.push(resolved_path);
            }
            Err(err) => {
                println!(
                    "  {} Could not load top-domains source '{}': {}",
                    style.yellow("[WARN]"),
                    src,
                    err
                );
            }
        }
    }

    if resolved_paths.len() >= 2 {
        if let Some((combined_path, combined_hdr)) =
            combined_top_extracted_spec(offline_dir, &resolved_paths)
        {
            if !combined_path.is_file() {
                let _ = build_combined_top_extracted(
                    offline_dir,
                    &resolved_paths,
                    &combined_path,
                    &combined_hdr,
                );
            }
        }
    }

    merged
}

/// Fetch and parse a batch of URLs concurrently, caching parsed results by URL.
#[allow(clippy::too_many_arguments)]
fn fetch_and_parse_batch(
    urls: &[(&str, &str)],
    app_dir: &Path,
    fetch_opts: &FetchOptions<'_>,
    max_workers: usize,
    accepted_options: &HashSet<String>,
    strict_domain_only: bool,
    strip_www: bool,
    collect_regex: bool,
    collect_exc: bool,
    collect_path_rules: bool,
    parsed_cache: &mut HashMap<String, ParsedSource>,
    style: &CliStyle,
    label: &str,
    interrupt_flag: Option<&Arc<AtomicBool>>,
) -> Result<(usize, usize, usize, Vec<String>)> {
    let mut to_fetch: Vec<(String, String)> = Vec::new();
    let mut seen_urls: HashSet<String> = HashSet::new();
    for (name, url) in urls {
        if !parsed_cache.contains_key(*url) && seen_urls.insert((*url).to_string()) {
            to_fetch.push(((*name).to_string(), (*url).to_string()));
        }
    }

    let total_fetch = to_fetch.len();
    let mut failed = 0usize;
    let mut ok_fetched = 0usize;
    let mut total_bytes = 0usize;
    let mut failed_names = Vec::new();
    let batch_start = Instant::now();

    if total_fetch > 0 {
        println!("  {} ({total_fetch} source(s))...", style.cyan(label));
        let workers = total_fetch.min(max_workers.max(1));
        let chunk_size = total_fetch.div_ceil(workers);
        let acc = Arc::new(accepted_options.clone());
        let dir = app_dir.to_path_buf();
        let cache_dir = fetch_opts.cache_dir.map(|p| p.to_path_buf());
        let timeout_secs = fetch_opts.timeout_secs;
        let retries = fetch_opts.retries;
        let cache_max_age_hours = fetch_opts.cache_max_age_hours;
        let stale_max_age_hours = fetch_opts.stale_max_age_hours;

        let handles: Vec<_> = to_fetch
            .chunks(chunk_size)
            .map(|chunk| {
                let items = chunk.to_vec();
                let acc_c = Arc::clone(&acc);
                let dir_c = dir.clone();
                let cdir_c = cache_dir.clone();
                thread::spawn(move || {
                    items
                        .into_iter()
                        .map(|(name, url)| {
                            let opts = FetchOptions {
                                timeout_secs,
                                retries,
                                cache_dir: cdir_c.as_deref(),
                                cache_max_age_hours,
                                cache_name: Some(&name),
                                stale_max_age_hours,
                            };
                            match fetch_source_text(&url, &dir_c, &opts) {
                                Ok((text, bytes)) => {
                                    let parsed = parse_lines_single_pass_with_flags(
                                        text.lines(),
                                        strict_domain_only,
                                        strip_www,
                                        &acc_c,
                                        collect_regex,
                                        collect_exc,
                                        collect_path_rules,
                                    );
                                    (name, url, Ok((parsed, bytes)))
                                }
                                Err(err) => (name, url, Err(err)),
                            }
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();

        let mut done = 0usize;
        for h in handles {
            if interrupt_flag.is_some_and(|f| f.load(Ordering::Relaxed)) {
                return Err(CombinerError::Interrupted);
            }
            let batch_res = h
                .join()
                .map_err(|_| CombinerError::Runtime("Worker thread panicked".into()))?;
            for (name, url, res) in batch_res {
                done += 1;
                match res {
                    Ok((parsed, bytes)) => {
                        ok_fetched += 1;
                        total_bytes += bytes;
                        parsed_cache.insert(url, parsed);
                    }
                    Err(err) => {
                        failed += 1;
                        failed_names.push(name.clone());
                        eprintln!(
                            "\n  {} Failed to fetch {} ({}): {}",
                            style.red("[ERR]"),
                            name,
                            url,
                            err
                        );
                    }
                }
                render_download_progress(
                    style,
                    done,
                    total_fetch,
                    ok_fetched,
                    failed,
                    batch_start.elapsed().as_secs_f64(),
                    &name,
                );
            }
        }
    }

    let ok_count = urls
        .iter()
        .filter(|(_, u)| parsed_cache.contains_key(*u))
        .count();
    Ok((ok_count, failed, total_bytes, failed_names))
}

/// Run the full ExtraBlock pipeline (Plus, Lite, TIF, DNS/offline filtering, and output writing).
pub fn combine_blocklists(
    config_path: &Path,
    opts: &CombineOptions,
    interrupt_flag: Option<Arc<AtomicBool>>,
) -> Result<()> {
    let run_start = Instant::now();
    let style = CliStyle::detect();
    let app_dir = config_path
        .canonicalize()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()))
        .unwrap_or_else(|| PathBuf::from("."));
    let config = load_config(config_path)?;

    let accepted_options = load_accepted_options(&config, DEFAULT_ACCEPTED_OPTIONS)?;
    let plus_entries: Vec<SourceEntry> = normalize_plus_entries(
        config
            .get("blocklists")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
    )?;
    let lite_entries: Vec<LiteEntry> = normalize_lite_entries(
        config
            .get("lite_blocklists")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
    )?;
    let tif_entries: Vec<SourceEntry> = normalize_plus_entries(
        config
            .get("tif_blocklists")
            .and_then(Value::as_array)
            .map(Vec::as_slice)
            .unwrap_or(&[]),
    )?;

    let check_dns = if opts.no_dns {
        false
    } else if let Some(v) = config.get("check_dns") {
        as_bool(v, "check_dns")?
    } else {
        true
    };

    let dns_mode = if let Some(m) = opts.dns_mode {
        m
    } else if let Some(v) = config.get("dns_mode").and_then(Value::as_str) {
        DnsMode::parse(v)?
    } else {
        DnsMode::Auto
    };

    let output_format = if let Some(f) = opts.output_format {
        f
    } else if let Some(v) = config.get("output_format").and_then(Value::as_str) {
        OutputFormat::parse(v)?
    } else {
        OutputFormat::Domains
    };

    let include_header = match config.get("include_header") {
        Some(v) => as_bool(v, "include_header")?,
        None => true,
    };
    let collapse_subdomains = match config.get("collapse_subdomains") {
        Some(v) => as_bool(v, "collapse_subdomains")?,
        None => true,
    };
    let drop_nodata = match config.get("drop_nodata") {
        Some(v) => as_bool(v, "drop_nodata")?,
        None => false,
    };
    let strict_domain_only = match config.get("strict_domain_only") {
        Some(v) => as_bool(v, "strict_domain_only")?,
        None => false,
    };
    let strip_www = match config.get("strip_www") {
        Some(v) => as_bool(v, "strip_www")?,
        None => false,
    };

    let dns_concurrency = match config.get("dns_concurrency") {
        Some(v) => as_usize(v, "dns_concurrency", 1, Some(1024))?,
        None => DEFAULT_DNS_CONCURRENCY,
    };
    let dns_timeout_secs = match config.get("dns_timeout_seconds") {
        Some(v) => as_f64(v, "dns_timeout_seconds", 0.2)?,
        None => 2.0,
    };
    let dns_retries = match config.get("dns_retries") {
        Some(v) => as_usize(v, "dns_retries", 0, Some(10))?,
        None => 1,
    };
    let dns_failover_threshold = match config.get("dns_failover_threshold") {
        Some(v) => as_usize(v, "dns_failover_threshold", 0, Some(16))?,
        None => 2,
    };
    let dns_max_dps = match config.get("dns_max_domains_per_sec") {
        Some(v) => as_f64(v, "dns_max_domains_per_sec", 0.0)?,
        None => DEFAULT_DNS_MAX_DOMAINS_PER_SEC,
    };
    let dns_cache_ttl_days = match config.get("dns_cache_ttl_days") {
        Some(v) => as_f64(v, "dns_cache_ttl_days", 0.0)?,
        None => DEFAULT_DNS_CACHE_TTL_DAYS,
    };
    let dns_dead_cache_ttl_days = match config.get("dns_dead_cache_ttl_days") {
        Some(v) => as_f64(v, "dns_dead_cache_ttl_days", 0.0)?,
        None => DEFAULT_DNS_DEAD_CACHE_TTL_DAYS,
    };
    let dns_dead_confirm_resolvers = if let Some(v) = config.get("dns_dead_confirm_resolvers") {
        as_usize(v, "dns_dead_confirm_resolvers", 1, Some(16))?
    } else if let Some(v) = config.get("dns_confirm_dead_count") {
        as_usize(v, "dns_confirm_dead_count", 1, Some(16))?
    } else {
        DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS
    };

    let timeout_seconds = match config.get("timeout_seconds") {
        Some(v) => as_usize(v, "timeout_seconds", 1, Some(600))? as u64,
        None => 120,
    };
    let download_retries = match config.get("download_retries") {
        Some(v) => as_usize(v, "download_retries", 1, Some(20))?,
        None => 3,
    };
    let download_workers = match config.get("download_workers") {
        Some(v) => as_usize(v, "download_workers", 1, Some(64))?,
        None => 8,
    };

    let cache_max_age_hours = match config.get("blocklist_cache_max_age_hours") {
        Some(v) => as_f64(v, "blocklist_cache_max_age_hours", 0.0)?,
        None => DEFAULT_BLOCKLIST_CACHE_MAX_AGE_HOURS,
    };
    let stale_max_age_days = match config.get("blocklist_stale_max_age_days") {
        Some(v) => as_f64(v, "blocklist_stale_max_age_days", 0.0)?,
        None => DEFAULT_BLOCKLIST_STALE_MAX_AGE_DAYS,
    };

    let mut dns_servers = string_list_from_config(&config, "dns_servers");
    if dns_servers.is_empty() {
        dns_servers = string_list_from_config(&config, "dns_resolvers");
    }
    if dns_servers.is_empty() {
        dns_servers = DEFAULT_DNS_SERVERS.iter().map(|s| s.to_string()).collect();
    }
    let plus_allowlist_urls = string_list_from_config(&config, "plus_allowlists");
    let lite_allowlist_urls = string_list_from_config(&config, "lite_allowlists");
    let plus_denylist_urls = string_list_from_config(&config, "plus_denylists");
    let lite_denylist_urls = string_list_from_config(&config, "lite_denylists");

    let mut top_sources = string_list_from_config(&config, "top_domains_files");
    if let Some(single) = config
        .get("top_domains_file")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if !top_sources.iter().any(|s| s == single) {
            top_sources.push(single.to_string());
        }
    }
    if let Some(cli_top) = opts.top_domains_file.as_deref() {
        let t = cli_top.trim();
        if !t.is_empty() {
            top_sources = vec![t.to_string()];
        }
    }

    let offline_dir = resolve_confined_path(&app_dir, &[OFFLINE_CHECK_DIR_NAME], "offlinecheck")?;
    if check_dns && opts.top_domains_file.is_none() && offline_dir.is_dir() {
        if let Ok(entries) = fs::read_dir(&offline_dir) {
            let mut local_files: Vec<String> = entries
                .flatten()
                .filter_map(|e| {
                    let p = e.path();
                    if !p.is_file() {
                        return None;
                    }
                    let ext = p
                        .extension()
                        .and_then(|x| x.to_str())
                        .map(|x| format!(".{}", x.to_ascii_lowercase()))
                        .unwrap_or_default();
                    if OFFLINE_CHECK_EXTENSIONS.contains(&ext.as_str()) {
                        p.file_name().map(|n| n.to_string_lossy().to_string())
                    } else {
                        None
                    }
                })
                .collect();
            local_files.sort();
            for lf in local_files {
                let lf_path = offline_dir.join(&lf);
                let lf_canon = fs::canonicalize(&lf_path).unwrap_or(lf_path);
                let already = top_sources.iter().any(|s| {
                    if s == &lf {
                        return true;
                    }
                    let cand = if Path::new(s).is_absolute() {
                        PathBuf::from(s)
                    } else {
                        let b = app_dir.join(s);
                        if b.is_file() { b } else { offline_dir.join(s) }
                    };
                    fs::canonicalize(&cand).ok().as_ref() == Some(&lf_canon)
                });
                if !already {
                    top_sources.push(lf);
                }
            }
        }
    }

    let output_dir_str = config
        .get("output_dir")
        .and_then(Value::as_str)
        .unwrap_or("output");
    let output_dir = resolve_confined_path(&app_dir, &[output_dir_str], "output_dir")?;
    let blocklists_cache_dir =
        resolve_confined_path(&app_dir, &[BLOCKLISTS_CACHE_DIR_NAME], "blocklists")?;

    let dns_cache_rel = config
        .get("dns_cache_file")
        .and_then(Value::as_str)
        .unwrap_or(DEFAULT_DNS_CACHE_FILE);
    let dns_cache_path = resolve_confined_path(&app_dir, &[dns_cache_rel], "dns_cache_file")?;
    let dns_cache = DnsCache::new(
        if check_dns { Some(dns_cache_path) } else { None },
        dns_cache_ttl_days,
        30.0,
        dns_dead_cache_ttl_days,
    );

    print_banner(
        &style,
        plus_entries.len(),
        output_format.as_str(),
        check_dns,
        dns_servers.first().map(String::as_str).unwrap_or("1.1.1.1"),
        dns_mode.as_str(),
        dns_servers.len(),
    );

    let fetch_opts = FetchOptions {
        timeout_secs: timeout_seconds,
        retries: download_retries,
        cache_dir: Some(&blocklists_cache_dir),
        cache_max_age_hours,
        cache_name: None,
        stale_max_age_hours: stale_max_age_days * 24.0,
    };

    // Shared parsed cache across Plus, Lite, and TIF (Conformance Optimization #2).
    let mut parsed_cache_by_url: HashMap<String, ParsedSource> = HashMap::new();

    let plus_refs: Vec<(&str, &str)> = plus_entries
        .iter()
        .map(|e| (e.name.as_str(), e.url.as_str()))
        .collect();
    let (plus_ok, plus_failed, plus_bytes, failed_source_names) = fetch_and_parse_batch(
        &plus_refs,
        &app_dir,
        &fetch_opts,
        download_workers,
        &accepted_options,
        strict_domain_only,
        strip_www,
        true,
        true,
        !strict_domain_only,
        &mut parsed_cache_by_url,
        &style,
        "Downloading Plus",
        interrupt_flag.as_ref(),
    )?;

    if opts.strict && plus_failed > 0 {
        return Err(CombinerError::Runtime(format!(
            "Strict mode: {plus_failed} Plus source(s) failed to fetch."
        )));
    }
    if plus_ok == 0 && !plus_entries.is_empty() {
        return Err(CombinerError::Runtime(
            "All Plus blocklist sources failed to fetch.".into(),
        ));
    }

    let mut plus_raw_total = 0usize;
    let mut plus_lines_parsed = 0usize;
    let mut plus_unique: IndexSet<String> = IndexSet::new();
    let mut plus_skip_dns: HashSet<String> = HashSet::new();
    let mut plus_exceptions: HashSet<String> = HashSet::new();
    let mut plus_path_rules: IndexSet<String> = IndexSet::new();
    let mut plus_regex: IndexSet<String> = IndexSet::new();

    for entry in &plus_entries {
        if let Some(parsed) = parsed_cache_by_url.get(&entry.url) {
            plus_raw_total += parsed.raw_hits;
            plus_lines_parsed += parsed.line_count;
            for d in &parsed.domains {
                plus_unique.insert(d.clone());
                if entry.skip_dns_check {
                    plus_skip_dns.insert(d.clone());
                }
            }
            plus_exceptions.extend(parsed.exceptions.iter().cloned());
            for p in &parsed.path_rules {
                plus_path_rules.insert(p.clone());
            }
            for r in &parsed.regexes {
                plus_regex.insert(r.clone());
            }
        }
    }

    if !plus_allowlist_urls.is_empty() {
        let allow_refs: Vec<(&str, &str)> = plus_allowlist_urls
            .iter()
            .map(|u| (u.as_str(), u.as_str()))
            .collect();
        let _ = fetch_and_parse_batch(
            &allow_refs,
            &app_dir,
            &fetch_opts,
            download_workers,
            &accepted_options,
            strict_domain_only,
            strip_www,
            false,
            true,
            false,
            &mut parsed_cache_by_url,
            &style,
            "Downloading Plus Allowlists",
            interrupt_flag.as_ref(),
        )?;
        for u in &plus_allowlist_urls {
            if let Some(parsed) = parsed_cache_by_url.get(u) {
                plus_exceptions.extend(parsed.exceptions.iter().cloned());
                plus_exceptions.extend(parsed.domains.iter().cloned());
            }
        }
    }

    let mut plus_deny: IndexSet<String> = IndexSet::new();
    if !plus_denylist_urls.is_empty() {
        let deny_refs: Vec<(&str, &str)> = plus_denylist_urls
            .iter()
            .map(|u| (u.as_str(), u.as_str()))
            .collect();
        let _ = fetch_and_parse_batch(
            &deny_refs,
            &app_dir,
            &fetch_opts,
            download_workers,
            &accepted_options,
            strict_domain_only,
            strip_www,
            false,
            false,
            false,
            &mut parsed_cache_by_url,
            &style,
            "Downloading Plus Denylists",
            interrupt_flag.as_ref(),
        )?;
        for u in &plus_denylist_urls {
            if let Some(parsed) = parsed_cache_by_url.get(u) {
                plus_deny.extend(parsed.domains.iter().cloned());
            }
        }
    }

    // Drop Plus-only ParsedSources from RAM before DNS and output stages.
    {
        let mut keep_urls: HashSet<&str> = HashSet::new();
        for e in &lite_entries {
            keep_urls.insert(e.url.as_str());
        }
        for u in &lite_allowlist_urls {
            keep_urls.insert(u.as_str());
        }
        for u in &lite_denylist_urls {
            keep_urls.insert(u.as_str());
        }
        for e in &tif_entries {
            keep_urls.insert(e.url.as_str());
        }
        parsed_cache_by_url.retain(|k, _| keep_urls.contains(k.as_str()));
    }

    let plus_unique_len = plus_unique.len();
    let (plus_after_exc, plus_allow_removed) =
        apply_exceptions(plus_unique.into_iter().collect(), &plus_exceptions);
    let (plus_deduped, plus_collapsed_count) = if collapse_subdomains {
        collapse_redundant_subdomains(plus_after_exc)
    } else {
        (plus_after_exc, 0)
    };

    let mut plus_skip_list = Vec::new();
    let mut plus_check_list = Vec::new();
    for d in plus_deduped {
        if plus_skip_dns.contains(&d) {
            plus_skip_list.push(d);
        } else {
            plus_check_list.push(d);
        }
    }

    let mut total_dns_dropped = 0usize;
    let mut confirmed_dead_all: HashSet<String> = HashSet::new();
    let mut top_hits_count = 0usize;

    let plus_final: Vec<String> = if check_dns && !plus_check_list.is_empty() {
        let (cache_alive, cache_dead, after_cache) = dns_cache.split_cached(&plus_check_list);
        for d in &cache_dead {
            confirmed_dead_all.insert(d.clone());
        }
        total_dns_dropped += cache_dead.len();

        let (top_alive, need_dns) = if !top_sources.is_empty() && !after_cache.is_empty() {
            let needed = build_needed_names(after_cache.iter().map(String::as_str));
            let top_set = resolve_top_domains(
                &top_sources,
                &app_dir,
                &offline_dir,
                120,
                24.0,
                &needed,
                &style,
            );
            let (ta, nd) = partition_known_alive_domains(&after_cache, &top_set);
            top_hits_count += ta.len();
            (ta, nd)
        } else {
            (Vec::new(), after_cache)
        };

        let dns_opts = DnsFilterOptions {
            concurrency: dns_concurrency,
            timeout_secs: dns_timeout_secs,
            dns_servers: dns_servers.clone(),
            retries: dns_retries,
            failover_threshold: dns_failover_threshold,
            max_domains_per_sec: dns_max_dps,
            drop_nodata,
            dns_mode,
            label: "DNS Check (Plus)".to_string(),
            quiet: false,
            collect_nx_groups: true,
        };
        let res = filter_dead_domains(
            &need_dns,
            &dns_opts,
            Some(&dns_cache),
            interrupt_flag.as_ref(),
        )?;

        let mut dead_candidates = res.dropped_domains;
        dead_candidates.extend(res.dropped_nodata_domains);
        let (rescued, confirmed_dead) = recheck_dead_and_cache(
            &dead_candidates,
            &dns_cache,
            &dns_servers,
            dns_timeout_secs,
            dns_dead_confirm_resolvers,
            dns_concurrency,
            drop_nodata,
            Some(&res.prior_nx_groups),
            &style,
        );
        for d in &confirmed_dead {
            confirmed_dead_all.insert(d.clone());
        }
        total_dns_dropped += confirmed_dead.len();

        let mut combined_alive = plus_skip_list;
        combined_alive.reserve(cache_alive.len() + top_alive.len() + res.alive.len() + rescued.len());
        combined_alive.extend(cache_alive);
        combined_alive.extend(top_alive);
        combined_alive.extend(res.alive);
        combined_alive.extend(rescued);
        combined_alive
    } else {
        let mut combined = plus_skip_list;
        combined.extend(plus_check_list);
        combined
    };

    let timestamp = Utc::now().format("%Y-%m-%d %H:%M:%S UTC").to_string();
    let mut plus_final = plus_final;
    if !plus_deny.is_empty() {
        for d in &plus_deny {
            plus_exceptions.remove(d);
        }
        let existing: HashSet<String> = plus_final.iter().cloned().collect();
        for d in &plus_deny {
            if !existing.contains(d) {
                plus_final.push(d.clone());
            }
        }
    }
    let plus_meta = ExtraBlockHeaderMeta {
        list_type: "Plus",
        include_header,
        timestamp: &timestamp,
        successful_sources: plus_ok,
        total_sources: plus_entries.len(),
        total_raw_domains: plus_raw_total,
        total_discarded: plus_raw_total.saturating_sub(plus_final.len()),
    };
    plus_final.sort_unstable();
    let mut path_vec = apply_path_exceptions(plus_path_rules.into_iter().collect(), &plus_exceptions);
    path_vec.sort_unstable();
    let regex_count = plus_regex.len();
    let mut extras_vec = path_vec;
    extras_vec.extend(plus_regex);
    let mut allow_vec: Vec<String> = plus_exceptions.into_iter().collect();
    allow_vec.sort_unstable();
    let written_plus = write_extrablock_formats(
        &output_dir,
        &plus_final,
        &plus_meta,
        if extras_vec.is_empty() {
            None
        } else {
            Some(&extras_vec)
        },
        if allow_vec.is_empty() {
            None
        } else {
            Some(&allow_vec)
        },
    )?;

    let mut all_written = written_plus.clone();
    let mut lite_output_paths: Vec<PathBuf> = Vec::new();
    let mut lite_final_count: Option<usize> = None;

    if !lite_entries.is_empty() {
        let lite_refs: Vec<(&str, &str)> = lite_entries
            .iter()
            .map(|e| (e.name.as_str(), e.url.as_str()))
            .collect();
        let (lite_ok, lite_failed, _, _) = fetch_and_parse_batch(
            &lite_refs,
            &app_dir,
            &fetch_opts,
            download_workers,
            &accepted_options,
            strict_domain_only,
            strip_www,
            true,
            true,
            !strict_domain_only,
            &mut parsed_cache_by_url,
            &style,
            "Downloading Lite",
            interrupt_flag.as_ref(),
        )?;
        if opts.strict && lite_failed > 0 {
            return Err(CombinerError::Runtime(format!(
                "Strict mode: {lite_failed} Lite source(s) failed to fetch."
            )));
        }
        if lite_ok == 0 && !lite_entries.is_empty() {
            return Err(CombinerError::Runtime(
                "All Lite blocklist sources failed to fetch.".into(),
            ));
        }

        let mut lite_raw = 0usize;
        let mut lite_unique: IndexSet<String> = IndexSet::new();
        let mut lite_exc: HashSet<String> = HashSet::new();
        let mut lite_path_rules: IndexSet<String> = IndexSet::new();
        let mut lite_regex: IndexSet<String> = IndexSet::new();

        for entry in &lite_entries {
            if let Some(parsed) = parsed_cache_by_url.get(&entry.url) {
                lite_raw += parsed.raw_hits;
                for d in &parsed.domains {
                    lite_unique.insert(d.clone());
                }
                lite_exc.extend(parsed.exceptions.iter().cloned());
                for p in &parsed.path_rules {
                    lite_path_rules.insert(p.clone());
                }
                for r in &parsed.regexes {
                    lite_regex.insert(r.clone());
                }
            }
        }

        if !lite_allowlist_urls.is_empty() {
            let allow_refs: Vec<(&str, &str)> = lite_allowlist_urls
                .iter()
                .map(|u| (u.as_str(), u.as_str()))
                .collect();
            let _ = fetch_and_parse_batch(
                &allow_refs,
                &app_dir,
                &fetch_opts,
                download_workers,
                &accepted_options,
                strict_domain_only,
                strip_www,
                false,
                true,
                false,
                &mut parsed_cache_by_url,
                &style,
                "Downloading Lite Allowlists",
                interrupt_flag.as_ref(),
            )?;
            for u in &lite_allowlist_urls {
                if let Some(parsed) = parsed_cache_by_url.get(u) {
                    lite_exc.extend(parsed.exceptions.iter().cloned());
                    lite_exc.extend(parsed.domains.iter().cloned());
                }
            }
        }
        let mut lite_deny: IndexSet<String> = IndexSet::new();
        if !lite_denylist_urls.is_empty() {
            let deny_refs: Vec<(&str, &str)> = lite_denylist_urls
                .iter()
                .map(|u| (u.as_str(), u.as_str()))
                .collect();
            let _ = fetch_and_parse_batch(
                &deny_refs,
                &app_dir,
                &fetch_opts,
                download_workers,
                &accepted_options,
                strict_domain_only,
                strip_www,
                false,
                false,
                false,
                &mut parsed_cache_by_url,
                &style,
                "Downloading Lite Denylists",
                interrupt_flag.as_ref(),
            )?;
            for u in &lite_denylist_urls {
                if let Some(parsed) = parsed_cache_by_url.get(u) {
                    lite_deny.extend(parsed.domains.iter().cloned());
                }
            }
        }
        let (lite_after_exc, _) = apply_exceptions(lite_unique.into_iter().collect(), &lite_exc);
        let (lite_deduped, _) = if collapse_subdomains {
            collapse_redundant_subdomains(lite_after_exc)
        } else {
            (lite_after_exc, 0)
        };

        let mut lite_final: Vec<String> = lite_deduped
            .into_iter()
            .filter(|d| !confirmed_dead_all.contains(d))
            .collect();
        if !lite_deny.is_empty() {
            for d in &lite_deny {
                lite_exc.remove(d);
            }
            let existing: HashSet<String> = lite_final.iter().cloned().collect();
            for d in &lite_deny {
                if !existing.contains(d) {
                    lite_final.push(d.clone());
                }
            }
        }
        lite_final.sort_unstable();
        lite_final_count = Some(lite_final.len());

        let lite_meta = ExtraBlockHeaderMeta {
            list_type: "Lite",
            include_header,
            timestamp: &timestamp,
            successful_sources: lite_ok,
            total_sources: lite_entries.len(),
            total_raw_domains: lite_raw,
            total_discarded: lite_raw.saturating_sub(lite_final.len()),
        };
        let mut lp = apply_path_exceptions(lite_path_rules.into_iter().collect(), &lite_exc);
        lp.sort_unstable();
        lp.extend(lite_regex);
        let mut la: Vec<String> = lite_exc.into_iter().collect();
        la.sort_unstable();
        let written_lite = write_extrablock_formats(
            &output_dir,
            &lite_final,
            &lite_meta,
            if lp.is_empty() { None } else { Some(&lp) },
            if la.is_empty() { None } else { Some(&la) },
        )?;
        lite_output_paths = written_lite.iter().map(|(p, _)| p.clone()).collect();
        all_written.extend(written_lite);
    }

    if !tif_entries.is_empty() {
        let tif_refs: Vec<(&str, &str)> = tif_entries
            .iter()
            .map(|e| (e.name.as_str(), e.url.as_str()))
            .collect();
        let (tif_ok, tif_failed, _, _) = fetch_and_parse_batch(
            &tif_refs,
            &app_dir,
            &fetch_opts,
            download_workers,
            &accepted_options,
            strict_domain_only,
            strip_www,
            false,
            true,
            false,
            &mut parsed_cache_by_url,
            &style,
            "Downloading TIF",
            interrupt_flag.as_ref(),
        )?;
        if opts.strict && tif_failed > 0 {
            return Err(CombinerError::Runtime(format!(
                "Strict mode: {tif_failed} TIF source(s) failed to fetch."
            )));
        }
        if tif_ok == 0 && !tif_entries.is_empty() {
            return Err(CombinerError::Runtime(
                "All TIF blocklist sources failed to fetch.".into(),
            ));
        }

        let mut tif_raw = 0usize;
        let mut tif_all: Vec<String> = Vec::new();
        let mut tif_skip_dns: HashSet<String> = HashSet::new();
        let mut tif_exc: HashSet<String> = HashSet::new();
        for entry in &tif_entries {
            if let Some(parsed) = parsed_cache_by_url.get(&entry.url) {
                tif_raw += parsed.raw_hits;
                for d in &parsed.domains {
                    tif_all.push(d.clone());
                    if entry.skip_dns_check {
                        tif_skip_dns.insert(d.clone());
                    }
                }
                tif_exc.extend(parsed.exceptions.iter().cloned());
            }
        }
        let mut dead_sorted: Vec<String> = confirmed_dead_all.into_iter().collect();
        dead_sorted.sort_unstable();
        let mut seen_tif: HashSet<&str> = HashSet::with_capacity(tif_all.len());
        let tif_selected: Vec<String> = tif_all
            .iter()
            .filter(|d| {
                seen_tif.insert(d.as_str())
                    && (tif_skip_dns.contains(*d) || dead_sorted.binary_search(*d).is_err())
            })
            .cloned()
            .collect();
        let (tif_after_exc, _) = apply_exceptions(tif_selected, &tif_exc);
        let (tif_deduped, _) = if collapse_subdomains {
            collapse_redundant_subdomains(tif_after_exc)
        } else {
            (tif_after_exc, 0)
        };

        let tif_final = if check_dns {
            let mut skip_list = Vec::new();
            let mut check_list = Vec::new();
            for d in tif_deduped {
                if tif_skip_dns.contains(&d) {
                    skip_list.push(d);
                } else {
                    check_list.push(d);
                }
            }
            let (cache_alive, cache_dead, after_cache) = dns_cache.split_cached(&check_list);
            total_dns_dropped += cache_dead.len();
            let (top_alive, need_dns) = if !top_sources.is_empty() && !after_cache.is_empty() {
                let needed = build_needed_names(after_cache.iter().map(String::as_str));
                let top_set = resolve_top_domains(
                    &top_sources,
                    &app_dir,
                    &offline_dir,
                    120,
                    24.0,
                    &needed,
                    &style,
                );
                let (ta, nd) = partition_known_alive_domains(&after_cache, &top_set);
                top_hits_count += ta.len();
                (ta, nd)
            } else {
                (Vec::new(), after_cache)
            };
            let dns_opts = DnsFilterOptions {
                concurrency: dns_concurrency,
                timeout_secs: dns_timeout_secs,
                dns_servers: dns_servers.clone(),
                retries: dns_retries,
                failover_threshold: dns_failover_threshold,
                max_domains_per_sec: dns_max_dps,
                drop_nodata,
                dns_mode,
                label: "DNS Check (TIF)".to_string(),
                quiet: false,
                collect_nx_groups: true,
            };
            let res = filter_dead_domains(
                &need_dns,
                &dns_opts,
                Some(&dns_cache),
                interrupt_flag.as_ref(),
            )?;
            let mut cands = res.dropped_domains;
            cands.extend(res.dropped_nodata_domains);
            let (rescued, conf_dead) = recheck_dead_and_cache(
                &cands,
                &dns_cache,
                &dns_servers,
                dns_timeout_secs,
                dns_dead_confirm_resolvers,
                dns_concurrency,
                drop_nodata,
                Some(&res.prior_nx_groups),
                &style,
            );
            total_dns_dropped += conf_dead.len();
            let mut out = skip_list;
            out.reserve(cache_alive.len() + top_alive.len() + res.alive.len() + rescued.len());
            out.extend(cache_alive);
            out.extend(top_alive);
            out.extend(res.alive);
            out.extend(rescued);
            out.sort_unstable();
            out
        } else {
            let mut out = tif_deduped;
            out.sort_unstable();
            out
        };

        let tif_meta = ExtraBlockHeaderMeta {
            list_type: "TIF",
            include_header,
            timestamp: &timestamp,
            successful_sources: tif_ok,
            total_sources: tif_entries.len(),
            total_raw_domains: tif_raw,
            total_discarded: tif_raw.saturating_sub(tif_final.len()),
        };
        let written_tif = write_extrablock_formats(&output_dir, &tif_final, &tif_meta, None, None)?;
        all_written.extend(written_tif);
    }

    if let Some(out_file) = config
        .get("output_file")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let out_path = resolve_confined_path(&app_dir, &[out_file], "output_file")?;
        let hdr = vec![
            format!("# ExtraBlock Combined List ({})", output_format.as_str()),
            format!("# Generated: {timestamp}"),
            String::new(),
        ];
        let is_adblock = output_format == OutputFormat::Adblock;
        let sz = write_blocklist_file(
            &out_path,
            &plus_final,
            output_format,
            include_header,
            &hdr,
            if is_adblock && !extras_vec.is_empty() {
                Some(&extras_vec)
            } else {
                None
            },
            if is_adblock && !allow_vec.is_empty() {
                Some(&allow_vec)
            } else {
                None
            },
        )?;
        all_written.push((out_path, sz));
    }

    if let Some(zip_name) = config
        .get("bundle_zip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let zip_path = resolve_confined_path(&output_dir, &[zip_name], "bundle_zip")?;
        if all_written.iter().any(|(p, _)| p == &zip_path) {
            return Err(CombinerError::InvalidConfig(format!(
                "bundle_zip '{zip_name}' collides with a generated blocklist file."
            )));
        }
        let paths: Vec<PathBuf> = all_written.iter().map(|(p, _)| p.clone()).collect();
        let _ = write_bundle_zip(&zip_path, &paths)?;
    }

    if check_dns && !top_sources.is_empty() {
        let _ = cleanup_top_extracted(&offline_dir, 14.0);
    }
    dns_cache.save(true)?;

    let primary_idx = match output_format {
        OutputFormat::Hosts => 0,
        OutputFormat::Domains => 1,
        OutputFormat::Adblock => 2,
    };
    let primary_out = written_plus
        .get(primary_idx)
        .or_else(|| written_plus.first())
        .map(|(p, s)| (p.clone(), *s))
        .unwrap_or_else(|| (output_dir.join("ExtraBlock_Plus_Domain.txt"), 0));

    let summary = SummaryStats {
        total_raw: plus_raw_total,
        unique_parsed: plus_unique_len,
        regex_count,
        allow_count: allow_vec.len(),
        duplicates_removed: plus_raw_total.saturating_sub(plus_unique_len),
        subdomains_collapsed: plus_collapsed_count,
        dead_removed: total_dns_dropped,
        remaining: plus_final.len(),
        total_bytes_parsed: plus_bytes,
        output_bytes: primary_out.1,
        total_lines_parsed: plus_lines_parsed,
        output_lines: plus_final.len(),
        failed_sources: &failed_source_names,
        output_path: &primary_out.0,
        lite_output_paths: &lite_output_paths,
        lite_count: lite_final_count,
        elapsed: run_start.elapsed().as_secs_f64(),
        allowlisted_removed: Some(plus_allow_removed),
        top_domains_matched: Some(top_hits_count),
        dns_errors_kept: None,
    };
    print_summary(&style, &summary);
    Ok(())
}
