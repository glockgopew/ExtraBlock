use std::io::{self, IsTerminal, Write};
use std::sync::Mutex;
use std::path::PathBuf;

/// Lightweight ANSI styling that degrades cleanly on non-TTY streams or when `NO_COLOR` is set.
#[derive(Debug, Clone, Copy)]
pub struct CliStyle {
    pub enabled: bool,
}

impl CliStyle {
    pub fn detect() -> Self {
        let enabled = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
        Self { enabled }
    }

    fn wrap(&self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub fn bold(&self, text: &str) -> String {
        self.wrap("1", text)
    }

    pub fn dim(&self, text: &str) -> String {
        self.wrap("2", text)
    }

    pub fn cyan(&self, text: &str) -> String {
        self.wrap("36", text)
    }

    pub fn green(&self, text: &str) -> String {
        self.wrap("32", text)
    }

    pub fn yellow(&self, text: &str) -> String {
        self.wrap("33", text)
    }

    pub fn red(&self, text: &str) -> String {
        self.wrap("31", text)
    }
}

/// Format an integer with ASCII comma thousands separators (equivalent to Python `{n:,}`).
pub fn format_commas(mut n: usize) -> String {
    if n == 0 {
        return "0".to_string();
    }
    let mut buf = [0u8; 32];
    let mut pos = buf.len();
    let mut digits = 0usize;
    while n > 0 {
        if digits > 0 && digits % 3 == 0 {
            pos -= 1;
            buf[pos] = b',';
        }
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
        digits += 1;
    }
    String::from_utf8(buf[pos..].to_vec()).unwrap_or_default()
}

/// Format elapsed seconds into human-readable `Xs`, `Xm YYs`, or `Xh YYm ZZs`.
pub fn sanitize_terminal_text(s: &str) -> String {
    s.chars().filter(|c| !(c.is_control() || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'))).collect()
}

pub fn format_duration(seconds: f64) -> String {
    if !seconds.is_finite() {
        return "0.0s".to_string();
    }
    let clamped = seconds.max(0.0);
    if clamped < 59.95 {
        return format!("{clamped:.1}s");
    }
    let total_sec = clamped.round() as u64;
    let (mins, secs) = (total_sec / 60, total_sec % 60);
    let (hours, mins) = (mins / 60, mins % 60);
    if hours > 0 {
        format!("{hours}h {mins:02}m {secs:02}s")
    } else {
        format!("{mins}m {secs:02}s")
    }
}

fn make_bar(done: usize, total: usize, width: usize) -> String {
    let filled = if total > 0 {
        ((width as u128 * done as u128 / total as u128) as usize).min(width)
    } else {
        width
    };
    format!("{}{}", "█".repeat(filled), "░".repeat(width - filled))
}

static PROGRESS_LOCK: Mutex<()> = Mutex::new(());

fn write_progress_line(style: &CliStyle, line: &str, is_final: bool) {
    let _guard = if is_final {
        Some(PROGRESS_LOCK.lock().unwrap_or_else(|e| e.into_inner()))
    } else {
        match PROGRESS_LOCK.try_lock() {
            Ok(g) => Some(g),
            Err(_) => return,
        }
    };
    let end = if is_final { "\n" } else { "" };
    let mut out = io::stdout().lock();
    if style.enabled {
        let _ = write!(out, "\r{line}\x1b[K{end}");
    } else {
        let _ = write!(out, "\r{line:<100}\x1b[K{end}");
    }
    let _ = out.flush();
}

/// Update a single download progress line in place on TTYs.
pub fn render_download_progress(
    style: &CliStyle,
    done: usize,
    total: usize,
    ok_count: usize,
    fail_count: usize,
    elapsed: f64,
    current_name: &str,
) {
    let is_tty = io::stdout().is_terminal();
    let is_final = done == total;
    if !is_tty && done % 25 != 0 && !is_final {
        return;
    }
    let pct = if total > 0 {
        (done as f64 / total as f64) * 100.0
    } else {
        100.0
    };
    let bar = make_bar(done, total, 18);
    let safe_name = sanitize_terminal_text(current_name);
    let label = if safe_name.chars().count() > 25 {
        let prefix: String = safe_name.chars().take(22).collect();
        format!("{prefix}...")
    } else {
        safe_name
    };
    let line = format!(
        "  [{bar}] {pct:5.1}% ({done}/{total}) | OK: {ok_count} | Fail: {fail_count} | {} | {label}",
        format_duration(elapsed)
    );
    if is_tty {
        write_progress_line(style, &line, is_final);
    } else {
        println!("{line}");
    }
}

/// Render a single-line DNS progress bar with rate and ETA.
pub fn render_progress_bar(
    style: &CliStyle,
    checked: usize,
    total: usize,
    alive: usize,
    dead: usize,
    elapsed: f64,
) {
    let is_tty = io::stdout().is_terminal();
    let is_final = checked == total;
    if !is_tty && checked % 1000 != 0 && !is_final {
        return;
    }
    let pct = if total > 0 {
        (checked as f64 / total as f64) * 100.0
    } else {
        100.0
    };
    let rate = if elapsed.is_finite() && elapsed > 0.0 {
        checked as f64 / elapsed
    } else {
        0.0
    };
    let bar = make_bar(checked, total, 20);
    let eta_str = if checked > 0 && checked < total && rate > 0.0 {
        format!(" | ETA {}", format_duration((total - checked) as f64 / rate))
    } else {
        String::new()
    };
    let line = format!(
        "  [{bar}] {pct:5.1}% ({}/{}) | Live: {} | Dead: {} | {}/s | {}{eta_str}",
        format_commas(checked),
        format_commas(total),
        format_commas(alive),
        format_commas(dead),
        format_commas(if rate.is_finite() { rate.min(1e12).round() as usize } else { 0 }),
        format_duration(elapsed)
    );
    if is_tty {
        write_progress_line(style, &line, is_final);
    } else {
        println!("{line}");
    }
}

/// Render the CLI header banner.
pub fn print_banner(
    style: &CliStyle,
    list_count: usize,
    output_format: &str,
    check_dead: bool,
    dns_server: &str,
    dns_mode: &str,
    resolver_count: usize,
) {
    let border = "═".repeat(68);
    let dns_label = if !check_dead {
        "OFF".to_string()
    } else if resolver_count > 1 {
        format!("ON ({resolver_count} resolvers, {dns_mode})")
    } else {
        format!("ON ({}, {dns_mode})", sanitize_terminal_text(dns_server))
    };
    println!("{}", style.cyan(&border));
    println!("{}", style.bold("  BLOCKLIST COMBINER & DEAD-DOMAIN FILTER"));
    println!(
        "{}",
        style.dim(&format!(
            "  Lists: {list_count}  |  Format: {output_format}  |  DNS: {dns_label}"
        ))
    );
    println!("{}", style.cyan(&border));
}

/// Summary statistics passed to [`print_summary`].
pub struct SummaryStats<'a> {
    pub total_raw: usize,
    pub unique_parsed: usize,
    pub regex_count: usize,
    pub allow_count: usize,
    pub duplicates_removed: usize,
    pub subdomains_collapsed: usize,
    pub dead_removed: usize,
    pub remaining: usize,
    pub total_bytes_parsed: usize,
    pub output_bytes: u64,
    pub total_lines_parsed: usize,
    pub output_lines: usize,
    pub failed_sources: &'a [String],
    pub output_path: &'a PathBuf,
    pub lite_output_paths: &'a [PathBuf],
    pub lite_count: Option<usize>,
    pub elapsed: f64,
    pub allowlisted_removed: Option<usize>,
    pub top_domains_matched: Option<usize>,
    pub dns_errors_kept: Option<usize>,
}

/// Print the final summary table.
pub fn print_summary(style: &CliStyle, stats: &SummaryStats<'_>) {
    let total_discarded = stats.duplicates_removed
        + stats.subdomains_collapsed
        + stats.allowlisted_removed.unwrap_or(0)
        + stats.dead_removed;
    let parsed_mb = stats.total_bytes_parsed as f64 / (1024.0 * 1024.0);
    let output_mb = stats.output_bytes as f64 / (1024.0 * 1024.0);
    let border = "═".repeat(68);
    let divider = "─".repeat(68);
    let row = |label: &str, value: &str| format!("  {label:<40} {value:>24}");

    println!();
    println!("{}", style.cyan(&border));
    println!("{}", style.bold("  SUMMARY"));
    println!("{}", style.dim(&divider));
    println!(
        "{}",
        row(
            "Data size (parsed -> output):",
            &format!("{parsed_mb:.2} MB → {output_mb:.2} MB")
        )
    );
    println!(
        "{}",
        row(
            "Lines (parsed -> output):",
            &format!(
                "{} → {}",
                format_commas(stats.total_lines_parsed),
                format_commas(stats.output_lines)
            )
        )
    );
    println!(
        "{}",
        row("Domains parsed (raw):", &format_commas(stats.total_raw))
    );
    println!(
        "{}",
        row(
            "Unique domains parsed (pre-DNS):",
            &format_commas(stats.unique_parsed)
        )
    );
    println!(
        "{}",
        row(
            "Duplicates discarded:",
            &format_commas(stats.duplicates_removed)
        )
    );
    if stats.subdomains_collapsed > 0 {
        println!(
            "{}",
            row(
                "Redundant subdomains collapsed:",
                &format_commas(stats.subdomains_collapsed)
            )
        );
    }
    if let Some(allow_rm) = stats.allowlisted_removed {
        println!(
            "{}",
            row("Allowlisted (@@) discarded:", &format_commas(allow_rm))
        );
    }
    if let Some(top_m) = stats.top_domains_matched {
        println!(
            "{}",
            row("Top-1M offline kept (DNS skipped):", &format_commas(top_m))
        );
    }
    println!(
        "{}",
        row("Dead domains discarded (DNS):", &format_commas(stats.dead_removed))
    );
    println!(
        "{}",
        style.yellow(&row(
            "Total discarded (dupes/@@/dead):",
            &format_commas(total_discarded)
        ))
    );
    println!("{}", style.dim(&divider));
    if stats.regex_count > 0 {
        println!("{}", row("Regex rules kept:", &format_commas(stats.regex_count)));
    }
    if stats.allow_count > 0 {
        println!(
            "{}",
            row("Allow rules (@@) kept:", &format_commas(stats.allow_count))
        );
    }
    println!(
        "{}",
        style.green(&style.bold(&row(
            "Output domains (remaining):",
            &format_commas(stats.remaining)
        )))
    );
    println!("{}", style.dim(&divider));
    if let Some(errs) = stats.dns_errors_kept {
        println!(
            "{}",
            row("DNS lookup errors (kept in output):", &format_commas(errs))
        );
    }
    println!(
        "{}",
        row("Failed downloads:", &format_commas(stats.failed_sources.len()))
    );
    if !stats.failed_sources.is_empty() {
        println!("  Failed list(s): {}", stats.failed_sources.iter().map(|s| sanitize_terminal_text(s)).collect::<Vec<_>>().join(", "));
    }
    if !stats.lite_output_paths.is_empty() {
        if let Some(lc) = stats.lite_count {
            let paths: Vec<String> = stats
                .lite_output_paths
                .iter()
                .map(|p| p.display().to_string())
                .collect();
            println!(
                "  Lite files  : {} ({} domains)",
                paths.join(", "),
                format_commas(lc)
            );
        }
    }
    println!("  Output file : {}", stats.output_path.display());
    println!("  Total time  : {}", format_duration(stats.elapsed));
    println!("{}", style.cyan(&border));
}
