use indexmap::IndexSet;
use regex::{Regex, RegexBuilder};
use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::LazyLock;

pub const DEFAULT_ACCEPTED_OPTIONS: &[&str] = &["important", "all", "third-party", "3p"];
const COSMETIC_MARKERS: &[&str] = &["##", "#@#", "#?#", "#@$#", "#$#", "#%#"];
const DNSMASQ_SINKS: &[&str] = &["", "0.0.0.0", "127.0.0.1", "::", "::1", "#"];
const MAX_REGEX_LENGTH: usize = 512;

static HOSTS_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^(?:0\.0\.0\.0|127\.(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.(?:25[0-5]|2[0-4]\d|[01]?\d?\d)|::1|::|\[::\]|0:0:0:0:0:0:0:1)\s+(.+)$",
    )
    .expect("valid HOSTS_RE")
});
static ADBLOCK_DOMAIN_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\|\|(?:\*\.)?([a-z0-9._-]+?)(?::\d{1,5})?(?:/?\^\|?|/)?(?:\$(.*))?$")
        .expect("valid ADBLOCK_DOMAIN_RE")
});
static ADBLOCK_PATH_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\|\|(?:\*\.)?([a-z0-9._-]+?)(?::\d{1,5})?/.*$").expect("valid ADBLOCK_PATH_RE")
});
static INLINE_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[ \t]+#").expect("valid INLINE_COMMENT_RE"));
static SLASH_REGEX_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^/(.+?)/(?:\$(.*))?$").expect("valid SLASH_REGEX_RE"));
static UNESCAPED_SLASH_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(^|[^\\])/").expect("valid UNESCAPED_SLASH_RE"));
static DOLLAR_OPT_TAIL_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)(^|[^\\])\$[a-z0-9_~,|=-]+$").expect("valid DOLLAR_OPT_TAIL_RE"));

fn is_localhost_name(candidate: &str) -> bool {
    matches!(
        candidate,
        "localhost"
            | "localhost.localdomain"
            | "local"
            | "broadcasthost"
            | "ip6-localhost"
            | "ip6-loopback"
            | "ip6-allnodes"
            | "ip6-allrouters"
            | "0.0.0.0"
            | "127.0.0.1"
            | "::1"
    )
}

/// Return `true` if `candidate` is a valid lowercase domain name (<= 253 bytes).
pub fn is_valid_domain(candidate: &str) -> bool {
    let bytes = candidate.as_bytes();
    if bytes.is_empty() || bytes.len() > 253 || is_localhost_name(candidate) {
        return false;
    }
    let mut label_count = 0usize;
    let mut start = 0usize;
    let mut last_label: &[u8] = &[];
    for i in 0..=bytes.len() {
        if i == bytes.len() || bytes[i] == b'.' {
            let label = &bytes[start..i];
            if label.is_empty() || label.len() > 63 {
                return false;
            }
            if i == bytes.len() {
                last_label = label;
            } else {
                let first = label[0];
                let last = label[label.len() - 1];
                if !(first.is_ascii_lowercase() || first.is_ascii_digit() || first == b'_') {
                    return false;
                }
                if !(last.is_ascii_lowercase() || last.is_ascii_digit() || last == b'_') {
                    return false;
                }
                if !label
                    .iter()
                    .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
                {
                    return false;
                }
            }
            label_count += 1;
            start = i + 1;
        }
    }
    if label_count < 2 {
        return false;
    }
    if last_label.len() >= 2 && last_label.len() <= 63 && last_label.iter().all(|b| b.is_ascii_lowercase()) {
        return true;
    }
    if let Some(rest) = last_label.strip_prefix(b"xn--") {
        return !rest.is_empty()
            && rest.len() <= 59
            && (rest[rest.len() - 1].is_ascii_lowercase() || rest[rest.len() - 1].is_ascii_digit())
            && rest.iter().all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    }
    false
}

fn options_acceptable(options: Option<&str>, accepted: &HashSet<String>) -> bool {
    let Some(opts) = options else {
        return true;
    };
    if opts.is_empty() {
        return true;
    }
    for option in opts.split(',') {
        let name = option.trim().split('=').next().unwrap_or("");
        if !name.is_empty() && !accepted.contains(name) {
            return false;
        }
    }
    true
}

fn parse_dnsmasq_line(lower: &str) -> Option<Vec<String>> {
    let rest = lower.strip_prefix("address=/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() < 2 || !DNSMASQ_SINKS.contains(parts.last().unwrap()) {
        return Some(Vec::new());
    }
    let mut domains = Vec::new();
    for part in &parts[..parts.len() - 1] {
        let candidate = part.trim_matches('.');
        if is_valid_domain(candidate) {
            domains.push(candidate.to_string());
        }
    }
    Some(domains)
}

fn strip_wildcard_prefix_and_trailing_dot(s: &str) -> &str {
    s.trim_start_matches(['*', '.']).trim_end_matches('.')
}

fn parse_domains_from_stripped_line(
    line: &str,
    strict_domain_only: bool,
    accepted_options: &HashSet<String>,
) -> Vec<String> {
    let mut lower: Cow<'_, str> = if line.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(line.to_ascii_lowercase())
    } else {
        Cow::Borrowed(line)
    };

    let hosts_match = if lower.starts_with(['0', '1', ':', '[']) {
        HOSTS_RE.captures(&lower)
    } else {
        None
    };

    if hosts_match.is_none()
        && lower.contains('#')
        && COSMETIC_MARKERS.iter().any(|m| lower.contains(m))
    {
        return Vec::new();
    }

    if lower.contains(" #") || lower.contains("\t#") {
        if let Some(m) = INLINE_COMMENT_RE.find(&lower) {
            lower = Cow::Owned(lower[..m.start()].trim().to_string());
        }
    }

    if lower.contains('$') && (lower.contains("$badfilter") || lower.contains(",badfilter")) {
        return Vec::new();
    }

    if let Some(caps) = hosts_match {
        let mut domains = Vec::new();
        for token in caps[1].split_whitespace() {
            if token.starts_with('#') {
                break;
            }
            let no_comment = token.split('#').next().unwrap_or("");
            let host_only = no_comment.split(':').next().unwrap_or("");
            let cleaned = strip_wildcard_prefix_and_trailing_dot(host_only);
            if is_valid_domain(cleaned) {
                domains.push(cleaned.to_string());
            }
            if no_comment.len() != token.len() {
                break;
            }
        }
        return domains;
    }

    if let Some(dnsmasq) = parse_dnsmasq_line(&lower) {
        return dnsmasq;
    }

    if let Some(caps) = ADBLOCK_DOMAIN_RE.captures(&lower) {
        let opts = caps.get(2).map(|m| m.as_str());
        if !options_acceptable(opts, accepted_options) {
            return Vec::new();
        }
        let candidate = caps[1].trim_end_matches('.');
        return if is_valid_domain(candidate) {
            vec![candidate.to_string()]
        } else {
            Vec::new()
        };
    }

    if !strict_domain_only {
        if let Some(caps) = ADBLOCK_PATH_RE.captures(&lower) {
            let tail = lower.rsplit_once('$').filter(|(_, t)| !t.contains('/')).map(|(_, t)| t);
            if !options_acceptable(tail, accepted_options) {
                return Vec::new();
            }
            let candidate = caps[1].trim_end_matches('.');
            return if is_valid_domain(candidate) {
                vec![candidate.to_string()]
            } else {
                Vec::new()
            };
        }
    }

    let candidate = strip_wildcard_prefix_and_trailing_dot(&lower);
    if candidate
        .chars()
        .any(|ch| matches!(ch, '/' | '?' | '=' | '&' | '*' | '|' | '^' | '$' | ':'))
    {
        return Vec::new();
    }

    if is_valid_domain(candidate) {
        vec![candidate.to_string()]
    } else {
        Vec::new()
    }
}

/// Extract zero or more blocked domain names from a single blocklist line.
pub fn parse_domains_from_line(
    raw_line: &str,
    strict_domain_only: bool,
    accepted_options: &HashSet<String>,
) -> Vec<String> {
    let line = raw_line.trim().trim_start_matches('\u{feff}');
    if line.is_empty()
        || line.starts_with(['#', '!', ';', '['])
        || line.starts_with("@@")
    {
        return Vec::new();
    }
    parse_domains_from_stripped_line(line, strict_domain_only, accepted_options)
}

/// Extract domains from a plain Adblock allowlist rule such as `@@||example.com^`.
pub fn parse_exception_domains(
    raw_line: &str,
    accepted_options: &HashSet<String>,
) -> Vec<String> {
    let line = raw_line.trim();
    let Some(rest) = line.strip_prefix("@@") else {
        return Vec::new();
    };
    let mut rule = rest.trim().to_ascii_lowercase();
    if COSMETIC_MARKERS.iter().any(|m| rule.contains(m)) {
        return Vec::new();
    }
    if rule.contains(" #") || rule.contains("\t#") {
        if let Some(m) = INLINE_COMMENT_RE.find(&rule) {
            rule = rule[..m.start()].trim().to_string();
        }
    }
    let (mut address, options_part) = match rule.split_once('$') {
        Some((a, o)) => (a.to_string(), format!("${o}")),
        None => (rule, String::new()),
    };
    if address.ends_with("^|") {
        address.pop();
    }
    let normalized = format!("{address}{options_part}");
    if let Some(caps) = ADBLOCK_DOMAIN_RE.captures(&normalized) {
        let opts = caps.get(2).map(|m| m.as_str());
        if !options_acceptable(opts, accepted_options) {
            return Vec::new();
        }
        let candidate = caps[1].trim_end_matches('.');
        if is_valid_domain(candidate) {
            return vec![candidate.to_string()];
        }
    }
    Vec::new()
}

/// Extract a valid regex rule (normalized to `/pattern/`) or return `None`.
pub fn parse_regex_from_line(
    raw_line: &str,
    accepted_options: &HashSet<String>,
) -> Option<String> {
    let mut line = raw_line.trim().trim_start_matches('\u{feff}').to_string();
    if line.is_empty()
        || line.starts_with(['#', '!', ';', '['])
        || line.starts_with("@@")
        || line.starts_with("||")
        || line.starts_with("0.0.0.0 ")
        || line.starts_with("127.")
    {
        return None;
    }
    if COSMETIC_MARKERS.iter().any(|m| line.contains(m)) {
        return None;
    }
    if !line.starts_with('/') && (line.contains(" #") || line.contains("\t#")) {
        if let Some(m) = INLINE_COMMENT_RE.find(&line) {
            line = line[..m.start()].trim().to_string();
        }
    }
    let lower = line.to_ascii_lowercase();
    if lower.contains("$badfilter") || lower.contains(",badfilter") {
        return None;
    }

    const META: &[char] = &['^', '$', '\\', '(', '[', '{', '+', '?'];

    if line.starts_with('/') {
        let caps = SLASH_REGEX_RE.captures(&line)?;
        let pattern = &caps[1];
        if pattern.len() > MAX_REGEX_LENGTH || UNESCAPED_SLASH_RE.is_match(pattern) {
            return None;
        }
        if !pattern.chars().any(|c| META.contains(&c) || c == '*' || c == '.') {
            return None;
        }
        let opts_lower = caps.get(2).map(|m| m.as_str().to_ascii_lowercase());
        if !options_acceptable(opts_lower.as_deref(), accepted_options) {
            return None;
        }
        RegexBuilder::new(pattern).size_limit(256 * 1024).dfa_size_limit(256 * 1024).build().ok()?;
        return Some(format!("/{pattern}/"));
    }

    if line.len() <= MAX_REGEX_LENGTH
        && line.chars().any(|c| META.contains(&c))
        && !line.chars().any(char::is_whitespace)
    {
        if line.starts_with("http://")
            || line.starts_with("https://")
            || line.starts_with("||")
            || line.starts_with('|')
            || line.starts_with("address=")
            || line.starts_with('&')
            || line.ends_with('^')
            || UNESCAPED_SLASH_RE.is_match(&line)
            || DOLLAR_OPT_TAIL_RE.is_match(&line)
        {
            return None;
        }
        if !(line.starts_with('^')
            || line.ends_with('$')
            || (line.contains("\\.") && !line.contains('=')))
        {
            return None;
        }
        RegexBuilder::new(&line).size_limit(256 * 1024).dfa_size_limit(256 * 1024).build().ok()?;
        return Some(format!("/{line}/"));
    }

    None
}

/// Extract a path-level Adblock rule (e.g. `||googlevideo.com/generate_204`) without stripping the path.
pub fn parse_path_rule_from_stripped_line(
    line: &str,
    accepted_options: &HashSet<String>,
) -> Option<String> {
    let mut clean = line.trim();
    if clean.contains(" #") || clean.contains("\t#") {
        if let Some(m) = INLINE_COMMENT_RE.find(clean) {
            clean = clean[..m.start()].trim();
        }
    }
    let lower: Cow<'_, str> = if clean.bytes().any(|b| b.is_ascii_uppercase()) {
        Cow::Owned(clean.to_ascii_lowercase())
    } else {
        Cow::Borrowed(clean)
    };
    if lower.contains('#') && COSMETIC_MARKERS.iter().any(|m| lower.contains(m)) {
        return None;
    }
    if lower.contains('$') && (lower.contains("$badfilter") || lower.contains(",badfilter")) {
        return None;
    }
    let caps = ADBLOCK_PATH_RE.captures(&lower)?;
    let tail = lower
        .rsplit_once('$')
        .filter(|(_, t)| !t.contains('/'))
        .map(|(_, t)| t);
    if !options_acceptable(tail, accepted_options) {
        return None;
    }
    let candidate = caps[1].trim_end_matches('.');
    if !is_valid_domain(candidate) {
        return None;
    }
    Some(clean.to_string())
}

/// Output of [`parse_lines_single_pass`].
#[derive(Debug, Clone, Default)]
pub struct ParsedSource {
    pub domains: IndexSet<String>,
    pub raw_hits: usize,
    pub line_count: usize,
    pub path_rules: IndexSet<String>,
    pub regexes: IndexSet<String>,
    pub exceptions: HashSet<String>,
}

/// Parse lines in a single pass into domains, hit/line counts, regexes, and exceptions.
pub fn parse_lines_single_pass<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    strict_domain_only: bool,
    strip_www: bool,
    accepted_options: &HashSet<String>,
    collect_regex: bool,
    collect_exc: bool,
) -> ParsedSource {
    parse_lines_single_pass_with_flags(
        lines,
        strict_domain_only,
        strip_www,
        accepted_options,
        collect_regex,
        collect_exc,
        !strict_domain_only,
    )
}

/// Parse lines with explicit control over regex, exception, and path-rule collection.
pub fn parse_lines_single_pass_with_flags<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    strict_domain_only: bool,
    strip_www: bool,
    accepted_options: &HashSet<String>,
    collect_regex: bool,
    collect_exc: bool,
    collect_path_rules: bool,
) -> ParsedSource {
    let mut out = ParsedSource::default();
    for raw_line in lines {
        out.line_count += 1;
        let line = raw_line.trim().trim_start_matches('\u{feff}');
        if line.is_empty() || line.starts_with(['#', '!', ';', '[']) {
            continue;
        }
        if line.starts_with("@@") {
            if collect_exc {
                for exc in parse_exception_domains(line, accepted_options) {
                    out.exceptions.insert(exc);
                }
            }
            continue;
        }
        let mut matched_domain = false;
        for mut domain in parse_domains_from_stripped_line(line, strict_domain_only, accepted_options) {
            matched_domain = true;
            if strip_www {
                if let Some(stripped) = domain.strip_prefix("www.") {
                    let is_two_label_sld = stripped.matches('.').count() == 1
                        && matches!(
                            stripped.split('.').next(),
                            Some("co" | "com" | "org" | "net" | "edu" | "gov" | "ac" | "mil" | "ne" | "or" | "go" | "id" | "me" | "ltd" | "plc")
                        );
                    if !is_two_label_sld && stripped.contains('.') && !is_localhost_name(stripped) {
                        domain = stripped.to_string();
                    }
                }
            }
            out.raw_hits += 1;
            out.domains.insert(domain);
        }
        if !matched_domain && collect_path_rules && line.starts_with("||") {
            if let Some(path_rule) = parse_path_rule_from_stripped_line(line, accepted_options) {
                out.path_rules.insert(path_rule);
                continue;
            }
        }
        if collect_regex
            && !matched_domain
            && !line.starts_with("||")
            && !line.starts_with("0.0.0.0 ")
            && !line.starts_with("127.")
        {
            if let Some(rule) = parse_regex_from_line(line, accepted_options) {
                out.regexes.insert(rule);
            }
        }
    }
    out
}

/// Parse lines into `(unique_domains, raw_hits, line_count)`.
pub fn parse_lines<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    strict_domain_only: bool,
    strip_www: bool,
    accepted_options: &HashSet<String>,
) -> (IndexSet<String>, usize, usize) {
    let parsed = parse_lines_single_pass(
        lines,
        strict_domain_only,
        strip_www,
        accepted_options,
        false,
        false,
    );
    (parsed.domains, parsed.raw_hits, parsed.line_count)
}

/// Collect allowlisted domains from `@@||domain^` rules.
pub fn collect_exceptions<'a>(
    lines: impl IntoIterator<Item = &'a str>,
    accepted_options: &HashSet<String>,
) -> HashSet<String> {
    let mut found = HashSet::new();
    for line in lines {
        for exc in parse_exception_domains(line, accepted_options) {
            found.insert(exc);
        }
    }
    found
}

fn has_ancestor_in(domain: &str, set: &HashSet<String>) -> bool {
    let Some(last_dot) = domain.rfind('.') else {
        return false;
    };
    let mut start = 0;
    while let Some(rel) = domain[start..].find('.') {
        let dot = start + rel;
        if dot >= last_dot {
            break;
        }
        if set.contains(&domain[dot + 1..]) {
            return true;
        }
        start = dot + 1;
    }
    false
}

/// Drop domains covered by an allowlist entry or any parent in `exceptions`.
pub fn apply_exceptions(
    domains: Vec<String>,
    exceptions: &HashSet<String>,
) -> (Vec<String>, usize) {
    if exceptions.is_empty() {
        return (domains, 0);
    }
    let total = domains.len();
    let kept: Vec<String> = domains
        .into_iter()
        .filter(|d| !exceptions.contains(d) && !has_ancestor_in(d, exceptions))
        .collect();
    let removed = total - kept.len();
    (kept, removed)
}

/// Drop path-level rules whose domain is covered by an allowlist entry or any parent in `exceptions`.
pub fn apply_path_exceptions(
    path_rules: Vec<String>,
    exceptions: &HashSet<String>,
) -> Vec<String> {
    if exceptions.is_empty() {
        return path_rules;
    }
    path_rules
        .into_iter()
        .filter(|rule| {
            let lower = rule.to_ascii_lowercase();
            let Some(caps) = ADBLOCK_PATH_RE.captures(&lower) else {
                return false;
            };
            let dom = caps[1].trim_end_matches('.');
            !exceptions.contains(dom) && !has_ancestor_in(dom, exceptions)
        })
        .collect()
}

/// Drop subdomains already covered by a less-specific parent domain.
fn has_ancestor_in_str(domain: &str, set: &HashSet<&str>) -> bool {
    let Some(last_dot) = domain.rfind('.') else {
        return false;
    };
    let mut start = 0usize;
    while let Some(rel) = domain[start..].find('.') {
        let dot = start + rel;
        if dot >= last_dot {
            break;
        }
        if set.contains(&domain[dot + 1..]) {
            return true;
        }
        start = dot + 1;
    }
    false
}

pub fn collapse_redundant_subdomains(mut domains: Vec<String>) -> (Vec<String>, usize) {
    if domains.len() < 2 {
        return (domains, 0);
    }
    let keep_mask: Vec<bool> = {
        let mut domain_set: HashSet<&str> = HashSet::with_capacity(domains.len());
        for d in &domains {
            domain_set.insert(d.as_str());
        }
        domains
            .iter()
            .map(|d| !has_ancestor_in_str(d, &domain_set))
            .collect()
    };
    let total = domains.len();
    let mut idx = 0usize;
    domains.retain(|_| {
        let keep = keep_mask[idx];
        idx += 1;
        keep
    });
    let collapsed = total - domains.len();
    (domains, collapsed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_opts() -> HashSet<String> {
        DEFAULT_ACCEPTED_OPTIONS
            .iter()
            .map(|s| (*s).to_string())
            .collect()
    }

    #[test]
    fn test_parse_lines_single_pass() {
        let opts = default_opts();
        let sample = [
            "# comment",
            "! adblock",
            "0.0.0.0 bad.example.com ## inline comment",
            "127.0.0.1 tracker.example.org\t# tab comment",
            "||ads.example.net^$important",
            "@@||allow.example.com^",
            "example.com##.ad-banner",
            r"/^ad[0-9]+\.example\.com$/",
            "address=/sink.example.io/0.0.0.0",
        ];
        let parsed = parse_lines_single_pass(sample, true, false, &opts, true, true);
        let expected: HashSet<String> = [
            "bad.example.com",
            "tracker.example.org",
            "ads.example.net",
            "sink.example.io",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();
        let got: HashSet<String> = parsed.domains.into_iter().collect();
        assert_eq!(got, expected);
        assert_eq!(parsed.raw_hits, 4);
        assert_eq!(parsed.line_count, 9);
        assert!(parsed.regexes.contains(r"/^ad[0-9]+\.example\.com$/"));
        assert!(parsed.exceptions.contains("allow.example.com"));
    }

    #[test]
    fn test_preserves_path_rules_without_stripping_domain() {
        let opts = default_opts();
        let sample = [
            "||googlevideo.com/generate_204",
            "||gstatic.com/gen_204?",
            "||ads.example.com^",
            "||blocked.example.com/tracker.js$script,domain=foo.com",
        ];
        let parsed = parse_lines_single_pass(sample, false, false, &opts, true, true);
        assert!(!parsed.domains.contains("googlevideo.com"));
        assert!(!parsed.domains.contains("gstatic.com"));
        assert!(parsed.domains.contains("ads.example.com"));
        assert!(parsed.path_rules.contains("||googlevideo.com/generate_204"));
        assert!(parsed.path_rules.contains("||gstatic.com/gen_204?"));
        assert_eq!(parsed.path_rules.len(), 2);
    }

    #[test]
    fn test_collapse_and_exceptions() {
        let doms = vec![
            "example.com".to_string(),
            "ads.example.com".to_string(),
            "other.org".to_string(),
        ];
        let (collapsed, count) = collapse_redundant_subdomains(doms);
        assert_eq!(count, 1);
        assert_eq!(collapsed, vec!["example.com", "other.org"]);

        let exc: HashSet<String> = ["example.com".to_string()].into_iter().collect();
        let (kept, rm) = apply_exceptions(collapsed, &exc);
        assert_eq!(rm, 1);
        assert_eq!(kept, vec!["other.org"]);
    }
}
