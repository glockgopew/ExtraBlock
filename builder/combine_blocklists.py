from __future__ import annotations

import argparse
import asyncio
import concurrent.futures
import csv
import functools
import gzip
import hashlib
import http.client
import io
import ipaddress
import json
import logging
import os
import random
import re
import shutil
import socket
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from collections import Counter, deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Iterable

DEFAULT_CONFIG_NAME = "config.json"
CISCO_TOP_1M_URL = "https://s3-us-west-1.amazonaws.com/umbrella-static/top-1m.csv.zip"
DEFAULT_DNS_MAX_DOMAINS_PER_SEC = 85.0
BLOCKLISTS_CACHE_DIR_NAME = "blocklists"
DEFAULT_BLOCKLIST_CACHE_MAX_AGE_HOURS = 3.0
DEFAULT_BLOCKLIST_STALE_MAX_AGE_DAYS = 7.0
DEFAULT_DNS_CONCURRENCY = 64
DEFAULT_DNS_CACHE_FILE = "dns_cache.json"
DEFAULT_DNS_CACHE_TTL_DAYS = 7.0
DEFAULT_DNS_DEAD_CACHE_TTL_DAYS = 2.0
DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS = 3
# Jitter TTL per domain in [(1 - spread), 1.0] to stagger cache expirations.
DNS_CACHE_TTL_SPREAD = 0.5
DNS_CACHE_MAX_CLOCK_SKEW_SECONDS = 300
DNS_RECHECK_PROBE_DOMAIN = "google.com"
DNS_RECHECK_REPROBE_SECONDS = 30.0
DNS_RECHECK_MAX_CONSECUTIVE_TIMEOUTS = 3
DNS_RECHECK_EXTRA_QUERIES_PER_DOMAIN = 2
DNS_RECHECK_CHECKPOINT_SECONDS = 30.0
DEFAULT_DNS_DOH_TIMEOUT_SECONDS = 4.0
LOG_FILES_KEPT = 5
DNS_CACHE_VERSION = 1
DNS_VERIFIED_FLUSH_SIZE = 2000
TOP_DOMAINS_DOWNLOAD_SUBDIR = "_cache"

_LOG = logging.getLogger("blocklist_combiner")

MAX_SOURCE_BYTES = 100 * 1024 * 1024
MAX_DECOMPRESSED_BYTES = 250 * 1024 * 1024
MAX_TOP_DOMAINS_BYTES = 512 * 1024 * 1024

LOCALHOST_NAMES = {
    "localhost",
    "localhost.localdomain",
    "local",
    "broadcasthost",
    "ip6-localhost",
    "ip6-loopback",
    "ip6-allnodes",
    "ip6-allrouters",
    "0.0.0.0",
    "127.0.0.1",
    "::1",
}

# Match alphabetic or punycode TLDs.
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+"
    r"(?:[a-z]{2,63}|xn--[a-z0-9-]{0,58}[a-z0-9])$"
)
HOSTS_RE = re.compile(
    r"^(?:0\.0\.0\.0|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|::1|::)\s+(.+)$"
)
ADBLOCK_DOMAIN_RE = re.compile(
    r"^\|\|(?:\*\.)?([a-z0-9._-]+?)(?:/?\^|/)?(?:\$(.*))?$"
)
ADBLOCK_PATH_RE = re.compile(r"^\|\|(?:\*\.)?([a-z0-9._-]+?)/.*$")
COSMETIC_MARKERS = ("##", "#@#", "#?#", "#@$#", "#$#", "#%#")
_INLINE_COMMENT_RE = re.compile(r"[ \t]+#")

# dnsmasq address= rules only block when pointing to a null sink.
DNSMASQ_SINKS = frozenset({"", "0.0.0.0", "127.0.0.1", "::", "::1", "#"})

# Only flatten Adblock rules whose options don't narrow scope or change the action.
DEFAULT_ACCEPTED_OPTIONS = frozenset({"important", "all", "third-party", "3p"})

CLOUDFLARE_DOH_HOSTS = frozenset(
    {"1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "1.1.1.3", "1.0.0.3"}
)
GOOGLE_DOH_HOSTS = frozenset({"8.8.8.8", "8.8.4.4", "dns.google"})

DNS_QTYPE_A = 1
DNS_QTYPE_AAAA = 28


class CliStyle:
    """Lightweight ANSI styling that degrades cleanly on non-TTY streams."""

    def __init__(self) -> None:
        self.enabled = sys.stdout.isatty() and os.environ.get("NO_COLOR") is None
        if self.enabled and os.name == "nt":
            os.system("")

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)


UI = CliStyle()


def clear_console() -> None:
    """Clear the visible console screen without erasing command history."""
    if sys.stdout.isatty():
        os.system("cls" if os.name == "nt" else "clear")


def setup_logging(
    app_dir: Path,
    log_level: str = "INFO",
    log_file: str = "combine_blocklists.log",
) -> logging.Logger:
    """Configure file logging (detailed) and console logging (errors only)."""
    logger = logging.getLogger("blocklist_combiner")
    _close_logger_handlers(logger)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    numeric_level = getattr(logging, log_level.upper(), None)
    if not isinstance(numeric_level, int):
        raise ValueError(
            f"Unsupported log_level '{log_level}'. Use DEBUG, INFO, WARNING, or ERROR."
        )

    log_path = _resolve_confined_path(app_dir, log_file, label="log_file")
    _rotate_log_files(log_path, LOG_FILES_KEPT)
    file_handler = logging.FileHandler(log_path, mode="w", encoding="utf-8")
    file_handler.setLevel(numeric_level)
    file_handler.setFormatter(
        logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    )

    console_handler = logging.StreamHandler(sys.stderr)
    console_handler.setLevel(logging.ERROR)
    console_handler.setFormatter(logging.Formatter("[%(levelname)s] %(message)s"))

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)
    return logger


def _rotate_log_files(log_path: Path, keep: int) -> None:
    """Keep the previous runs' logs as <log>.1 (newest) .. <log>.<keep-1> instead of overwriting them."""
    if keep <= 1:
        return
    try:
        if not log_path.is_file() or log_path.stat().st_size == 0:
            return
        for i in range(keep - 1, 1, -1):
            older = log_path.with_name(f"{log_path.name}.{i - 1}")
            if older.is_file():
                os.replace(older, log_path.with_name(f"{log_path.name}.{i}"))
        os.replace(log_path, log_path.with_name(f"{log_path.name}.1"))
    except OSError:
        pass


def _close_logger_handlers(logger: logging.Logger) -> None:
    for h in list(logger.handlers):
        h.flush()
        h.close()
        logger.removeHandler(h)


def _supports_unicode() -> bool:
    enc = (getattr(sys.stdout, "encoding", None) or "").lower()
    return "utf" in enc


def _format_duration(seconds: float) -> str:
    seconds = max(0.0, seconds)
    if seconds < 60:
        return f"{seconds:.1f}s"
    total_sec = int(round(seconds))
    mins, secs = divmod(total_sec, 60)
    hours, mins = divmod(mins, 60)
    if hours:
        return f"{hours}h {mins:02d}m {secs:02d}s"
    return f"{mins}m {secs:02d}s"


def _make_bar(done: int, total: int, width: int) -> str:
    filled = int(width * done // total) if total else width
    filled = max(0, min(width, filled))
    if _supports_unicode():
        return ("█" * filled) + ("░" * (width - filled))
    return ("#" * filled) + ("-" * (width - filled))


def _write_progress_line(line: str, is_final: bool) -> None:
    cols = max(40, shutil.get_terminal_size((100, 24)).columns - 1)
    clipped = line[:cols]
    end = "\n" if is_final else ""
    if UI.enabled:
        print(f"\r{clipped}\033[K", end=end, flush=True)
    else:
        padded = f"{clipped:<{cols}}"
        print(f"\r{padded}", end=end, flush=True)


def render_download_progress(
    done: int,
    total: int,
    ok_count: int,
    fail_count: int,
    elapsed: float,
    current_name: str,
) -> None:
    """Update a single download progress line with percentage bar in place on TTYs."""
    pct = (done / total) * 100 if total else 100.0
    bar = _make_bar(done, total, 18)
    label = current_name[:22] + "..." if len(current_name) > 25 else current_name
    line = (
        f"  [{bar}] {pct:5.1f}% ({done}/{total}) | OK: {ok_count} | Fail: {fail_count} | "
        f"{_format_duration(elapsed)} | {label}"
    )
    if sys.stdout.isatty():
        _write_progress_line(line, done == total)
    elif done % 25 == 0 or done == total:
        print(line, flush=True)


def print_banner(
    list_count: int,
    output_format: str,
    check_dead: bool,
    dns_server: str,
    dns_mode: str,
    resolver_count: int = 1,
) -> None:
    """Render the CLI header banner."""
    width = 68
    is_utf = _supports_unicode()
    border = ("═" if is_utf else "=") * width
    if not check_dead:
        dns_label = "OFF"
    elif resolver_count > 1:
        dns_label = f"ON ({resolver_count} resolvers, {dns_mode})"
    else:
        dns_label = f"ON ({dns_server}, {dns_mode})"
    print(UI.cyan(border))
    print(UI.bold("  BLOCKLIST COMBINER & DEAD-DOMAIN FILTER"))
    print(
        UI.dim(
            f"  Lists: {list_count}  |  Format: {output_format}  |  DNS: {dns_label}"
        )
    )
    print(UI.cyan(border))


def render_progress_bar(
    checked: int, total: int, alive: int, dead: int, elapsed: float
) -> None:
    """Render a single-line progress bar with rate and ETA on TTYs or periodic updates otherwise."""
    pct = (checked / total) * 100 if total else 100.0
    rate = checked / elapsed if elapsed > 0 else 0.0
    bar = _make_bar(checked, total, 20)
    eta_str = ""
    if checked > 0 and checked < total and rate > 0:
        eta_str = f" | ETA {_format_duration((total - checked) / rate)}"
    line = (
        f"  [{bar}] {pct:5.1f}% ({checked:,}/{total:,}) | "
        f"Live: {alive:,} | Dead: {dead:,} | {rate:,.0f}/s | {_format_duration(elapsed)}{eta_str}"
    )
    if sys.stdout.isatty():
        _write_progress_line(line, checked == total)
    elif checked % 1000 == 0 or checked == total:
        print(line, flush=True)


def print_summary(
    *,
    total_raw: int,
    unique_parsed: int,
    regex_count: int = 0,
    allow_count: int = 0,
    duplicates_removed: int,
    subdomains_collapsed: int = 0,
    dead_removed: int,
    remaining: int,
    total_bytes_parsed: int,
    output_bytes: int,
    total_lines_parsed: int,
    output_lines: int,
    failed_sources: list[str],
    output_path: Path,
    lite_output_path: Path | None = None,
    lite_output_paths: list[Path] | None = None,
    lite_count: int | None = None,
    elapsed: float,
    allowlisted_removed: int | None = None,
    top_domains_matched: int | None = None,
    dns_errors_kept: int | None = None,
) -> None:
    """Print the final summary table with before/after, discarded, and failure details."""
    total_discarded = duplicates_removed + subdomains_collapsed + (allowlisted_removed or 0) + dead_removed
    parsed_mb = total_bytes_parsed / (1024 * 1024)
    output_mb = output_bytes / (1024 * 1024)
    width = 68
    is_utf = _supports_unicode()
    border = ("═" if is_utf else "=") * width
    divider = ("─" if is_utf else "-") * width
    arrow = "→" if is_utf else "->"

    def _row(label: str, value: str, style=None) -> str:
        text = f"  {label:<40} {value:>24}"
        return style(text) if style else text

    print()
    print(UI.cyan(border))
    print(UI.bold("  SUMMARY"))
    print(UI.dim(divider))
    print(_row("Data size (parsed -> output):", f"{parsed_mb:.2f} MB {arrow} {output_mb:.2f} MB"))
    print(_row("Lines (parsed -> output):", f"{total_lines_parsed:,} {arrow} {output_lines:,}"))
    print(_row("Domains parsed (raw):", f"{total_raw:,}"))
    print(_row("Unique domains parsed (pre-DNS):", f"{unique_parsed:,}"))
    print(_row("Duplicates discarded:", f"{duplicates_removed:,}"))
    if subdomains_collapsed:
        print(_row("Redundant subdomains collapsed:", f"{subdomains_collapsed:,}"))
    if allowlisted_removed is not None:
        print(_row("Allowlisted (@@) discarded:", f"{allowlisted_removed:,}"))
    if top_domains_matched is not None:
        print(_row("Top-1M offline kept (DNS skipped):", f"{top_domains_matched:,}"))
    print(_row("Dead domains discarded (DNS):", f"{dead_removed:,}"))
    print(_row("Total discarded (dupes/@@/dead):", f"{total_discarded:,}", UI.yellow))
    print(UI.dim(divider))
    if regex_count:
        print(_row("Regex rules kept:", f"{regex_count:,}"))
    if allow_count:
        print(_row("Allow rules (@@) kept:", f"{allow_count:,}"))
    print(_row("Output domains (remaining):", f"{remaining:,}", lambda s: UI.green(UI.bold(s))))
    print(UI.dim(divider))
    if dns_errors_kept is not None:
        print(_row("DNS lookup errors (kept in output):", f"{dns_errors_kept:,}"))
    print(_row("Failed downloads:", f"{len(failed_sources):,}"))
    if failed_sources:
        print(f"  Failed list(s): {', '.join(failed_sources)}")
    if lite_output_paths and lite_count is not None:
        print(f"  Lite files  : {', '.join(str(p) for p in lite_output_paths)} ({lite_count:,} domains)")
    elif lite_output_path is not None and lite_count is not None:
        print(f"  Lite file   : {lite_output_path} ({lite_count:,} domains)")
    print(f"  Output file : {output_path}")
    print(f"  Total time  : {_format_duration(elapsed)}")
    print(UI.cyan(border))


def is_valid_domain(candidate: str) -> bool:
    """Return True if candidate is a valid lowercase domain name."""
    if not candidate or candidate in LOCALHOST_NAMES:
        return False
    return bool(DOMAIN_RE.match(candidate))


def _options_acceptable(options: str | None, accepted: frozenset[str]) -> bool:
    """Return True if every Adblock option on a rule is in the accepted set."""
    if not options:
        return True
    for option in options.split(","):
        name = option.strip().split("=", 1)[0]
        if name and name not in accepted:
            return False
    return True


def _parse_dnsmasq_line(lower: str) -> list[str] | None:
    """Parse a dnsmasq address= line; returns None if not an address= rule."""
    prefix = "address=/"
    if not lower.startswith(prefix):
        return None
    parts = lower[len(prefix):].split("/")
    if len(parts) < 2 or parts[-1] not in DNSMASQ_SINKS:
        return []
    domains: list[str] = []
    for part in parts[:-1]:
        candidate = part.strip(".")
        if is_valid_domain(candidate):
            domains.append(candidate)
    return domains


def _parse_domains_from_stripped_line(
    line: str,
    *,
    strict_domain_only: bool = True,
    accepted_options: frozenset[str] = DEFAULT_ACCEPTED_OPTIONS,
) -> list[str]:
    lower = line.lower()
    hosts_match = HOSTS_RE.match(lower) if lower[0] in ("0", "1", ":") else None

    # Hosts lines can end with a ## comment, so only check cosmetic markers on non-hosts lines.
    if hosts_match is None and "#" in lower and any(marker in lower for marker in COSMETIC_MARKERS):
        return []

    if " #" in lower or "\t#" in lower:
        lower = _INLINE_COMMENT_RE.split(lower, maxsplit=1)[0].strip()
        hosts_match = HOSTS_RE.match(lower) if lower and lower[0] in ("0", "1", ":") else None

    if "$" in lower and ("$badfilter" in lower or ",badfilter" in lower):
        return []
    if hosts_match:
        domains: list[str] = []
        for token in hosts_match.group(1).split():
            if token.startswith("#"):
                break
            token = token.lstrip("*.").rstrip(".")
            if is_valid_domain(token):
                domains.append(token)
        return domains

    dnsmasq_domains = _parse_dnsmasq_line(lower)
    if dnsmasq_domains is not None:
        return dnsmasq_domains

    adblock_match = ADBLOCK_DOMAIN_RE.match(lower)
    if adblock_match:
        if not _options_acceptable(adblock_match.group(2), accepted_options):
            return []
        candidate = adblock_match.group(1).rstrip(".")
        return [candidate] if is_valid_domain(candidate) else []

    if not strict_domain_only:
        path_match = ADBLOCK_PATH_RE.match(lower)
        if path_match:
            tail = lower.rsplit("$", 1)[1] if "$" in lower else None
            if not _options_acceptable(tail, accepted_options):
                return []
            candidate = path_match.group(1).rstrip(".")
            return [candidate] if is_valid_domain(candidate) else []

    candidate = lower.lstrip("*.").rstrip(".")
    if any(ch in candidate for ch in ("/", "?", "=", "&", "*", "|", "^", "$", ":")):
        return []

    return [candidate] if is_valid_domain(candidate) else []


def parse_domains_from_line(
    raw_line: str,
    *,
    strict_domain_only: bool = True,
    accepted_options: frozenset[str] = DEFAULT_ACCEPTED_OPTIONS,
) -> list[str]:
    """Extract blocked domain names from a single blocklist line."""
    line = raw_line.strip()
    if not line:
        return []
    if line[0] in ("#", "!", ";", "[") or line.startswith("@@"):
        return []
    return _parse_domains_from_stripped_line(
        line,
        strict_domain_only=strict_domain_only,
        accepted_options=accepted_options,
    )


def parse_exception_domains(
    raw_line: str,
    *,
    accepted_options: frozenset[str] = DEFAULT_ACCEPTED_OPTIONS,
) -> list[str]:
    """Extract domains from a plain Adblock allowlist rule (``@@||example.com^``)."""
    line = raw_line.strip()
    if not line.startswith("@@"):
        return []
    rule = line[2:].strip().lower()
    if any(marker in rule for marker in COSMETIC_MARKERS):
        return []
    address, sep, options = rule.partition("$")
    if address.endswith("^|"):
        address = address[:-1]
    if address.startswith("|") and not address.startswith("||"):
        address = "|" + address
    rule = address + sep + options
    match = ADBLOCK_DOMAIN_RE.match(rule)
    if not match or not _options_acceptable(match.group(2), accepted_options):
        return []
    candidate = match.group(1).rstrip(".")
    return [candidate] if is_valid_domain(candidate) else []



_REGEX_META_CHARS = frozenset({"^", "$", "\\", "(", "[", "{", "+", "?"})
MAX_REGEX_LENGTH = 512


def parse_regex_from_line(
    raw_line: str,
    *,
    accepted_options: frozenset[str] = DEFAULT_ACCEPTED_OPTIONS,
) -> str | None:
    """Extract a valid regex rule (normalized to /pattern/ for Adblock) or return None."""
    line = raw_line.strip()
    if not line or line.startswith(("#", "!", ";", "[", "@@", "||", "0.0.0.0 ", "127.")):
        return None
    if any(marker in line for marker in COSMETIC_MARKERS):
        return None
    if " #" in line or "\t#" in line:
        line = re.split(r"[ \t]+#", line, maxsplit=1)[0].strip()
    if "$badfilter" in line.lower() or ",badfilter" in line.lower():
        return None

    if line.startswith("/"):
        m = re.match(r"^/(.+?)/(?:\$(.*))?$", line)
        if not m:
            return None
        pattern, opts = m.group(1), m.group(2)
        if len(pattern) > MAX_REGEX_LENGTH:
            return None
        # Ignore plain URL paths with unescaped slashes.
        if re.search(r"(?<!\\)/", pattern):
            return None
        if not any(ch in pattern for ch in _REGEX_META_CHARS | {"*", "."}):
            return None
        if not _options_acceptable(opts.lower() if opts else None, accepted_options):
            return None
        try:
            re.compile(pattern)
        except re.error:
            return None
        return f"/{pattern}/"

    # Pi-hole style regex anchored with ^ or $, or containing escaped dots.
    if (
        len(line) <= MAX_REGEX_LENGTH
        and any(ch in line for ch in _REGEX_META_CHARS)
        and not any(ch.isspace() for ch in line)
    ):
        if line.startswith(("http://", "https://", "||", "|", "address=", "&")):
            return None
        if line.endswith("^"):
            return None
        if re.search(r"(?<!\\)/", line):
            return None
        if re.search(r"(?<!\\)\$[a-z0-9_~,-]+$", line, re.IGNORECASE):
            return None
        if not (line.startswith("^") or line.endswith("$") or ("\\." in line and "=" not in line)):
            return None
        try:
            re.compile(line)
        except re.error:
            return None
        return f"/{line}/"

    return None


def collect_regex_rules(
    lines: Iterable[str],
    *,
    accepted_options: frozenset[str] = DEFAULT_ACCEPTED_OPTIONS,
) -> dict[str, None]:
    """Collect valid regex rules in insertion order."""
    found: dict[str, None] = {}
    for line in lines:
        rule = parse_regex_from_line(line, accepted_options=accepted_options)
        if rule is not None:
            found[rule] = None
    return found


def parse_lines(
    lines: Iterable[str],
    *,
    strict_domain_only: bool = True,
    strip_www: bool = False,
    accepted_options: frozenset[str] = DEFAULT_ACCEPTED_OPTIONS,
) -> tuple[dict[str, None], int, int]:
    """Parse lines into (unique_domains_in_list, raw_domain_hits, total_lines)."""
    domains: dict[str, None] = {}
    raw_hits = 0
    line_count = 0
    for line in lines:
        line_count += 1
        for domain in parse_domains_from_line(
            line,
            strict_domain_only=strict_domain_only,
            accepted_options=accepted_options,
        ):
            if strip_www and domain.startswith("www."):
                stripped = domain[4:]
                # Keep www.com from collapsing into a bare TLD.
                if is_valid_domain(stripped):
                    domain = stripped
            raw_hits += 1
            domains[domain] = None
    return domains, raw_hits, line_count


def parse_lines_single_pass(
    lines: Iterable[str],
    *,
    strict_domain_only: bool = True,
    strip_www: bool = False,
    accepted_options: frozenset[str] = DEFAULT_ACCEPTED_OPTIONS,
    collect_regex: bool = False,
    collect_exc: bool = False,
) -> tuple[dict[str, None], int, int, dict[str, None], set[str]]:
    """Parse lines in a single pass into (domains, raw_hits, line_count, regexes, exceptions)."""
    domains: dict[str, None] = {}
    regexes: dict[str, None] = {}
    exceptions: set[str] = set()
    raw_hits = 0
    line_count = 0
    for raw_line in lines:
        line_count += 1
        line = raw_line.strip()
        if not line:
            continue
        first = line[0]
        if first in ("#", "!", ";", "["):
            continue
        if line.startswith("@@"):
            if collect_exc:
                exceptions.update(
                    parse_exception_domains(line, accepted_options=accepted_options)
                )
            continue
        for domain in _parse_domains_from_stripped_line(
            line,
            strict_domain_only=strict_domain_only,
            accepted_options=accepted_options,
        ):
            if strip_www and domain.startswith("www."):
                stripped = domain[4:]
                if is_valid_domain(stripped):
                    domain = stripped
            raw_hits += 1
            domains[domain] = None
        if collect_regex and not line.startswith(("||", "0.0.0.0 ", "127.")):
            rule = parse_regex_from_line(line, accepted_options=accepted_options)
            if rule is not None:
                regexes[rule] = None
    return domains, raw_hits, line_count, regexes, exceptions


def collect_exceptions(
    lines: Iterable[str],
    *,
    accepted_options: frozenset[str] = DEFAULT_ACCEPTED_OPTIONS,
) -> set[str]:
    """Collect allowlisted domains from every ``@@||domain^`` rule in lines."""
    found: set[str] = set()
    for line in lines:
        found.update(parse_exception_domains(line, accepted_options=accepted_options))
    return found


def apply_exceptions(
    domains: list[str], exceptions: set[str]
) -> tuple[list[str], int]:
    """Drop domains covered by an allowlist entry or any parent in exceptions."""
    if not exceptions:
        return domains, 0
    kept: list[str] = []
    for domain in domains:
        if domain in exceptions:
            continue
        last_dot = domain.rfind(".")
        dot = domain.find(".")
        matched = False
        while 0 <= dot < last_dot:
            if domain[dot + 1:] in exceptions:
                matched = True
                break
            dot = domain.find(".", dot + 1)
        if not matched:
            kept.append(domain)
    return kept, len(domains) - len(kept)




DNS_FLAG_QR = 0x8000
DNS_FLAG_TC = 0x0200




def collapse_redundant_subdomains(domains: list[str]) -> tuple[list[str], int]:
    """Drop subdomains already covered by a less-specific parent domain."""
    if len(domains) < 2:
        return domains, 0

    domain_set = set(domains)
    kept: list[str] = []
    for domain in domains:
        last_dot = domain.rfind(".")
        dot = domain.find(".")
        covered = False
        while 0 <= dot < last_dot:
            if domain[dot + 1:] in domain_set:
                covered = True
                break
            dot = domain.find(".", dot + 1)
        if not covered:
            kept.append(domain)

    collapsed = len(domains) - len(kept)
    if collapsed == 0:
        return domains, 0
    return kept, collapsed


def _cache_ttl_factor(domain: str) -> float:
    """Stable per-domain TTL multiplier in [1 - spread, 1.0]."""
    frac = zlib.crc32(domain.encode("utf-8", "replace")) / 4294967296.0
    return 1.0 - DNS_CACHE_TTL_SPREAD * frac


def _fresh_cache_entries(raw: object, ttl_seconds: float, now: float) -> dict[str, int]:
    """Keep entries younger than their spread TTL; drop malformed and future-dated ones."""
    if not isinstance(raw, dict) or ttl_seconds <= 0:
        return {}
    fresh: dict[str, int] = {}
    for d, ts in raw.items():
        if not isinstance(d, str) or not isinstance(ts, int) or isinstance(ts, bool):
            continue
        age = now - ts
        if -DNS_CACHE_MAX_CLOCK_SKEW_SECONDS <= age <= ttl_seconds * _cache_ttl_factor(d):
            fresh[d] = ts
    return fresh


class DnsCache:
    """Persistent JSON cache of live and confirmed-dead DNS verdicts."""

    def __init__(
        self,
        path: Path | None,
        ttl_days: float,
        *,
        save_interval: float = 30.0,
        dead_ttl_days: float = 0.0,
    ) -> None:
        self.path = path
        self.ttl_seconds = max(0.0, float(ttl_days)) * 86400.0
        self.dead_ttl_seconds = max(0.0, float(dead_ttl_days)) * 86400.0
        self.enabled = path is not None and self.ttl_seconds > 0
        self.dead_enabled = self.enabled and self.dead_ttl_seconds > 0
        self._alive: dict[str, int] = {}
        self._dead: dict[str, int] = {}
        self._wal_alive: dict[str, int] = {}
        self._wal_dead: dict[str, int] = {}
        self._wal_path = path.with_name(f"{path.name}.wal") if path is not None else None
        self._has_wal = self._wal_path is not None and self._wal_path.is_file()
        self._dirty = False
        self._save_interval = save_interval
        self._last_save = time.monotonic()
        self._lock = threading.Lock()
        self._io_lock = threading.Lock()
        self._bg_thread: threading.Thread | None = None
        if self.enabled:
            self._load()

    def _load(self) -> None:
        assert self.path is not None
        now = time.time()
        if self.path.is_file():
            try:
                with self.path.open("r", encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError) as exc:
                self._warn_unusable(f"could not be read ({exc})")
                self._replay_wal(now)
                return
            if not isinstance(data, dict) or data.get("version") != DNS_CACHE_VERSION:
                self._warn_unusable("has an unknown format")
                self._replay_wal(now)
                return
            self._alive = _fresh_cache_entries(data.get("alive"), self.ttl_seconds, now)
            if self.dead_enabled:
                self._dead = _fresh_cache_entries(data.get("dead"), self.dead_ttl_seconds, now)
                for d in self._alive.keys() & self._dead.keys():
                    if self._alive[d] >= self._dead[d]:
                        del self._dead[d]
                    else:
                        del self._alive[d]
        self._replay_wal(now)

    def _replay_wal(self, now: float) -> None:
        if self._wal_path is None or not self._wal_path.is_file():
            return
        try:
            with self._wal_path.open("r", encoding="utf-8") as fh:
                for raw in fh:
                    parts = raw.rstrip("\r\n").split("\t")
                    if len(parts) != 3:
                        continue
                    kind, ts_str, dom = parts
                    try:
                        ts = int(ts_str)
                    except ValueError:
                        continue
                    age = now - ts
                    if kind == "A":
                        if -DNS_CACHE_MAX_CLOCK_SKEW_SECONDS <= age <= self.ttl_seconds * _cache_ttl_factor(dom):
                            self._alive[dom] = ts
                            self._dead.pop(dom, None)
                    elif kind == "D" and self.dead_enabled:
                        if -DNS_CACHE_MAX_CLOCK_SKEW_SECONDS <= age <= self.dead_ttl_seconds * _cache_ttl_factor(dom):
                            self._dead[dom] = ts
                            self._alive.pop(dom, None)
        except OSError as exc:
            _LOG.warning("Could not replay DNS cache journal %s: %s", self._wal_path, exc)

    def _warn_unusable(self, reason: str) -> None:
        assert self.path is not None
        kept_as = ""
        bad_path = self.path.with_name(f"{self.path.name}.bad")
        try:
            os.replace(self.path, bad_path)
            kept_as = f" The old file was kept as {bad_path.name}."
        except OSError:
            pass
        msg = (
            f"DNS cache {self.path} {reason}; starting with an empty cache, so this run "
            f"re-checks every domain and will take much longer.{kept_as}"
        )
        _LOG.warning(msg)
        print(f"  {UI.yellow('[WARN]')} {msg}", file=sys.stderr)

    def __len__(self) -> int:
        return len(self._alive)

    @property
    def dead_count(self) -> int:
        return len(self._dead)

    def split(self, domains: list[str]) -> tuple[list[str], list[str]]:
        """Return (fresh_alive, needs_check), both in the original order."""
        if not self.enabled or not self._alive:
            return [], domains
        fresh: list[str] = []
        stale: list[str] = []
        alive = self._alive
        for d in domains:
            (fresh if d in alive else stale).append(d)
        return fresh, stale

    def split_dead(self, domains: list[str]) -> tuple[list[str], list[str]]:
        """Return (confirmed_dead, needs_check), both in the original order."""
        if not self.dead_enabled or not self._dead:
            return [], domains
        dead_hit: list[str] = []
        rest: list[str] = []
        dead = self._dead
        for d in domains:
            (dead_hit if d in dead else rest).append(d)
        return dead_hit, rest

    def mark_alive(self, domains: Iterable[str]) -> None:
        if not self.enabled:
            return
        now = int(time.time())
        with self._lock:
            dead = self._dead
            for d in domains:
                self._alive[d] = now
                self._wal_alive[d] = now
                self._wal_dead.pop(d, None)
                if dead:
                    dead.pop(d, None)
            self._dirty = True
        self.save()

    def mark_dead(self, domains: Iterable[str]) -> None:
        if not self.dead_enabled:
            return
        now = int(time.time())
        with self._lock:
            alive = self._alive
            for d in domains:
                self._dead[d] = now
                self._wal_dead[d] = now
                self._wal_alive.pop(d, None)
                alive.pop(d, None)
            self._dirty = True
        self.save()

    def _write_snapshot(
        self, alive_snap: dict[str, int], dead_snap: dict[str, int] | None = None, *, attempts: int = 3
    ) -> None:
        assert self.path is not None
        doc: dict[str, object] = {"version": DNS_CACHE_VERSION, "alive": alive_snap}
        if dead_snap:
            doc["dead"] = dead_snap
        payload = json.dumps(doc, separators=(",", ":"))
        with self._io_lock:
            tmp_path = self.path.with_name(f"{self.path.name}.{threading.get_ident()}.tmp")
            try:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                tmp_path.write_text(payload, encoding="utf-8")
                _atomic_replace(tmp_path, self.path, attempts=attempts, delay=0.3)
                if self._wal_path is not None:
                    try:
                        self._wal_path.unlink(missing_ok=True)
                    except OSError:
                        pass
            except OSError as exc:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
                with self._lock:
                    self._dirty = True
                _LOG.warning("Could not write DNS cache %s: %s", self.path, exc)

    def _append_wal(self, wal_alive: dict[str, int], wal_dead: dict[str, int]) -> None:
        if self._wal_path is None or (not wal_alive and not wal_dead):
            return
        lines = [f"A\t{ts}\t{d}\n" for d, ts in wal_alive.items()]
        lines.extend(f"D\t{ts}\t{d}\n" for d, ts in wal_dead.items())
        payload = "".join(lines)
        with self._io_lock:
            try:
                self._wal_path.parent.mkdir(parents=True, exist_ok=True)
                with self._wal_path.open("a", encoding="utf-8") as fh:
                    fh.write(payload)
            except OSError as exc:
                with self._lock:
                    self._wal_alive.update(wal_alive)
                    self._wal_dead.update(wal_dead)
                    self._dirty = True
                _LOG.warning("Could not append DNS cache journal %s: %s", self._wal_path, exc)

    def save(self, *, force: bool = False) -> None:
        if not self.enabled or self.path is None:
            return
        if force:
            prev_thread = self._bg_thread
            if prev_thread is not None and prev_thread.is_alive():
                prev_thread.join()
        with self._lock:
            if not self._dirty and not (force and self._has_wal):
                return
            if not force and time.monotonic() - self._last_save < self._save_interval:
                return
            if not force and self._bg_thread is not None and self._bg_thread.is_alive():
                return
            self._dirty = False
            self._last_save = time.monotonic()
            if force:
                alive_snap = dict(self._alive)
                dead_snap = dict(self._dead)
                self._wal_alive.clear()
                self._wal_dead.clear()
                self._has_wal = False
            else:
                self._has_wal = True
                wal_alive_snap = self._wal_alive
                wal_dead_snap = self._wal_dead
                self._wal_alive = {}
                self._wal_dead = {}
        if force:
            self._write_snapshot(alive_snap, dead_snap, attempts=10)
        else:
            t = threading.Thread(
                target=self._append_wal,
                args=(wal_alive_snap, wal_dead_snap),
                daemon=True,
            )
            self._bg_thread = t
            t.start()


def build_needed_names(domains: Iterable[str]) -> set[str]:
    """Return every domain plus each non-TLD ancestor (what a top-list lookup can match)."""
    needed: set[str] = set()
    for d in domains:
        needed.add(d)
        last_dot = d.rfind(".")
        dot = d.find(".")
        while 0 <= dot < last_dot:
            needed.add(d[dot + 1:])
            dot = d.find(".", dot + 1)
    return needed


def _download_top_domains_cached(
    url: str,
    cache_path: Path,
    *,
    timeout: int = 120,
    max_age_hours: float = 24.0,
    retries: int = 3,
) -> Path:
    """Download a remote top-domains file to cache_path if missing or older than max_age_hours."""
    if cache_path.is_file():
        age_seconds = time.time() - cache_path.stat().st_mtime
        if age_seconds < max_age_hours * 3600:
            return cache_path

    attempts = max(1, retries)
    last_exc: Exception | None = None
    for attempt in range(1, attempts + 1):
        req = urllib.request.Request(
            url,
            headers={"User-Agent": "BlocklistCombiner/1.0 (+https://github.com)"},
        )
        tmp_path = cache_path.with_name(f"{cache_path.name}.{threading.get_ident()}.tmp")
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                expected_len = resp.headers.get("Content-Length")
                total_read = 0
                with tmp_path.open("wb") as fh:
                    while True:
                        chunk = resp.read(131072)
                        if not chunk:
                            break
                        total_read += len(chunk)
                        if total_read > MAX_TOP_DOMAINS_BYTES:
                            raise ValueError(
                                f"Top domains download exceeds {MAX_TOP_DOMAINS_BYTES:,} byte safety limit"
                            )
                        fh.write(chunk)
                if expected_len is not None and expected_len.isdigit():
                    expected_bytes = int(expected_len)
                    if total_read < expected_bytes:
                        raise http.client.IncompleteRead(
                            b"", expected_bytes - total_read
                        )
            _atomic_replace(tmp_path, cache_path)
            return cache_path
        except urllib.error.HTTPError as exc:
            tmp_path.unlink(missing_ok=True)
            if 400 <= exc.code < 500 and exc.code not in (408, 429):
                if cache_path.is_file():
                    return cache_path
                raise
            last_exc = exc
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
        ) as exc:
            tmp_path.unlink(missing_ok=True)
            last_exc = exc
        except BaseException:
            tmp_path.unlink(missing_ok=True)
            raise
        if attempt < attempts:
            time.sleep(1.5 * attempt)

    if cache_path.is_file():
        age_h = (time.time() - cache_path.stat().st_mtime) / 3600
        _LOG.warning(
            "Top domains download failed for %s (%s); using cached copy from %.1f h ago",
            url, last_exc, age_h,
        )
        return cache_path
    assert last_exc is not None
    raise last_exc


OFFLINE_CHECK_DIR_NAME = "offlinecheck"
OFFLINE_CHECK_EXTENSIONS = frozenset({".csv", ".txt", ".gz", ".zip"})


TOP_EXTRACTED_SUBDIR = "_extracted"
TOP_EXTRACTED_FORMAT = "v1"
_TOP_EXTRACTED_FLUSH = 200_000
TOP_EXTRACTED_UNUSED_DAYS = 14


def _top_extracted_path(offline_dir: Path, source_path: Path) -> Path:
    key = hashlib.sha1(str(source_path.resolve()).encode("utf-8", "replace")).hexdigest()[:20]
    return offline_dir / TOP_DOMAINS_DOWNLOAD_SUBDIR / TOP_EXTRACTED_SUBDIR / f"{key}.txt.gz"


def _top_extracted_header(source_path: Path) -> bytes:
    st = source_path.stat()
    return f"#extracted {TOP_EXTRACTED_FORMAT} {st.st_size} {st.st_mtime_ns}\n".encode("ascii")


def _read_top_extracted(path: Path, header: bytes, needed: set[str]) -> set[str] | None:
    """Return the needed names listed in an extracted-domains file, or None if it is missing or stale."""
    try:
        fh = gzip.open(path, "rb")
    except OSError:
        return None
    found: set[str] = set()
    try:
        with fh:
            if fh.readline() != header:
                return None
            tail = b""
            while True:
                chunk = fh.read(4 << 20)
                if not chunk:
                    break
                buf = tail + chunk
                cut = buf.rfind(b"\n")
                if cut < 0:
                    tail = buf
                    continue
                tail = buf[cut + 1:]
                found.update(needed.intersection(buf[:cut].decode("utf-8", "replace").split("\n")))
            if tail:
                found.update(needed.intersection(tail.decode("utf-8", "replace").split("\n")))
    except (OSError, EOFError, zlib.error):
        return None
    try:
        os.utime(path, None)
    except OSError:
        pass
    return found


def cleanup_top_extracted(offline_dir: Path, max_unused_days: float = TOP_EXTRACTED_UNUSED_DAYS) -> int:
    """Delete extracted-name files (and stray temp files) unused for max_unused_days. Returns count."""
    folder = offline_dir / TOP_DOMAINS_DOWNLOAD_SUBDIR / TOP_EXTRACTED_SUBDIR
    if not folder.is_dir():
        return 0
    cutoff = time.time() - max_unused_days * 86400
    removed = 0
    for p in folder.iterdir():
        try:
            if p.is_file() and p.stat().st_mtime < cutoff:
                p.unlink()
                removed += 1
        except OSError:
            continue
    return removed


def _combined_top_extracted_spec(
    offline_dir: Path, source_paths: list[Path]
) -> tuple[Path, bytes] | None:
    """Return (combined_path, header_bytes) for the union of all resolved top-list files."""
    if len(source_paths) < 2:
        return None
    parts: list[str] = []
    try:
        for sp in sorted(source_paths, key=lambda x: str(x.resolve())):
            resolved = sp.resolve()
            st = resolved.stat()
            parts.append(f"{resolved}:{st.st_size}:{st.st_mtime_ns}")
    except OSError:
        return None
    manifest_key = hashlib.sha1("\n".join(parts).encode("utf-8", "replace")).hexdigest()[:20]
    folder = offline_dir / TOP_DOMAINS_DOWNLOAD_SUBDIR / TOP_EXTRACTED_SUBDIR
    path = folder / f"combined_{manifest_key}.txt.gz"
    header = f"#extracted-combined {TOP_EXTRACTED_FORMAT} {manifest_key}\n".encode("ascii")
    return path, header


def _build_combined_top_extracted(
    offline_dir: Path,
    source_paths: list[Path],
    combined_path: Path,
    combined_header: bytes,
) -> bool:
    """Merge per-source extracted caches into one deduplicated gzip file using bounded memory."""
    per_source_files: list[Path] = []
    for sp in source_paths:
        ep = _top_extracted_path(offline_dir, sp)
        if not ep.is_file():
            return False
        per_source_files.append(ep)

    num_buckets = 16
    tid = threading.get_ident()
    combined_path.parent.mkdir(parents=True, exist_ok=True)
    bucket_paths = [
        combined_path.with_name(f"{combined_path.name}.{tid}.b{i}.tmp")
        for i in range(num_buckets)
    ]
    tmp_out = combined_path.with_name(f"{combined_path.name}.{tid}.tmp")
    bucket_fhs = []
    try:
        bucket_fhs = [bp.open("wb") for bp in bucket_paths]
        for ep in per_source_files:
            with gzip.open(ep, "rb") as src_fh:
                src_fh.readline()  # skip per-source header
                bufs: list[list[bytes]] = [[] for _ in range(num_buckets)]
                for raw_line in src_fh:
                    stripped = raw_line.rstrip(b"\r\n")
                    if not stripped:
                        continue
                    b_idx = zlib.crc32(stripped) & 15
                    bufs[b_idx].append(stripped + b"\n")
                    if len(bufs[b_idx]) >= 16384:
                        bucket_fhs[b_idx].write(b"".join(bufs[b_idx]))
                        bufs[b_idx].clear()
                for b_idx in range(num_buckets):
                    if bufs[b_idx]:
                        bucket_fhs[b_idx].write(b"".join(bufs[b_idx]))
                        bufs[b_idx].clear()
        for fh in bucket_fhs:
            fh.close()
        bucket_fhs.clear()

        with gzip.open(tmp_out, "wb", compresslevel=1) as out_fh:
            out_fh.write(combined_header)
            for bp in bucket_paths:
                seen: set[bytes] = set()
                with bp.open("rb") as b_fh:
                    for line in b_fh:
                        seen.add(line)
                if seen:
                    out_fh.write(b"".join(seen))
                seen.clear()
                bp.unlink(missing_ok=True)
        _atomic_replace(tmp_out, combined_path)
        return True
    except (OSError, EOFError, zlib.error) as exc:
        _LOG.warning("Could not build combined top-list cache %s: %s", combined_path, exc)
        return False
    finally:
        for fh in bucket_fhs:
            try:
                fh.close()
            except OSError:
                pass
        for bp in bucket_paths:
            try:
                bp.unlink(missing_ok=True)
            except OSError:
                pass
        try:
            tmp_out.unlink(missing_ok=True)
        except OSError:
            pass


class _TopExtractedWriter:
    """Stream candidate names of a top list into a gzip file, written atomically on commit."""

    def __init__(self, path: Path, header: bytes) -> None:
        self.path = path
        self.tmp_path = path.with_name(f"{path.name}.{threading.get_ident()}.tmp")
        self.failed = False
        path.parent.mkdir(parents=True, exist_ok=True)
        self._fh = gzip.open(self.tmp_path, "wb", compresslevel=1)
        self._buf: list[str] = []
        try:
            self._fh.write(header)
        except OSError as exc:
            self._fail(exc)

    def _fail(self, exc: BaseException) -> None:
        if not self.failed:
            self.failed = True
            _LOG.warning("Could not write extracted top-list cache %s: %s", self.path, exc)
        self._buf.clear()
        self.abort()

    def add(self, name: str) -> None:
        if self.failed:
            return
        self._buf.append(name)
        if len(self._buf) >= _TOP_EXTRACTED_FLUSH:
            self._flush()

    def _flush(self) -> None:
        if self._buf and not self.failed:
            try:
                self._fh.write(("\n".join(self._buf) + "\n").encode("utf-8", "replace"))
            except OSError as exc:
                self._fail(exc)
                return
            self._buf.clear()

    def commit(self) -> None:
        if self.failed:
            return
        try:
            self._flush()
            if self.failed:
                return
            self._fh.close()
            _atomic_replace(self.tmp_path, self.path)
        except OSError as exc:
            self._fail(exc)

    def abort(self) -> None:
        try:
            self._fh.close()
        except OSError:
            pass
        try:
            self.tmp_path.unlink(missing_ok=True)
        except OSError:
            pass


def load_top_domains(
    source: str,
    base_dir: Path,
    *,
    timeout: int = 120,
    cache_dir: Path | None = None,
    cache_max_age_hours: float = 24.0,
    return_path: bool = False,
    needed: set[str] | None = None,
    confine: bool = True,
) -> set[str] | tuple[set[str], Path]:
    """Load a top-domains list (.txt, .csv, .gz, or .zip) from a local file or URL."""
    offline_dir = cache_dir if cache_dir is not None else _resolve_confined_path(
        base_dir, OFFLINE_CHECK_DIR_NAME, label="offlinecheck"
    )
    resolved_source = CISCO_TOP_1M_URL if source.strip().lower() in {"cisco", "auto"} else source.strip()
    downloaded_cache: Path | None = None
    if resolved_source.startswith(("http://", "https://")):
        offline_dir.mkdir(parents=True, exist_ok=True)
        download_dir = offline_dir / TOP_DOMAINS_DOWNLOAD_SUBDIR
        download_dir.mkdir(parents=True, exist_ok=True)
        parsed_url = urllib.parse.urlparse(resolved_source)
        url_name = Path(parsed_url.path).name or "top-1m.csv.zip"
        host_prefix = (parsed_url.hostname or "remote").replace(":", "_")
        cache_name = f"{host_prefix}_{url_name}"
        cache_path = _resolve_confined_path(download_dir, cache_name, label="top_domains_file")
        local_path = _download_top_domains_cached(
            resolved_source, cache_path, timeout=timeout, max_age_hours=cache_max_age_hours
        )
        downloaded_cache = local_path
    else:
        local_path = Path(resolved_source)
        if not local_path.is_absolute():
            candidate = base_dir / local_path
            if not candidate.is_file():
                offline_candidate = offline_dir / local_path
                if offline_candidate.is_file():
                    candidate = offline_candidate
            local_path = candidate
        if not local_path.is_file():
            raise FileNotFoundError(f"Top domains file not found: {local_path}")
        if confine and not local_path.resolve().is_relative_to(base_dir.resolve()):
            raise ValueError(f"Top domains file escapes the application directory: {local_path}")

    plausible_rows = 0
    extract_writer: _TopExtractedWriter | None = None

    def _extract_candidate(raw_val: str) -> str:
        val = raw_val.strip().strip('"').lower().rstrip(".")
        if val.startswith("https://"):
            val = val[8:].split("/", 1)[0].split(":", 1)[0].rstrip(".")
        elif val.startswith("http://"):
            val = val[7:].split("/", 1)[0].split(":", 1)[0].rstrip(".")
        return val

    def _parse_stream(line_iter: Iterable[str]) -> set[str]:
        nonlocal plausible_rows
        found: set[str] = set()
        valid = is_valid_domain
        domain_col_idx: int | None = None
        first_data_line = True
        for raw_line in line_iter:
            line = raw_line.strip()
            if not line or line[0] in ("#", "!", ";"):
                continue
            if "," in line:
                if '"' in line:
                    try:
                        parts = next(csv.reader([line]))
                    except csv.Error:
                        parts = line.split(",")
                else:
                    parts = line.split(",")
                if first_data_line:
                    first_data_line = False
                    lowered = [p.strip().strip('"').lower() for p in parts]
                    if "domain" in lowered:
                        domain_col_idx = lowered.index("domain")
                        continue
                    if "origin" in lowered:
                        domain_col_idx = lowered.index("origin")
                        continue
                if domain_col_idx is not None and domain_col_idx < len(parts):
                    cand = _extract_candidate(parts[domain_col_idx])
                elif len(parts) == 2:
                    cand = _extract_candidate(parts[1])
                else:
                    cand = ""
                    for p in parts:
                        c_try = _extract_candidate(p)
                        if valid(c_try):
                            cand = c_try
                            break
            else:
                first_data_line = False
                cand = _extract_candidate(line)
            if "." in cand:
                plausible_rows += 1
            if extract_writer is not None and cand:
                extract_writer.add(cand)
            if needed is not None:
                if cand in needed:
                    found.add(cand)
            elif valid(cand):
                found.add(cand)
        return found

    def _read_all() -> set[str]:
        suffix = local_path.suffix.lower()
        with local_path.open("rb") as probe_fh:
            magic = probe_fh.read(4)
        is_zip = suffix == ".zip" or magic.startswith(b"PK\x03\x04")
        is_gz = suffix == ".gz" or magic.startswith(b"\x1f\x8b")
        if is_zip:
            with zipfile.ZipFile(local_path, "r") as zf:
                candidates = [
                    info
                    for info in zf.infolist()
                    if not info.is_dir()
                    and not info.filename.endswith("/")
                    and "__MACOSX/" not in info.filename
                    and not Path(info.filename).name.startswith(".")
                ]
                if not candidates:
                    raise ValueError(f"Top domains zip archive is empty: {local_path}")
                text_candidates = [
                    info
                    for info in candidates
                    if Path(info.filename).suffix.lower() in {".csv", ".txt"}
                ]
                pool = text_candidates or candidates
                chosen = max(pool, key=lambda info: info.file_size)
                with zf.open(chosen, "r") as member:
                    with io.TextIOWrapper(member, encoding="utf-8-sig", errors="replace") as text_fh:
                        return _parse_stream(text_fh)
        if is_gz:
            with gzip.open(local_path, "rt", encoding="utf-8-sig", errors="replace") as gz:
                return _parse_stream(gz)
        with local_path.open("r", encoding="utf-8-sig", errors="replace") as fh:
            return _parse_stream(fh)

    extracted_path: Path | None = None
    extracted_header = b""
    if needed is not None:
        try:
            extracted_path = _top_extracted_path(offline_dir, local_path)
            extracted_header = _top_extracted_header(local_path)
        except OSError:
            extracted_path = None
        if extracted_path is not None:
            cached = _read_top_extracted(extracted_path, extracted_header, needed)
            if cached is not None:
                return (cached, local_path.resolve()) if return_path else cached
            try:
                extract_writer = _TopExtractedWriter(extracted_path, extracted_header)
            except OSError as exc:
                _LOG.debug("Could not create extracted top-list cache %s: %s", extracted_path, exc)
                extract_writer = None

    try:
        parsed = _read_all()
        if downloaded_cache is not None and plausible_rows == 0:
            raise ValueError(f"Top domains download contained no domain rows: {downloaded_cache.name}")
    except (zipfile.BadZipFile, zlib.error, EOFError, ValueError, OSError):
        if extract_writer is not None:
            extract_writer.abort()
        for stale_path in (extracted_path, downloaded_cache):
            if stale_path is None:
                continue
            try:
                stale_path.unlink(missing_ok=True)
            except OSError as unlink_exc:
                _LOG.warning("Could not delete %s: %s", stale_path, unlink_exc)
        raise
    except BaseException:
        if extract_writer is not None:
            extract_writer.abort()
        raise
    if extract_writer is not None:
        extract_writer.commit()
    return (parsed, local_path.resolve()) if return_path else parsed


def partition_known_alive_domains(
    domains: list[str], top_domains: set[str]
) -> tuple[list[str], list[str]]:
    """Split domains into (matched_in_top_list, remaining_for_dns_check)."""
    if not top_domains or not domains:
        return [], domains

    known_alive: list[str] = []
    needs_dns: list[str] = []
    for domain in domains:
        if domain in top_domains:
            known_alive.append(domain)
            continue
        last_dot = domain.rfind(".")
        dot = domain.find(".")
        matched = False
        while 0 <= dot < last_dot:
            if domain[dot + 1:] in top_domains:
                matched = True
                break
            dot = domain.find(".", dot + 1)
        if matched:
            known_alive.append(domain)
        else:
            needs_dns.append(domain)
    return known_alive, needs_dns


_DNS_HEADER_TAIL = b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
_DNS_TAIL_A = b"\x00\x00\x01\x00\x01"
_DNS_TAIL_AAAA = b"\x00\x00\x1c\x00\x01"


def build_dns_query(domain: str, tx_id: int, qtype: int = DNS_QTYPE_A) -> bytes:
    """Build a minimal RFC 1035 DNS query packet."""
    raw = domain.encode("ascii")
    labels = b"".join(len(part).to_bytes(1, "big") + part for part in raw.split(b"."))
    if qtype == DNS_QTYPE_A:
        tail = _DNS_TAIL_A
    elif qtype == DNS_QTYPE_AAAA:
        tail = _DNS_TAIL_AAAA
    else:
        tail = struct.pack("!HH", qtype, 1)
    return tx_id.to_bytes(2, "big") + _DNS_HEADER_TAIL + labels + tail


def parse_dns_response(data: bytes) -> tuple[int, int, int]:
    """Return (tx_id, rcode, ancount) from a DNS response packet."""
    if len(data) < 12:
        raise ValueError("Truncated DNS response")
    tx_id, flags, _qdcount, ancount, _nscount, _arcount = struct.unpack(
        "!HHHHHH", data[:12]
    )
    if not flags & DNS_FLAG_QR:
        raise ValueError("Not a DNS response")
    rcode = flags & 0x0F
    if flags & DNS_FLAG_TC and ancount == 0 and rcode == 0:
        rcode = 2
    return tx_id, rcode, ancount


def _question_matches(data: bytes, expected_question: bytes) -> bool:
    """Check that a response echoes the question we asked (case-insensitively)."""
    slice_ = data[12 : 12 + len(expected_question)]
    if slice_ == expected_question:
        return True
    return slice_.lower() == expected_question.lower()


def _judge_a(rcode: int, ancount: int) -> str:
    """Classify an A answer as 'alive', 'dead', 'nodata' (ask AAAA next) or 'error'."""
    if rcode == 0 and ancount > 0:
        return "alive"
    if rcode == 3:
        return "dead"
    if rcode == 0:
        return "nodata"
    return "error"


def _judge_aaaa(
    rcode: int, ancount: int, keep_on_error: bool, drop_nodata: bool
) -> tuple[bool, bool]:
    """Final verdict after an A query returned NODATA. Returns (keep, errored)."""
    if rcode == 0 and ancount > 0:
        return True, False
    if rcode == 3:
        return False, False
    if rcode == 0:
        return (not drop_nodata), False
    return keep_on_error, True


def _probe_udp_dns_detail(dns_server: str, timeout: float = 2.0, port: int = 53) -> tuple[bool, str]:
    """Return (answered, reason) for a direct UDP query to dns_server:port."""
    try:
        infos = socket.getaddrinfo(dns_server, port, type=socket.SOCK_DGRAM)
    except OSError as exc:
        return False, f"address error ({exc.__class__.__name__})"
    family, socktype, proto, _canon, sockaddr = infos[0]
    reason = "timeout"
    for _ in range(2):
        tx_id = random.randint(1, 65535)
        packet = build_dns_query("cloudflare.com", tx_id, DNS_QTYPE_A)
        try:
            sock = socket.socket(family, socktype, proto)
        except OSError as exc:
            return False, f"socket error ({exc.__class__.__name__})"
        try:
            sock.settimeout(timeout)
            sock.sendto(packet, sockaddr)
            data, _ = sock.recvfrom(512)
            resp_id, rcode, _ = parse_dns_response(data)
            if resp_id == tx_id and rcode == 0:
                return True, "ok"
            reason = f"rcode {rcode}" if resp_id == tx_id else "mismatched reply"
        except TimeoutError:
            reason = "timeout"
        except OSError as exc:
            reason = exc.__class__.__name__
        except ValueError:
            reason = "malformed reply"
        finally:
            sock.close()
    return False, reason


def probe_udp_dns(dns_server: str, timeout: float = 2.0, port: int = 53) -> bool:
    """Check whether direct UDP queries to dns_server:port succeed (IPv4 or IPv6)."""
    return _probe_udp_dns_detail(dns_server, timeout=timeout, port=port)[0]


def _probe_udp_resolvers(
    servers: list[str], *, timeout: float, port: int
) -> tuple[bool, str, Counter[str]]:
    """Probe servers in parallel and return (any_answered, summary, failure_reasons)."""
    if not servers:
        return False, "no resolvers configured", Counter()
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=min(64, len(servers)))
    try:
        futs = {pool.submit(_probe_udp_dns_detail, srv, timeout=timeout, port=port): srv for srv in servers}
        failures: Counter[str] = Counter()
        for fut in concurrent.futures.as_completed(futs):
            try:
                ok, reason = fut.result()
            except Exception as exc:
                ok, reason = False, exc.__class__.__name__
            if ok:
                return True, f"{futs[fut]} answered", failures
            failures[reason] += 1
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    summary = f"0/{len(servers)} resolvers answered; failures: " + ", ".join(
        f"{reason} x{n}" for reason, n in failures.most_common()
    )
    return False, summary, failures


class _UdpDnsProtocol(asyncio.DatagramProtocol):
    def __init__(self, pending: dict[int, tuple[asyncio.Future, bytes]]) -> None:
        self.pending = pending
        self.transport: asyncio.DatagramTransport | None = None
        self.sent = 0
        self.timeouts = 0
        self.send_errors = 0
        self.rcodes: Counter[int] = Counter()

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]

    def datagram_received(self, data: bytes, addr: tuple[str, int]) -> None:
        try:
            tx_id, rcode, ancount = parse_dns_response(data)
        except ValueError:
            return
        entry = self.pending.get(tx_id)
        if entry is None:
            return
        fut, question = entry
        # Ignore stale replies from reused transaction IDs.
        if not _question_matches(data, question):
            return
        self.pending.pop(tx_id, None)
        if not fut.done():
            self.rcodes[rcode] += 1
            fut.set_result((rcode, ancount))

    def error_received(self, exc: Exception) -> None:
        pass


async def _udp_query_once(
    protocol: _UdpDnsProtocol,
    pending: dict[int, tuple[asyncio.Future, bytes]],
    loop: asyncio.AbstractEventLoop,
    domain: str,
    qtype: int,
    timeout: float,
    expiry_queue: deque[tuple[float, int, asyncio.Future]] | None = None,
) -> tuple[int, int] | None:
    """Send one UDP DNS query and await (rcode, ancount), or None on timeout."""
    if protocol.transport is None:
        return None
    counter = getattr(protocol, "_next_tx_id", random.randint(1, 65535))
    tx_id = None
    for _ in range(65535):
        counter = (counter % 65535) + 1
        if counter not in pending:
            tx_id = counter
            break
    protocol._next_tx_id = counter  # type: ignore[attr-defined]
    if tx_id is None:
        return None

    try:
        packet = build_dns_query(domain, tx_id, qtype)
    except UnicodeEncodeError:
        return None

    fut = loop.create_future()
    pending[tx_id] = (fut, packet[12:])
    res: tuple[int, int] | None
    try:
        protocol.transport.sendto(packet)
        protocol.sent += 1
        if expiry_queue is not None:
            expiry_queue.append((loop.time() + timeout, tx_id, fut))
            res = await fut
        else:
            res = await asyncio.wait_for(fut, timeout=timeout)
    except asyncio.TimeoutError:
        res = None
    except OSError:
        protocol.send_errors += 1
        return None
    finally:
        pending.pop(tx_id, None)
    if res is None:
        protocol.timeouts += 1
    return res


_RCODE_NAMES = {0: "noerror", 1: "formerr", 2: "servfail", 3: "nxdomain", 4: "notimp", 5: "refused"}


def _log_resolver_stats(label: str, protocols_by_server: dict[str, list[_UdpDnsProtocol]]) -> None:
    """Log one line per resolver: queries sent and how they were answered."""
    for srv, protos in protocols_by_server.items():
        sent = sum(p.sent for p in protos)
        if not sent:
            continue
        rcodes: Counter[int] = Counter()
        for p in protos:
            rcodes.update(p.rcodes)
        parts = [f"{_RCODE_NAMES.get(code, f'rcode{code}')}={n}" for code, n in sorted(rcodes.items())]
        timeouts = sum(p.timeouts for p in protos)
        send_errors = sum(p.send_errors for p in protos)
        _LOG.info(
            "%s resolver %s: sent=%d %s timeouts=%d%s",
            label, srv, sent, " ".join(parts) or "answers=0", timeouts,
            f" send_errors={send_errors}" if send_errors else "",
        )


async def _query_with_retry(
    protocol: _UdpDnsProtocol,
    pending: dict[int, tuple[asyncio.Future, bytes]],
    loop: asyncio.AbstractEventLoop,
    domain: str,
    qtype: int,
    timeout: float,
    retries: int = 0,
    expiry_queue: deque[tuple[float, int, asyncio.Future]] | None = None,
    rate_acquire=None,
) -> tuple[int, int] | None:
    for _ in range(max(0, retries) + 1):
        if rate_acquire is not None:
            await rate_acquire()
        res = await _udp_query_once(
            protocol, pending, loop, domain, qtype, timeout, expiry_queue=expiry_queue
        )
        if res is not None:
            return res
    return None


async def _check_domain_udp(
    protocol: _UdpDnsProtocol,
    pending: dict[int, tuple[asyncio.Future, bytes]],
    loop: asyncio.AbstractEventLoop,
    domain: str,
    timeout: float,
    keep_on_error: bool,
    drop_nodata: bool,
    retries: int = 0,
    expiry_queue: deque[tuple[float, int, asyncio.Future]] | None = None,
    rate_acquire=None,
) -> tuple[bool, bool, bool]:
    """Return (keep, errored, is_nxdomain) for one domain."""
    res = await _query_with_retry(
        protocol,
        pending,
        loop,
        domain,
        DNS_QTYPE_A,
        timeout,
        retries=retries,
        expiry_queue=expiry_queue,
        rate_acquire=rate_acquire,
    )
    if res is None:
        return keep_on_error, True, False

    verdict = _judge_a(*res)
    if verdict == "alive":
        return True, False, False
    if verdict == "dead":
        return False, False, True
    if verdict == "error":
        return keep_on_error, True, False
    if not drop_nodata:
        return True, False, False

    res_aaaa = await _query_with_retry(
        protocol,
        pending,
        loop,
        domain,
        DNS_QTYPE_AAAA,
        timeout,
        retries=retries,
        expiry_queue=expiry_queue,
        rate_acquire=rate_acquire,
    )
    if res_aaaa is None:
        return keep_on_error, True, False
    keep6, err6 = _judge_aaaa(res_aaaa[0], res_aaaa[1], keep_on_error, drop_nodata)
    return keep6, err6, (not keep6 and not err6)


async def _resolver_responds(
    protocol: _UdpDnsProtocol,
    pending: dict[int, tuple[asyncio.Future, bytes]],
    loop: asyncio.AbstractEventLoop,
    timeout: float,
) -> bool:
    """Return True if a resolver gives a usable answer (NOERROR/NXDOMAIN) within two attempts."""
    for _ in range(2):
        res = await _udp_query_once(protocol, pending, loop, "cloudflare.com", DNS_QTYPE_A, timeout)
        if res is not None and res[0] in (0, 3):
            return True
    return False


def _has_dead_apex(domain: str, dead_apexes: set[str]) -> bool:
    if not dead_apexes:
        return False
    last_dot = domain.rfind(".")
    dot = domain.find(".")
    while 0 <= dot < last_dot:
        if domain[dot + 1:] in dead_apexes:
            return True
        dot = domain.find(".", dot + 1)
    return False


async def _filter_dead_domains_udp_async(
    domains: list[str],
    *,
    dns_server: str,
    fallback_server: str | None = None,
    dns_resolvers: list[str] | None = None,
    failover_threshold: int = 3,
    dns_port: int = 53,
    concurrency: int,
    timeout: float,
    retries: int = 0,
    keep_on_error: bool,
    drop_nodata: bool = False,
    confirm_dead_count: int = 1,
    query_delay_ms: float = 0.0,
    max_domains_per_sec: float = 0.0,
    enable_apex_short_circuit: bool = True,
    errored_out: list[str] | None = None,
    on_verified: Callable[[list[str]], None] | None = None,
    nx_votes_out: dict[str, set[str]] | None = None,
) -> tuple[list[str], int]:
    """Check domains via async UDP with multi-resolver spreading and apex short-circuiting."""
    loop = asyncio.get_running_loop()
    if max_domains_per_sec > 0:
        capped = max(16, int(max_domains_per_sec))
        if concurrency > capped:
            _LOG.info(
                "DNS concurrency capped from %d to %d to match the %g/s rate limit",
                concurrency, capped, max_domains_per_sec,
            )
            concurrency = capped
    servers: list[str] = []
    for candidate in (dns_resolvers or [dns_server, fallback_server]):
        if candidate and candidate not in servers:
            servers.append(candidate)

    socket_count = min(16, max(1, (concurrency + 249) // 250))
    pools: dict[str, list[tuple[asyncio.DatagramTransport, _UdpDnsProtocol, dict[int, tuple[asyncio.Future, bytes]]]]] = {}
    usable_servers: list[str] = []
    for srv in servers:
        srv_eps = []
        try:
            for _ in range(socket_count):
                pend: dict[int, tuple[asyncio.Future, bytes]] = {}
                tr, pr = await loop.create_datagram_endpoint(
                    lambda p=pend: _UdpDnsProtocol(p),
                    remote_addr=(srv, dns_port),
                )
                srv_eps.append((tr, pr, pend))
            pools[srv] = srv_eps
            usable_servers.append(srv)
        except OSError as exc:
            for tr, _pr, _pend in srv_eps:
                tr.close()
            if srv == dns_server and not usable_servers:
                raise
            print(
                f"  {UI.yellow('[WARN]')} Could not open UDP socket for DNS '{srv}': {exc}",
                file=sys.stderr,
            )
    servers = usable_servers
    if not servers:
        raise RuntimeError("Could not open a UDP socket for any configured DNS resolver.")
    dropped_protocols: dict[str, list[_UdpDnsProtocol]] = {}

    if len(servers) > 1:
        probe_timeout = max(0.5, min(timeout, 2.0))
        probe_ok = await asyncio.gather(
            *(_resolver_responds(pools[s][0][1], pools[s][0][2], loop, probe_timeout) for s in servers)
        )
        responsive = [s for s, ok in zip(servers, probe_ok) if ok]
        if not responsive:
            _LOG.warning(
                "No DNS resolver answered the startup probe; keeping all %d configured resolvers",
                len(servers),
            )
        elif len(responsive) < len(servers):
            dropped = [s for s in servers if s not in responsive]
            for s in dropped:
                dropped_protocols[s] = [pr for _tr, pr, _pend in pools[s]]
                for tr, _pr, _pend in pools[s]:
                    tr.close()
                del pools[s]
            _LOG.warning(
                "Dropped %d/%d unresponsive DNS resolver(s): %s",
                len(dropped), len(servers), ", ".join(dropped),
            )
            print(
                f"  {UI.yellow('[WARN]')} Skipping {len(dropped)} unresponsive DNS resolver(s): "
                f"{', '.join(dropped)}",
                file=sys.stderr,
            )
            servers = responsive
        _LOG.info("Using %d DNS resolver(s) after startup probe", len(servers))

    total = len(domains)
    alive_set: set[str] = set()
    errored_set: set[str] = set()
    dead_apexes: set[str] = set()
    verified_buf: list[str] = []
    checked = 0
    errors = 0
    queries_issued = 0
    started = time.monotonic()

    def _flush_verified() -> None:
        if on_verified is None or not verified_buf:
            return
        batch = list(verified_buf)
        verified_buf.clear()
        try:
            on_verified(batch)
        except Exception:
            _LOG.exception("DNS verified-domain callback failed")

    apex_candidates_set: set[str] = set()
    apex_phase: list[str] = []
    if enable_apex_short_circuit and total > 1:
        domain_set = set(domains)
        for d in domains:
            last_dot = d.rfind(".")
            dot = d.find(".")
            while 0 <= dot < last_dot:
                parent = d[dot + 1:]
                if parent in domain_set:
                    apex_candidates_set.add(parent)
                dot = d.find(".", dot + 1)
        del domain_set
        if apex_candidates_set:
            apex_phase = sorted(apex_candidates_set, key=lambda d: d.count("."))
    child_count = total - len(apex_phase)

    srv_errors: dict[str, int] = {s: 0 for s in servers}
    cooldown_until: dict[str, float] = {s: 0.0 for s in servers}
    cooldown_seconds = 5.0
    last_progress = started
    min_slot_interval = (1.0 / max_domains_per_sec) if max_domains_per_sec > 0 else 0.0
    next_slot = loop.time() + min_slot_interval

    async def _rate_acquire() -> None:
        nonlocal next_slot, queries_issued
        queries_issued += 1
        if min_slot_interval > 0.0:
            slot_now = loop.time()
            if next_slot > slot_now:
                wait_s = next_slot - slot_now
                next_slot += min_slot_interval
                await asyncio.sleep(wait_s)
            else:
                next_slot = slot_now + min_slot_interval
        if query_delay_ms > 0:
            await asyncio.sleep(query_delay_ms / 1000.0)

    rr_idx = 0

    def _pick_server() -> str:
        nonlocal rr_idx
        now = time.monotonic()
        ready = [s for s in servers if cooldown_until[s] <= now]
        pool_list = ready if ready else servers
        srv = pool_list[rr_idx % len(pool_list)]
        rr_idx += 1
        return srv

    async def _run_batch(batch_iter, batch_len: int, *, record_dead_apex: bool) -> None:
        nonlocal checked, errors, last_progress
        if batch_len <= 0:
            return
        expiry_queue: deque[tuple[float, int, asyncio.Future]] = deque()
        batch_done = False

        async def _timeout_sweeper() -> None:
            sweep_interval = min(0.05, max(0.005, timeout / 4.0))
            while not batch_done:
                now = loop.time()
                while expiry_queue and expiry_queue[0][0] <= now:
                    _deadline, _tx_id, fut = expiry_queue.popleft()
                    if not fut.done():
                        fut.set_result(None)
                await asyncio.sleep(sweep_interval)

        async def worker(worker_idx: int) -> None:
            nonlocal checked, errors, last_progress
            sock_idx = worker_idx % socket_count
            for domain in batch_iter:
                if dead_apexes and _has_dead_apex(domain, dead_apexes):
                    checked += 1
                    if checked == total or (checked & 255) == 0:
                        now = time.monotonic()
                        if checked == total or now - last_progress >= 0.25:
                            last_progress = now
                            render_progress_bar(
                                checked, total, len(alive_set), checked - len(alive_set), now - started
                            )
                    continue

                srv_used = _pick_server()
                _tr, protocol, pending = pools[srv_used][sock_idx]
                keep, errored, is_nx = await _check_domain_udp(
                    protocol,
                    pending,
                    loop,
                    domain,
                    timeout,
                    keep_on_error,
                    drop_nodata,
                    retries=retries,
                    expiry_queue=expiry_queue,
                    rate_acquire=_rate_acquire,
                )
                if errored and len(servers) > 1:
                    srv_errors[srv_used] += 1
                    if failover_threshold > 0 and srv_errors[srv_used] >= failover_threshold:
                        srv_errors[srv_used] = 0
                        cooldown_until[srv_used] = time.monotonic() + cooldown_seconds
                    alt_first = _pick_server()
                    if alt_first != srv_used:
                        srv_used = alt_first
                        _tr, protocol, pending = pools[srv_used][sock_idx]
                        keep, errored, is_nx = await _check_domain_udp(
                            protocol,
                            pending,
                            loop,
                            domain,
                            timeout,
                            keep_on_error,
                            drop_nodata,
                            retries=0,
                            expiry_queue=expiry_queue,
                            rate_acquire=_rate_acquire,
                        )
                if errored:
                    errors += 1
                    if failover_threshold > 0 and len(servers) > 1:
                        srv_errors[srv_used] += 1
                        if srv_errors[srv_used] >= failover_threshold:
                            srv_errors[srv_used] = 0
                            cooldown_until[srv_used] = time.monotonic() + cooldown_seconds
                else:
                    srv_errors[srv_used] = 0

                nx_groups: set[str] | None = ({_resolver_group(srv_used)} if is_nx and nx_votes_out is not None else None)
                # Confirm dead domains against distinct resolvers before dropping.
                required_confirms = min(max(1, confirm_dead_count), len(servers))
                if not keep and not errored and required_confirms > 1:
                    needed_confirms = required_confirms - 1
                    start_idx = servers.index(srv_used) if srv_used in servers else 0
                    ordered_alts = [
                        servers[(start_idx + offset) % len(servers)]
                        for offset in range(1, len(servers))
                    ]
                    now_cd = time.monotonic()
                    ready_alts = [s for s in ordered_alts if cooldown_until[s] <= now_cd]
                    cooling_alts = [s for s in ordered_alts if cooldown_until[s] > now_cd]
                    candidates = (ready_alts + cooling_alts)[: needed_confirms + 2]
                    confirmed = 0
                    for alt_srv in candidates:
                        _atr, alt_proto, alt_pend = pools[alt_srv][sock_idx]
                        alt_keep, alt_err, alt_nx = await _check_domain_udp(
                            alt_proto,
                            alt_pend,
                            loop,
                            domain,
                            timeout,
                            keep_on_error,
                            drop_nodata,
                            retries=retries,
                            expiry_queue=expiry_queue,
                            rate_acquire=_rate_acquire,
                        )
                        if alt_err:
                            errors += 1
                            if failover_threshold > 0 and len(servers) > 1:
                                srv_errors[alt_srv] += 1
                                if srv_errors[alt_srv] >= failover_threshold:
                                    srv_errors[alt_srv] = 0
                                    cooldown_until[alt_srv] = time.monotonic() + cooldown_seconds
                            continue
                        srv_errors[alt_srv] = 0
                        if alt_keep:
                            keep = True
                            is_nx = False
                            confirmed = needed_confirms
                            break
                        confirmed += 1
                        if nx_groups is not None and alt_nx:
                            nx_groups.add(_resolver_group(alt_srv))
                        is_nx = is_nx and alt_nx
                        if confirmed >= needed_confirms:
                            break
                    if keep or confirmed >= needed_confirms:
                        errored = False
                    elif keep_on_error:
                        keep = True
                        is_nx = False
                        errored = True
                    else:
                        errored = confirmed == 0
                        if confirmed == 0:
                            is_nx = False

                if keep:
                    alive_set.add(domain)
                    if on_verified is not None and not errored:
                        verified_buf.append(domain)
                        if len(verified_buf) >= DNS_VERIFIED_FLUSH_SIZE:
                            _flush_verified()
                if errored:
                    errored_set.add(domain)
                if is_nx and not keep and not errored and nx_votes_out is not None and nx_groups:
                    nx_votes_out[domain] = nx_groups
                if is_nx and record_dead_apex:
                    dead_apexes.add(domain)

                checked += 1
                if checked == total or (checked & 255) == 0:
                    now = time.monotonic()
                    if checked == total or now - last_progress >= 0.25:
                        last_progress = now
                        render_progress_bar(
                            checked, total, len(alive_set), checked - len(alive_set), now - started
                        )

        worker_count = min(max(1, concurrency), batch_len)
        sweeper_task = asyncio.create_task(_timeout_sweeper())
        try:
            await asyncio.gather(*(worker(i) for i in range(worker_count)))
        finally:
            batch_done = True
            sweeper_task.cancel()
            try:
                await sweeper_task
            except asyncio.CancelledError:
                pass

    try:
        if apex_phase:
            await _run_batch(iter(apex_phase), len(apex_phase), record_dead_apex=True)
            apex_phase.clear()
            await _run_batch(
                (d for d in domains if d not in apex_candidates_set),
                child_count,
                record_dead_apex=False,
            )
        else:
            await _run_batch(iter(domains), total, record_dead_apex=False)
    finally:
        _flush_verified()
        apex_candidates_set.clear()
        dead_apexes.clear()
        stats_protocols = {srv: [pr for _tr, pr, _p in eps] for srv, eps in pools.items()}
        stats_protocols.update(dropped_protocols)
        _log_resolver_stats("UDP DNS", stats_protocols)
        for srv_eps in pools.values():
            for tr, _pr, _pend in srv_eps:
                tr.close()
        if total > 0:
            _LOG.info(
                "UDP DNS batch finished in %.2fs: %d domains checked, %d queries issued (%.2f queries/domain)",
                time.monotonic() - started, total, queries_issued, queries_issued / total,
            )

    if errored_out is not None:
        errored_out.clear()
        errored_out.extend(d for d in domains if d in errored_set)
    return [d for d in domains if d in alive_set], (len(errored_set) if keep_on_error else 0)

# Group public resolvers by operator so dead re-checks require independent providers.
_RESOLVER_PROVIDER_NETWORKS: tuple[tuple[str, str], ...] = (
    ("1.1.1.0/24", "cloudflare"), ("1.0.0.0/24", "cloudflare"), ("2606:4700:4700::/48", "cloudflare"),
    ("8.8.8.0/24", "google"), ("8.8.4.0/24", "google"), ("2001:4860:4860::/48", "google"),
    ("9.9.9.0/24", "quad9"), ("149.112.112.0/24", "quad9"), ("2620:fe::/48", "quad9"),
    ("94.140.14.0/24", "adguard"), ("94.140.15.0/24", "adguard"), ("2a10:50c0::/32", "adguard"),
    ("45.90.28.0/24", "nextdns"), ("45.90.30.0/24", "nextdns"), ("2a07:a8c0::/31", "nextdns"),
    ("208.67.222.0/24", "opendns"), ("208.67.220.0/24", "opendns"), ("2620:119::/32", "opendns"),
    ("77.88.8.0/24", "yandex"), ("2a02:6b8::/32", "yandex"),
    ("84.200.69.0/24", "dnswatch"), ("84.200.70.0/24", "dnswatch"), ("2001:1608:10::/48", "dnswatch"),
    ("64.6.64.0/24", "verisign"), ("64.6.65.0/24", "verisign"), ("2620:74:1b::/48", "verisign"),
    ("209.244.0.0/24", "lumen"), ("4.2.2.0/24", "lumen"),
    ("74.82.42.42/32", "hurricane-electric"), ("2001:470:20::/48", "hurricane-electric"),
    ("8.26.56.0/24", "comodo"), ("8.20.247.0/24", "comodo"),
    ("185.228.168.0/24", "cleanbrowsing"), ("185.228.169.0/24", "cleanbrowsing"),
    ("2a0d:2a00::/32", "cleanbrowsing"),
    ("76.76.2.0/24", "controld"), ("76.76.10.0/24", "controld"), ("2606:1a40::/32", "controld"),
    ("194.242.2.0/24", "mullvad"), ("2a07:e340::/32", "mullvad"),
)
_RESOLVER_PROVIDER_NETS = tuple(
    (ipaddress.ip_network(net), name) for net, name in _RESOLVER_PROVIDER_NETWORKS
)


@functools.lru_cache(maxsize=256)
def _resolver_host_address(host: str) -> str | None:
    """Return the first address a resolver host name points to, or None if it does not resolve."""
    try:
        infos = socket.getaddrinfo(host, 53, type=socket.SOCK_DGRAM)
    except (OSError, UnicodeError):
        return None
    return str(infos[0][4][0]) if infos else None


def _resolver_group(server: str) -> str:
    """Return the operator of a resolver (well-known networks, else its /16 or /32)."""
    text = server.strip().lower()
    try:
        ip = ipaddress.ip_address(text.split("%", 1)[0])
    except ValueError:
        address = _resolver_host_address(text)
        if address is None:
            return text
        try:
            ip = ipaddress.ip_address(address.split("%", 1)[0])
        except ValueError:
            return text
    for net, name in _RESOLVER_PROVIDER_NETS:
        if ip.version == net.version and ip in net:
            return name
    prefix_len = 16 if ip.version == 4 else 32
    return str(ipaddress.ip_network(f"{ip}/{prefix_len}", strict=False))


async def _confirm_dead_domains_udp_async(
    domains: list[str],
    *,
    resolvers: list[str],
    dns_port: int = 53,
    timeout: float,
    required_resolvers: int = DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS,
    max_queries_per_sec: float = 0.0,
    concurrency: int = 16,
    query_delay_ms: float = 0.0,
    drop_nodata: bool = False,
    probe_domain: str = DNS_RECHECK_PROBE_DOMAIN,
    reprobe_seconds: float = DNS_RECHECK_REPROBE_SECONDS,
    results: dict | None = None,
    on_checkpoint: Callable[[list[str], list[str]], None] | None = None,
    checkpoint_seconds: float = DNS_RECHECK_CHECKPOINT_SECONDS,
    prior_nx_groups: dict[str, set[str]] | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """Re-check domains the main pass found dead across independent DNS providers."""
    loop = asyncio.get_running_loop()
    required = max(1, int(required_resolvers))
    if results is None:
        results = {}
    confirmed: set[str] = results.setdefault("dead", set())
    alive: set[str] = results.setdefault("alive", set())
    results.setdefault("queries", 0)
    results.setdefault("skipped", "")
    results.setdefault("starved", 0)

    servers: list[str] = []
    for srv in resolvers:
        if srv and srv not in servers:
            servers.append(srv)
    groups = {srv: _resolver_group(srv) for srv in servers}
    if not domains:
        return [], [], []
    if len(set(groups.values())) < required:
        results["skipped"] = (
            f"only {len(set(groups.values()))} different DNS provider(s) are configured "
            f"and {required} are needed"
        )
        return [], [], list(domains)
    if max_queries_per_sec > 0:
        concurrency = min(concurrency, max(16, int(max_queries_per_sec)))
    concurrency = max(1, min(concurrency, len(domains)))

    endpoints: dict[str, tuple[asyncio.DatagramTransport, _UdpDnsProtocol, dict]] = {}
    for srv in servers:
        pend: dict[int, tuple[asyncio.Future, bytes]] = {}
        try:
            tr, pr = await loop.create_datagram_endpoint(
                lambda p=pend: _UdpDnsProtocol(p), remote_addr=(srv, dns_port)
            )
        except OSError as exc:
            _LOG.warning("Dead re-check: could not open UDP socket for %s: %s", srv, exc)
            continue
        endpoints[srv] = (tr, pr, pend)
    servers = [s for s in servers if s in endpoints]

    min_slot_interval = (1.0 / max_queries_per_sec) if max_queries_per_sec > 0 else 0.0
    next_slot = loop.time()

    async def _rate_acquire() -> None:
        nonlocal next_slot
        results["queries"] += 1
        if min_slot_interval > 0.0:
            now = loop.time()
            if next_slot > now:
                wait_s = next_slot - now
                next_slot += min_slot_interval
                await asyncio.sleep(wait_s)
            else:
                next_slot = now + min_slot_interval
        if query_delay_ms > 0:
            await asyncio.sleep(query_delay_ms / 1000.0)

    async def _query(srv: str, name: str) -> tuple[int, int] | None:
        await _rate_acquire()
        _tr, proto, pend = endpoints[srv]
        return await _udp_query_once(proto, pend, loop, name, DNS_QTYPE_A, timeout)

    responsive: set[str] = set()
    timeouts_in_row: dict[str, int] = {s: 0 for s in servers}
    last_probe = -1e18
    probe_lock = asyncio.Lock()

    async def _probe(srv: str) -> bool:
        res = await _query(srv, probe_domain)
        return res is not None and res[0] == 0 and res[1] > 0

    async def _refresh_responsive(min_age: float) -> None:
        nonlocal responsive, last_probe
        async with probe_lock:
            if loop.time() - last_probe < min_age:
                return
            ok = await asyncio.gather(*(_probe(s) for s in servers))
            responsive = {s for s, good in zip(servers, ok) if good}
            for s in responsive:
                timeouts_in_row[s] = 0
            last_probe = loop.time()

    max_queries_per_domain = required + DNS_RECHECK_EXTRA_QUERIES_PER_DOMAIN
    rr_idx = 0

    def _candidates(tried: set[str], used_groups: set[str]) -> list[str]:
        return [s for s in servers if s in responsive and s not in tried and groups[s] not in used_groups]

    async def _check(domain: str) -> str:
        """Return 'dead', 'alive' or 'unconfirmed'."""
        nonlocal rr_idx
        tried: set[str] = set()
        used_groups: set[str] = set(prior_nx_groups.get(domain, ())) if prior_nx_groups else set()
        nx_votes = len(used_groups)
        queries = 0
        while nx_votes < required and queries < max_queries_per_domain:
            if loop.time() - last_probe >= reprobe_seconds:
                await _refresh_responsive(reprobe_seconds)
            needed = required - nx_votes
            cands = _candidates(tried, used_groups)
            if len({groups[s] for s in cands}) < needed:
                untried = {groups[s] for s in servers if s not in tried and groups[s] not in used_groups}
                if len(untried) < needed:
                    return "unconfirmed"
                await _refresh_responsive(min(5.0, reprobe_seconds))
                cands = _candidates(tried, used_groups)
                if len({groups[s] for s in cands}) < needed:
                    results["starved"] += 1
                    return "unconfirmed"
            srv = cands[rr_idx % len(cands)]
            rr_idx += 1
            tried.add(srv)
            res = await _query(srv, domain)
            queries += 1
            if res is None:
                timeouts_in_row[srv] += 1
                if timeouts_in_row[srv] >= DNS_RECHECK_MAX_CONSECUTIVE_TIMEOUTS:
                    responsive.discard(srv)
                continue
            timeouts_in_row[srv] = 0
            rcode, ancount = res
            if rcode == 3:
                nx_votes += 1
                used_groups.add(groups[srv])
                continue
            if rcode == 0:
                if ancount > 0 or not drop_nodata:
                    return "alive"
                return "unconfirmed"
            used_groups.add(groups[srv])
        return "dead" if nx_votes >= required else "unconfirmed"

    queue: deque[str] = deque(domains)
    total = len(domains)
    checked = 0
    started = time.monotonic()
    last_progress = started
    last_checkpoint = started
    new_dead: list[str] = []
    new_alive: list[str] = []

    def _checkpoint() -> None:
        nonlocal new_dead, new_alive, last_checkpoint
        last_checkpoint = time.monotonic()
        if on_checkpoint is None or not (new_dead or new_alive):
            return
        batch_dead, batch_alive = new_dead, new_alive
        new_dead, new_alive = [], []
        try:
            on_checkpoint(batch_dead, batch_alive)
        except Exception:
            _LOG.exception("Dead re-check: saving progress failed")

    async def worker() -> None:
        nonlocal checked, last_progress
        while queue:
            domain = queue.popleft()
            verdict = await _check(domain)
            if verdict == "dead":
                confirmed.add(domain)
                new_dead.append(domain)
            elif verdict == "alive":
                alive.add(domain)
                new_alive.append(domain)
            checked += 1
            now = time.monotonic()
            if checked == total or now - last_progress >= 0.25:
                last_progress = now
                render_progress_bar(checked, total, len(alive), len(confirmed), now - started)
            if now - last_checkpoint >= checkpoint_seconds:
                _checkpoint()

    try:
        if servers:
            await _refresh_responsive(0.0)
        responding_groups = {groups[s] for s in responsive}
        if len(responding_groups) < required:
            results["skipped"] = (
                f"only {len(responding_groups)} DNS provider(s) answered {probe_domain} "
                f"({len(responsive)} of {len(servers)} resolvers) and {required} are needed"
            )
            return [], [], list(domains)
        _LOG.info(
            "Dead re-check: %d domain(s), %d of %d resolvers responding (%d providers), "
            "NXDOMAIN needed from %d different providers",
            total, len(responsive), len(servers), len(responding_groups), required,
        )
        await asyncio.gather(*(worker() for _ in range(concurrency)))
    finally:
        _log_resolver_stats("Dead re-check", {srv: [pr] for srv, (_tr, pr, _p) in endpoints.items()})
        for tr, _pr, _pend in endpoints.values():
            tr.close()
    dead_list = [d for d in domains if d in confirmed]
    alive_list = [d for d in domains if d in alive]
    unconfirmed = [d for d in domains if d not in confirmed and d not in alive]
    return dead_list, alive_list, unconfirmed


def confirm_dead_domains(
    domains: list[str],
    *,
    resolvers: list[str],
    dns_port: int = 53,
    timeout: float = 2.0,
    required_resolvers: int = DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS,
    max_queries_per_sec: float = 0.0,
    concurrency: int = 16,
    query_delay_ms: float = 0.0,
    drop_nodata: bool = False,
    results: dict | None = None,
    on_checkpoint: Callable[[list[str], list[str]], None] | None = None,
    checkpoint_seconds: float = DNS_RECHECK_CHECKPOINT_SECONDS,
    prior_nx_groups: dict[str, set[str]] | None = None,
) -> tuple[list[str], list[str], list[str]]:
    """Synchronous wrapper for _confirm_dead_domains_udp_async."""
    if not domains:
        return [], [], []
    return asyncio.run(
        _confirm_dead_domains_udp_async(
            domains,
            resolvers=resolvers,
            dns_port=dns_port,
            timeout=timeout,
            required_resolvers=required_resolvers,
            max_queries_per_sec=max_queries_per_sec,
            concurrency=concurrency,
            query_delay_ms=query_delay_ms,
            drop_nodata=drop_nodata,
            results=results,
            on_checkpoint=on_checkpoint,
            checkpoint_seconds=checkpoint_seconds,
            prior_nx_groups=prior_nx_groups,
        )
    )


_THREAD_LOCAL = threading.local()


def _doh_host_and_path(dns_server: str, query: str) -> tuple[str, str]:
    if dns_server in GOOGLE_DOH_HOSTS:
        return "dns.google", f"/resolve?{query}"
    return dns_server, f"/dns-query?{query}"


def _get_doh_connection(doh_host: str, timeout: float) -> http.client.HTTPSConnection:
    conns = getattr(_THREAD_LOCAL, "conns", None)
    if conns is None:
        conns = {}
        _THREAD_LOCAL.conns = conns
    conn = conns.get(doh_host)
    if conn is None:
        conn = http.client.HTTPSConnection(doh_host, timeout=timeout)
        conns[doh_host] = conn
    return conn


class _ErrorTally:
    """Thread-safe counter of error kinds, logged at the end of a DoH pass."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.counts: Counter[str] = Counter()

    def add(self, kind: str) -> None:
        with self._lock:
            self.counts[kind] += 1

    def summary(self) -> str:
        with self._lock:
            return ", ".join(f"{k}={n}" for k, n in self.counts.most_common()) or "none"


def _doh_error_kind(exc: BaseException) -> str:
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "timeout"
    text = str(exc)
    if isinstance(exc, OSError) and text.startswith("HTTP "):
        return "http_" + text[5:].strip()
    if isinstance(exc, ValueError):
        return "bad_json"
    return exc.__class__.__name__


def query_cloudflare_doh(
    domain: str,
    record_type: str,
    *,
    dns_server: str = "1.1.1.1",
    timeout: float = 5.0,
    rate_acquire: Callable[[], None] | None = None,
    error_tally: _ErrorTally | None = None,
) -> dict:
    """Query Cloudflare or Google DoH JSON endpoint reusing a persistent TLS connection."""
    query = urllib.parse.urlencode({"name": domain, "type": record_type})
    doh_host, path = _doh_host_and_path(dns_server, query)
    headers = {
        "Accept": "application/dns-json",
        "User-Agent": "BlocklistCombiner/1.0",
        "Connection": "keep-alive",
    }
    for attempt in range(2):
        if rate_acquire is not None:
            rate_acquire()
        conn = _get_doh_connection(doh_host, timeout)
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            body = resp.read()
            if resp.status != 200:
                raise OSError(f"HTTP {resp.status}")
            parsed = json.loads(body.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("DoH response was not a JSON object")
            return parsed
        except (http.client.HTTPException, OSError, TimeoutError, ValueError) as exc:
            if error_tally is not None:
                error_tally.add(_doh_error_kind(exc))
            conn.close()
            conns = getattr(_THREAD_LOCAL, "conns", None)
            if conns is not None:
                conns.pop(doh_host, None)
            if attempt == 1 or isinstance(exc, ValueError):
                raise
    return {}


def _doh_rcode_count(data: dict) -> tuple[int, int]:
    status = data.get("Status")
    if not isinstance(status, int) or isinstance(status, bool):
        raise ValueError("DoH response had no usable Status")
    answers = data.get("Answer")
    return status, (len(answers) if isinstance(answers, list) else 0)


def check_domain_doh(
    domain: str,
    *,
    dns_server: str = "1.1.1.1",
    timeout: float = 5.0,
    keep_on_error: bool = True,
    drop_nodata: bool = False,
    rate_acquire: Callable[[], None] | None = None,
    error_tally: _ErrorTally | None = None,
) -> tuple[bool, bool]:
    """Return (keep, errored) for one domain using Cloudflare DoH."""
    try:
        rcode, count = _doh_rcode_count(
            query_cloudflare_doh(
                domain, "A", dns_server=dns_server, timeout=timeout,
                rate_acquire=rate_acquire, error_tally=error_tally,
            )
        )
        verdict = _judge_a(rcode, count)
        if verdict == "alive":
            return True, False
        if verdict == "dead":
            return False, False
        if verdict == "error":
            if error_tally is not None:
                error_tally.add(f"dns_{_RCODE_NAMES.get(rcode, f'rcode{rcode}')}")
            return keep_on_error, True
        if not drop_nodata:
            return True, False

        rcode6, count6 = _doh_rcode_count(
            query_cloudflare_doh(
                domain, "AAAA", dns_server=dns_server, timeout=timeout,
                rate_acquire=rate_acquire, error_tally=error_tally,
            )
        )
        return _judge_aaaa(rcode6, count6, keep_on_error, drop_nodata)
    except (OSError, TimeoutError, http.client.HTTPException, ValueError):
        return keep_on_error, True


def is_domain_alive_cloudflare(
    domain: str,
    *,
    dns_server: str = "1.1.1.1",
    timeout: float = 5.0,
    keep_on_error: bool = True,
    drop_nodata: bool = False,
) -> bool:
    """Return True if the domain should be kept according to Cloudflare DoH."""
    return check_domain_doh(
        domain,
        dns_server=dns_server,
        timeout=timeout,
        keep_on_error=keep_on_error,
        drop_nodata=drop_nodata,
    )[0]


def _filter_dead_domains_doh(
    domains: list[str],
    *,
    dns_server: str,
    fallback_server: str | None = None,
    failover_threshold: int = 3,
    workers: int,
    timeout: float,
    keep_on_error: bool,
    drop_nodata: bool = False,
    max_domains_per_sec: float = 0.0,
    enable_apex_short_circuit: bool = True,
    errored_out: list[str] | None = None,
    confirm_dead_count: int = 1,
    on_verified: Callable[[list[str]], None] | None = None,
) -> tuple[list[str], int]:
    """Return (alive_domains, domains_kept_because_of_errors) with DoH failover."""
    servers = [dns_server]
    if fallback_server and fallback_server != dns_server:
        servers.append(fallback_server)

    total = len(domains)
    alive_set: set[str] = set()
    errored_set: set[str] = set()
    dead_apexes: set[str] = set()
    checked = 0
    errors = 0
    started = time.monotonic()

    apex_phase: list[str] = []
    if enable_apex_short_circuit and total > 1:
        domain_set = set(domains)
        apex_candidates_set: set[str] = set()
        for d in domains:
            last_dot = d.rfind(".")
            dot = d.find(".")
            while 0 <= dot < last_dot:
                parent = d[dot + 1:]
                if parent in domain_set:
                    apex_candidates_set.add(parent)
                dot = d.find(".", dot + 1)
        del domain_set
        if apex_candidates_set:
            apex_phase = sorted(apex_candidates_set, key=lambda d: d.count("."))
            child_phase = [d for d in domains if d not in apex_candidates_set]
        else:
            child_phase = domains
        apex_candidates_set.clear()
    else:
        child_phase = domains

    state_lock = threading.Lock()
    failover_lock = threading.Lock()
    rate_lock = threading.Lock()
    min_slot_interval = (1.0 / max_domains_per_sec) if max_domains_per_sec > 0 else 0.0
    next_slot = time.monotonic() + min_slot_interval
    tally = _ErrorTally()
    requests_made = 0

    def _acquire() -> None:
        """Wait for the next query slot; used by every DoH request (retries and re-checks too)."""
        nonlocal next_slot, requests_made
        with rate_lock:
            requests_made += 1
            if min_slot_interval <= 0.0:
                return
            slot_now = time.monotonic()
            if next_slot > slot_now:
                wait_s = next_slot - slot_now
                next_slot += min_slot_interval
            else:
                wait_s = 0.0
                next_slot = slot_now + min_slot_interval
        if wait_s > 0.0:
            time.sleep(wait_s)
    active_server = servers[0]
    consecutive_errors = 0
    recent_failed: list[str] = []
    failover_in_progress = False
    domain_iter = iter(apex_phase)
    verified_buf: list[str] = []

    def _flush_verified() -> None:
        if on_verified is None or not verified_buf:
            return
        batch = list(verified_buf)
        verified_buf.clear()
        try:
            on_verified(batch)
        except Exception:
            _LOG.exception("DNS verified-domain callback failed")

    def _other_server(srv: str) -> str | None:
        if len(servers) < 2:
            return None
        return servers[1] if srv == servers[0] else servers[0]

    def _close_thread_conns() -> None:
        conns = getattr(_THREAD_LOCAL, "conns", None)
        if conns:
            for conn in conns.values():
                try:
                    conn.close()
                except OSError:
                    pass
            conns.clear()

    def worker() -> None:
        nonlocal checked, errors, active_server, consecutive_errors, failover_in_progress
        try:
            while True:
                with state_lock:
                    try:
                        domain = next(domain_iter)
                    except StopIteration:
                        return
                    if _has_dead_apex(domain, dead_apexes):
                        checked += 1
                        dead = checked - len(alive_set)
                        if checked % 50 == 0 or checked == total:
                            render_progress_bar(
                                checked, total, len(alive_set), dead, time.monotonic() - started
                            )
                        continue
                    srv_used = active_server

                keep, errored = check_domain_doh(
                    domain,
                    dns_server=srv_used,
                    timeout=timeout,
                    keep_on_error=keep_on_error,
                    drop_nodata=drop_nodata,
                    rate_acquire=_acquire,
                    error_tally=tally,
                )
                failover_errored = errored

                if not keep and not errored and confirm_dead_count > 1:
                    confirm_srv = _other_server(srv_used)
                    if confirm_srv is not None:
                        alt_keep, alt_err = check_domain_doh(
                            domain,
                            dns_server=confirm_srv,
                            timeout=timeout,
                            keep_on_error=keep_on_error,
                            drop_nodata=drop_nodata,
                            rate_acquire=_acquire,
                            error_tally=tally,
                        )
                        if alt_err:
                            errored = True
                            keep = keep_on_error
                        elif alt_keep:
                            keep = True

                trigger_batch: list[str] | None = None
                prev_srv: str | None = None
                alt_srv: str | None = None

                with state_lock:
                    if keep:
                        alive_set.add(domain)
                        if on_verified is not None and not errored:
                            verified_buf.append(domain)
                            if len(verified_buf) >= DNS_VERIFIED_FLUSH_SIZE:
                                _flush_verified()
                    elif not errored:
                        dead_apexes.add(domain)
                    if errored:
                        errors += 1
                        errored_set.add(domain)
                    checked += 1

                    if not failover_errored:
                        if srv_used == active_server:
                            consecutive_errors = 0
                            recent_failed.clear()
                    elif (
                        len(servers) > 1
                        and failover_threshold > 0
                        and srv_used == active_server
                        and not failover_in_progress
                    ):
                        consecutive_errors += 1
                        recent_failed.append(domain)
                        if len(recent_failed) > failover_threshold:
                            del recent_failed[:-failover_threshold]
                        if consecutive_errors >= failover_threshold:
                            trigger_batch = list(recent_failed)
                            prev_srv = active_server
                            alt_srv = _other_server(active_server)
                            consecutive_errors = 0
                            recent_failed.clear()
                            failover_in_progress = True

                    dead = checked - len(alive_set)
                    if checked % 50 == 0 or checked == total:
                        render_progress_bar(
                            checked, total, len(alive_set), dead, time.monotonic() - started
                        )

                if trigger_batch and alt_srv and prev_srv:
                    try:
                        with failover_lock:
                            with state_lock:
                                if active_server != prev_srv:
                                    continue
                            recheck_results = [
                                (
                                    d,
                                    check_domain_doh(
                                        d,
                                        dns_server=alt_srv,
                                        timeout=timeout,
                                        keep_on_error=keep_on_error,
                                        drop_nodata=drop_nodata,
                                        rate_acquire=_acquire,
                                        error_tally=tally,
                                    ),
                                )
                                for d in trigger_batch
                            ]
                            any_responded = False
                            with state_lock:
                                for d, (alt_keep, alt_err) in recheck_results:
                                    if not alt_err:
                                        any_responded = True
                                        errors = max(0, errors - 1)
                                        errored_set.discard(d)
                                        if alt_keep:
                                            alive_set.add(d)
                                        else:
                                            alive_set.discard(d)
                                            dead_apexes.add(d)
                                if any_responded and active_server == prev_srv:
                                    active_server = alt_srv
                                    consecutive_errors = 0
                                    recent_failed.clear()
                                    _LOG.warning(
                                        "DoH failover: %d consecutive failures on %s; switched to %s",
                                        failover_threshold, prev_srv, alt_srv,
                                    )
                                    if UI.enabled:
                                        print()
                                    print(
                                        f"  {UI.yellow('[FAILOVER]')} {failover_threshold} consecutive failures on {prev_srv}; "
                                        f"switched default DNS to {alt_srv}"
                                    )
                    finally:
                        with state_lock:
                            failover_in_progress = False
        finally:
            _close_thread_conns()

    for phase in (apex_phase, child_phase):
        if not phase:
            continue
        domain_iter = iter(phase)
        worker_count = min(max(1, workers), len(phase))
        with concurrent.futures.ThreadPoolExecutor(max_workers=worker_count) as pool:
            futs = [pool.submit(worker) for _ in range(worker_count)]
            for fut in futs:
                fut.result()
        _flush_verified()

    _LOG.info(
        "DoH pass finished in %.1fs: %d domains, %d HTTP requests, %d domains errored "
        "(timeout %.1fs); error kinds: %s",
        time.monotonic() - started, total, requests_made, len(errored_set), timeout, tally.summary(),
    )

    if errored_out is not None:
        errored_out.clear()
        errored_out.extend(d for d in domains if d in errored_set)
    return [d for d in domains if d in alive_set], (len(errored_set) if keep_on_error else 0)


def filter_dead_domains(
    domains: list[str],
    *,
    dns_server: str = "1.1.1.1",
    dns_fallback_server: str | None = None,
    dns_resolvers: list[str] | None = None,
    dns_failover_threshold: int = 3,
    dns_port: int = 53,
    dns_mode: str = "auto",
    concurrency: int = 1000,
    workers: int = 50,
    timeout: float = 2.5,
    dns_retries: int = 0,
    keep_on_error: bool = True,
    drop_nodata: bool = False,
    dns_confirm_dead_count: int = 1,
    dns_delay_ms: float = 0.0,
    dns_max_domains_per_sec: float = 0.0,
    enable_apex_short_circuit: bool = True,
    errored_out: list[str] | None = None,
    step_label: str | None = "[2/2]",
    on_verified: Callable[[list[str]], None] | None = None,
    nx_votes_out: dict[str, set[str]] | None = None,
) -> tuple[list[str], int, int]:
    """Check domains against DNS with automatic failover and return (alive, removed, errors)."""
    total = len(domains)
    if total == 0:
        return [], 0, 0

    fallback = (dns_fallback_server or "").strip() or None
    if fallback == dns_server:
        fallback = None

    mode = dns_mode.lower()
    if mode == "auto":
        probe_timeout = min(timeout, 2.0)
        primary_candidates = [c for c in (dns_server, fallback) if c]
        udp_ok = any(
            probe_udp_dns(srv, timeout=probe_timeout, port=dns_port)
            for srv in primary_candidates
        )
        if not udp_ok and dns_resolvers:
            extra_candidates = [
                srv for srv in dns_resolvers if srv and srv not in primary_candidates
            ]
            if extra_candidates:
                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=min(16, len(extra_candidates))
                ) as probe_pool:
                    udp_ok = any(
                        probe_pool.map(
                            lambda srv: probe_udp_dns(srv, timeout=probe_timeout, port=dns_port),
                            extra_candidates,
                        )
                    )
        mode = "udp" if udp_ok else "doh"

    supported_doh = CLOUDFLARE_DOH_HOSTS | GOOGLE_DOH_HOSTS
    if mode == "doh" and dns_server not in supported_doh:
        print(
            f"{UI.yellow('[WARN]')} DoH mode uses Cloudflare/Google JSON APIs, which "
            f"'{dns_server}' is unlikely to serve; lookups may fail.",
            file=sys.stderr,
        )

    fb_label = f" <-> {fallback} (failover @ {dns_failover_threshold})" if fallback else ""
    rate_label = f", max {dns_max_domains_per_sec:g}/s" if dns_max_domains_per_sec > 0 else ""
    mode_desc = (
        f"Async UDP port {dns_port} ({concurrency} concurrent{rate_label})"
        if mode == "udp"
        else f"Keep-Alive DoH ({workers} threads)"
    )
    prefix = f"{UI.bold(step_label)} " if step_label else "  "
    resolver_desc = (
        f"{len(dns_resolvers)} resolvers"
        if dns_resolvers and len(dns_resolvers) > 1 and mode == "udp"
        else f"{dns_server}{fb_label}"
    )
    print(
        f"\n{prefix}Checking {total:,} unique domains via "
        f"DNS ({resolver_desc}) [{mode_desc}]..."
    )

    if mode == "udp":
        alive_domains, error_count = asyncio.run(
            _filter_dead_domains_udp_async(
                domains,
                dns_server=dns_server,
                fallback_server=fallback,
                dns_resolvers=dns_resolvers,
                failover_threshold=dns_failover_threshold,
                dns_port=dns_port,
                concurrency=concurrency,
                timeout=timeout,
                retries=dns_retries,
                keep_on_error=keep_on_error,
                drop_nodata=drop_nodata,
                confirm_dead_count=dns_confirm_dead_count,
                query_delay_ms=dns_delay_ms,
                max_domains_per_sec=dns_max_domains_per_sec,
                enable_apex_short_circuit=enable_apex_short_circuit,
                errored_out=errored_out,
                on_verified=on_verified,
                nx_votes_out=nx_votes_out,
            )
        )
    else:
        alive_domains, error_count = _filter_dead_domains_doh(
            domains,
            dns_server=dns_server,
            fallback_server=fallback,
            failover_threshold=dns_failover_threshold,
            workers=workers,
            timeout=timeout,
            keep_on_error=keep_on_error,
            drop_nodata=drop_nodata,
            max_domains_per_sec=dns_max_domains_per_sec,
            enable_apex_short_circuit=enable_apex_short_circuit,
            errored_out=errored_out,
            confirm_dead_count=dns_confirm_dead_count,
            on_verified=on_verified,
        )

    removed = total - len(alive_domains)
    return alive_domains, removed, error_count

def _is_forbidden_redirect_host(host: str) -> bool:
    """Return True if host resolves to a loopback, private, link-local, or unspecified IP."""
    if not host:
        return True
    if host.lower() == "localhost":
        return True
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    for _fam, _st, _pr, _cn, sockaddr in infos:
        ip_str = sockaddr[0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            continue
        if not ip.is_global:
            return True
    return False


class _SafeRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block redirects to non-HTTP schemes or internal/loopback IP addresses."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parsed = urllib.parse.urlparse(newurl)
        if parsed.scheme.lower() not in ("http", "https"):
            raise urllib.error.URLError(f"Blocked redirect to disallowed scheme: {parsed.scheme}")
        if _is_forbidden_redirect_host(parsed.hostname or ""):
            raise urllib.error.URLError(f"Blocked redirect to private/loopback host: {parsed.hostname}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


urllib.request.install_opener(urllib.request.build_opener(_SafeRedirectHandler()))


def _decompress_bounded(raw_bytes: bytes, wbits: int, max_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total_len = 0
    remaining = raw_bytes
    while True:
        dec = zlib.decompressobj(wbits)
        out = dec.decompress(remaining, max_bytes + 1 - total_len)
        total_len += len(out)
        if total_len > max_bytes or dec.unconsumed_tail:
            raise ValueError(f"Decompressed payload exceeds {max_bytes:,} byte safety limit")
        chunks.append(out)
        tail = dec.flush(max_bytes + 1 - total_len)
        total_len += len(tail)
        if total_len > max_bytes:
            raise ValueError(f"Decompressed payload exceeds {max_bytes:,} byte safety limit")
        if tail:
            chunks.append(tail)
        if not dec.eof:
            raise http.client.IncompleteRead(raw_bytes)
        if not dec.unused_data:
            break
        remaining = dec.unused_data
    return b"".join(chunks)


def _decode_http_body(
    raw_bytes: bytes, content_encoding: str | None, *, max_bytes: int = MAX_DECOMPRESSED_BYTES
) -> bytes:
    enc = (content_encoding or "").lower()
    if "gzip" in enc:
        return _decompress_bounded(raw_bytes, 16 + zlib.MAX_WBITS, max_bytes)
    if "deflate" in enc:
        try:
            return _decompress_bounded(raw_bytes, zlib.MAX_WBITS, max_bytes)
        except zlib.error:
            return _decompress_bounded(raw_bytes, -zlib.MAX_WBITS, max_bytes)
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Response payload exceeds {max_bytes:,} byte safety limit")
    return raw_bytes


def _sanitize_cache_filename(name: str) -> str:
    cleaned = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "_", name).strip().rstrip(". ")
    return cleaned or "list"


def _blocklist_cache_path(
    source_url: str, cache_dir: Path, cache_name: str | None = None
) -> Path:
    if cache_name and cache_name.strip():
        url_hash = hashlib.sha256(source_url.encode("utf-8")).hexdigest()[:10]
        filename = f"{_sanitize_cache_filename(cache_name)}_{url_hash}"
    else:
        parsed_url = urllib.parse.urlparse(source_url)
        safe_host = re.sub(r"[^a-zA-Z0-9._-]+", "_", parsed_url.hostname or "remote").strip("_") or "remote"
        raw_name = Path(parsed_url.path).name or "list.txt"
        safe_name = re.sub(r"[^a-zA-Z0-9._-]+", "_", raw_name).strip("_") or "list.txt"
        url_hash = hashlib.sha256(source_url.encode("utf-8")).hexdigest()[:10]
        filename = f"{safe_host}_{url_hash}_{safe_name}"
    return _resolve_confined_path(cache_dir, filename, label="blocklists_cache")


def fetch_source(
    source: str,
    base_dir: Path,
    timeout: int = 120,
    retries: int = 3,
    *,
    cache_dir: Path | None = None,
    cache_max_age_hours: float = DEFAULT_BLOCKLIST_CACHE_MAX_AGE_HOURS,
    cache_name: str | None = None,
    stale_max_age_hours: float = DEFAULT_BLOCKLIST_STALE_MAX_AGE_DAYS * 24.0,
) -> tuple[list[str], int]:
    """Download a remote blocklist (with local cache/stale fallback) or read a local file."""
    if source.startswith(("http://", "https://")):
        blocklists_dir = (
            cache_dir
            if cache_dir is not None
            else _resolve_confined_path(base_dir, BLOCKLISTS_CACHE_DIR_NAME, label="blocklists")
        )
        blocklists_dir.mkdir(parents=True, exist_ok=True)
        cache_path = _blocklist_cache_path(source, blocklists_dir, cache_name=cache_name)

        if cache_max_age_hours > 0 and cache_path.is_file():
            age_seconds = time.time() - cache_path.stat().st_mtime
            if 0 <= age_seconds < cache_max_age_hours * 3600:
                raw_cached = cache_path.read_bytes()
                text = raw_cached.decode("utf-8-sig", errors="replace")
                return text.splitlines(), len(raw_cached)

        def _stale_fallback(reason: Exception) -> tuple[list[str], int] | None:
            if stale_max_age_hours <= 0 or not cache_path.is_file():
                return None
            age = time.time() - cache_path.stat().st_mtime
            if not 0 <= age < stale_max_age_hours * 3600:
                return None
            raw_stale = cache_path.read_bytes()
            _LOG.warning(
                "Download failed for %s (%s); using cached copy from %.1f h ago",
                source, reason, age / 3600,
            )
            return raw_stale.decode("utf-8-sig", errors="replace").splitlines(), len(raw_stale)

        last_exc: Exception | None = None
        attempts = max(1, retries)
        for attempt in range(1, attempts + 1):
            req = urllib.request.Request(
                source,
                headers={
                    "User-Agent": "BlocklistCombiner/1.0 (+https://github.com)",
                    "Accept-Encoding": "gzip, deflate",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    expected_len = resp.headers.get("Content-Length")
                    chunks: list[bytes] = []
                    total_read = 0
                    while True:
                        chunk = resp.read(131072)
                        if not chunk:
                            break
                        total_read += len(chunk)
                        if total_read > MAX_SOURCE_BYTES:
                            raise ValueError(
                                f"Download exceeds {MAX_SOURCE_BYTES:,} byte safety limit"
                            )
                        chunks.append(chunk)
                    raw_bytes = b"".join(chunks)
                    chunks.clear()

                    if expected_len is not None and expected_len.isdigit():
                        if len(raw_bytes) < int(expected_len):
                            raise http.client.IncompleteRead(
                                raw_bytes, int(expected_len) - len(raw_bytes)
                            )

                    body = _decode_http_body(
                        raw_bytes, resp.headers.get("Content-Encoding")
                    )
                    del raw_bytes
                    charset = resp.headers.get_content_charset() or "utf-8"
                    try:
                        text = body.decode(charset, errors="replace")
                    except LookupError:
                        text = body.decode("utf-8", errors="replace")
                    del body
                    if text.startswith("\ufeff"):
                        text = text[1:]

                    encoded = text.encode("utf-8")
                    tmp_path = cache_path.with_name(f"{cache_path.name}.{threading.get_ident()}.tmp")
                    try:
                        tmp_path.write_bytes(encoded)
                        _atomic_replace(tmp_path, cache_path)
                        os.utime(cache_path, None)
                    except BaseException:
                        tmp_path.unlink(missing_ok=True)
                        raise
                    return text.splitlines(), len(encoded)
            except urllib.error.HTTPError as exc:
                if 400 <= exc.code < 500 and exc.code not in (408, 429):
                    stale = _stale_fallback(exc)
                    if stale is not None:
                        return stale
                    raise
                last_exc = exc
            except (
                urllib.error.URLError,
                http.client.HTTPException,
                TimeoutError,
                OSError,
                zlib.error,
            ) as exc:
                last_exc = exc
            if attempt < attempts:
                time.sleep(1.5 * attempt)
        assert last_exc is not None
        stale = _stale_fallback(last_exc)
        if stale is not None:
            return stale
        raise last_exc

    local_path = _resolve_confined_path(base_dir, source, label="local blocklist")
    if not local_path.is_file():
        raise FileNotFoundError(f"Local blocklist is not a regular file: {local_path}")
    if local_path.stat().st_size > MAX_DECOMPRESSED_BYTES:
        raise ValueError(f"Local blocklist exceeds {MAX_DECOMPRESSED_BYTES:,} byte safety limit")
    raw_bytes = local_path.read_bytes()
    return raw_bytes.decode("utf-8-sig", errors="replace").splitlines(), len(raw_bytes)


def format_domain(domain: str, output_format: str) -> str:
    """Format a single domain according to the configured output format."""
    if output_format == "hosts":
        return f"0.0.0.0 {domain}"
    if output_format == "adblock":
        return f"||{domain}^"
    return domain


_DEFAULT_FORMAT_DOMAIN = format_domain


def _resolve_confined_path(base_dir: Path, *parts: str, label: str) -> Path:
    base_resolved = base_dir.resolve()
    target = base_resolved.joinpath(*parts).resolve()
    if not target.is_relative_to(base_resolved):
        raise ValueError(f"Config '{label}' escapes the application directory: {'/'.join(parts)}")
    return target


def resolve_app_dir() -> Path:
    """Return the root folder containing the script or frozen executable."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def load_config(config_path: Path) -> dict:
    """Load and validate config.json."""
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")
    with config_path.open("r", encoding="utf-8") as fh:
        data = json.load(fh)
    if (
        not isinstance(data, dict)
        or "blocklists" not in data
        or not isinstance(data["blocklists"], list)
    ):
        raise ValueError("Config must be a JSON object containing a 'blocklists' list.")
    return data


def _as_bool(value: object, *, key: str) -> bool:
    """Interpret a config value as a boolean, accepting "true"/"false" strings."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"true", "yes", "on", "1"}:
            return True
        if text in {"false", "no", "off", "0"}:
            return False
    raise ValueError(f"Config key '{key}' must be true or false (got {value!r}).")


def _as_number(
    value: object,
    *,
    key: str,
    kind: type,
    minimum: float,
    maximum: float | None = None,
):
    """Convert a config value to int/float and range-check it."""
    if isinstance(value, bool):
        raise ValueError(f"Config key '{key}' must be a number (got {value!r}).")
    try:
        number = kind(value)  # type: ignore[call-arg]
    except (TypeError, ValueError):
        raise ValueError(f"Config key '{key}' must be a number (got {value!r}).") from None
    if number < minimum or (maximum is not None and number > maximum):
        limit = f">= {minimum}" if maximum is None else f"between {minimum} and {maximum}"
        raise ValueError(f"Config key '{key}' must be {limit} (got {value!r}).")
    return number


def _load_accepted_options(config: dict) -> frozenset[str]:
    raw = config.get("adblock_accept_options", sorted(DEFAULT_ACCEPTED_OPTIONS))
    if not isinstance(raw, list) or not all(isinstance(o, str) for o in raw):
        raise ValueError("Config key 'adblock_accept_options' must be a list of strings.")
    return frozenset(o.strip().lower() for o in raw if o.strip())


def normalize_entries(raw_entries: list) -> list[tuple[str, str]]:
    """Normalize config blocklist entries into (name, url_or_path) tuples."""
    entries: list[tuple[str, str]] = []
    for idx, item in enumerate(raw_entries, start=1):
        if isinstance(item, str):
            url = item.strip()
            if url:
                entries.append((f"List {idx}", url))
        elif isinstance(item, dict):
            if not _as_bool(item.get("enabled", True), key=f"blocklists[{idx}].enabled"):
                continue
            url = str(item.get("url", "")).strip()
            name = str(item.get("name", f"List {idx}")).strip() or f"List {idx}"
            if url:
                entries.append((name, url))
    return entries


def _normalize_plus_entries(raw_entries: list) -> list[tuple[str, str, bool]]:
    """Normalize config blocklist entries into (name, url_or_path, skip_dns_check) tuples."""
    entries: list[tuple[str, str, bool]] = []
    for idx, item in enumerate(raw_entries, start=1):
        if isinstance(item, str):
            url = item.strip()
            if url:
                entries.append((f"List {idx}", url, False))
        elif isinstance(item, dict):
            if not _as_bool(item.get("enabled", True), key=f"blocklists[{idx}].enabled"):
                continue
            url = str(item.get("url", "")).strip()
            name = str(item.get("name", f"List {idx}")).strip() or f"List {idx}"
            skip_dns = _as_bool(
                item.get("skip_dns_check", False),
                key=f"blocklists[{idx}].skip_dns_check",
            )
            if url:
                entries.append((name, url, skip_dns))
    return entries


def select_tif_domains(
    domains: list[str],
    bypass: set[str],
    plus_final: set[str],
    plus_checked: set[str],
) -> tuple[list[str], list[str]]:
    """Sort TIF domains into (keep, unknown) based on what the Plus build already checked."""
    keep: list[str] = []
    unknown: list[str] = []
    for domain in domains:
        if domain in bypass or domain in plus_final:
            keep.append(domain)
        elif domain not in plus_checked:
            unknown.append(domain)
    return keep, unknown


def _normalize_lite_entries(raw_entries: list) -> list[tuple[str, str, bool]]:
    """Normalize lite_blocklists entries into (name, url_or_path, skip_top_check)."""
    entries: list[tuple[str, str, bool]] = []
    for idx, item in enumerate(raw_entries, start=1):
        if isinstance(item, str):
            url = item.strip()
            if url:
                entries.append((f"Lite List {idx}", url, False))
        elif isinstance(item, dict):
            if not _as_bool(item.get("enabled", True), key=f"lite_blocklists[{idx}].enabled"):
                continue
            url = str(item.get("url", "")).strip()
            name = str(item.get("name", f"Lite List {idx}")).strip() or f"Lite List {idx}"
            skip_top = _as_bool(
                item.get("skip_top_check", False),
                key=f"lite_blocklists[{idx}].skip_top_check",
            )
            if url:
                entries.append((name, url, skip_top))
    return entries


def _atomic_replace(src_path: Path, dst_path: Path, *, attempts: int = 3, delay: float = 0.15) -> None:
    """Replace dst_path with src_path, retrying transient Windows PermissionError locks."""
    for replace_try in range(max(1, attempts)):
        try:
            os.replace(src_path, dst_path)
            return
        except PermissionError:
            if replace_try >= attempts - 1:
                raise
            time.sleep(delay)


def _write_blocklist_file(
    output_path: Path,
    domains: list[str],
    *,
    output_format: str,
    include_header: bool,
    header_lines: list[str],
    regex_rules: list[str] | None = None,
    allow_domains: list[str] | None = None,
) -> int:
    """Atomically write a blocklist file and return its byte size."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_name(f"{output_path.name}.{threading.get_ident()}.tmp")
    try:
        with tmp_path.open("w", encoding="utf-8", newline="\n") as fh:
            if include_header and header_lines:
                fh.write("\n".join(header_lines) + "\n")
            chunk_size = 8192
            if format_domain is not _DEFAULT_FORMAT_DOMAIN:
                for i in range(0, len(domains), chunk_size):
                    fh.write("\n".join(format_domain(d, output_format) for d in domains[i : i + chunk_size]) + "\n")
            elif output_format == "adblock":
                for i in range(0, len(domains), chunk_size):
                    fh.write("\n".join(f"||{d}^" for d in domains[i : i + chunk_size]) + "\n")
            elif output_format == "hosts":
                for i in range(0, len(domains), chunk_size):
                    fh.write("\n".join(f"0.0.0.0 {d}" for d in domains[i : i + chunk_size]) + "\n")
            else:
                for i in range(0, len(domains), chunk_size):
                    fh.write("\n".join(domains[i : i + chunk_size]) + "\n")
            if regex_rules:
                for regex_rule in regex_rules:
                    fh.write(regex_rule + "\n")
            if allow_domains:
                for allow_dom in allow_domains:
                    fh.write(f"@@||{allow_dom}^\n")
            fh.flush()
        _atomic_replace(tmp_path, output_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise
    return output_path.stat().st_size


def _write_extrablock_formats(
    output_dir: Path,
    list_type: str,
    domains: list[str],
    *,
    include_header: bool,
    timestamp: str,
    successful_sources: int,
    total_sources: int,
    total_raw_domains: int,
    total_discarded: int,
    regex_rules: list[str] | None = None,
    allow_domains: list[str] | None = None,
) -> list[tuple[Path, int]]:
    """Write Hosts, Domain, and Adblock files named ExtraBlock_<Type>_<Format>.txt."""
    formats = [
        ("Hosts", "hosts", "#"),
        ("Domain", "domains", "#"),
        ("Adblock", "adblock", "!"),
    ]
    written: list[tuple[Path, int]] = []
    for label, fmt, c_prefix in formats:
        out_path = _resolve_confined_path(
            output_dir,
            f"ExtraBlock_{list_type}_{label}.txt",
            label=f"ExtraBlock_{list_type}_{label}",
        )
        header_lines = (
            [
                f"{c_prefix} ExtraBlock {list_type} List",
                f"{c_prefix} Generated: {timestamp}",
                f"{c_prefix} Sources merged: {successful_sources}/{total_sources}",
                f"{c_prefix} Total domains parsed: {total_raw_domains:,}",
                f"{c_prefix} Total discarded (dupes, dead domains): {total_discarded:,}",
                f"{c_prefix} Remaining domains (output): {len(domains):,}",
                f"{c_prefix} Format: {fmt}",
                f"{c_prefix} License: GPL-3.0",
                "",
            ]
            if include_header
            else []
        )
        size_bytes = _write_blocklist_file(
            out_path,
            domains,
            output_format=fmt,
            include_header=include_header,
            header_lines=header_lines,
            regex_rules=regex_rules if fmt == "adblock" else None,
            allow_domains=allow_domains if fmt == "adblock" else None,
        )
        written.append((out_path, size_bytes))
    return written


def combine_blocklists(
    config_path: Path,
    *,
    force_no_dns: bool = False,
    format_override: str | None = None,
    dns_mode_override: str | None = None,
    strict_sources: bool = False,
    log_level_override: str | None = None,
    top_domains_override: str | None = None,
) -> Path:
    """Fetch, parse, deduplicate, optionally prune dead domains, and write output."""
    started_all = time.monotonic()
    clear_console()
    app_dir = config_path.resolve().parent
    config = load_config(config_path)
    log_level = str(log_level_override or config.get("log_level", "INFO")).strip() or "INFO"
    log_file = str(config.get("log_file", "combine_blocklists.log")).strip() or "combine_blocklists.log"
    logger = setup_logging(app_dir, log_level=log_level, log_file=log_file)
    try:
        return _run_combine_with_logger(
            config_path=config_path,
            app_dir=app_dir,
            config=config,
            logger=logger,
            started_all=started_all,
            force_no_dns=force_no_dns,
            format_override=format_override,
            dns_mode_override=dns_mode_override,
            strict_sources=strict_sources,
            top_domains_override=top_domains_override,
        )
    except KeyboardInterrupt:
        logger.warning("Interrupted by user; output files were not updated.")
        raise
    except Exception as exc:
        logger.exception("Fatal error: %s", exc)
        raise
    finally:
        _close_logger_handlers(logger)


def _run_combine_with_logger(
    *,
    config_path: Path,
    app_dir: Path,
    config: dict,
    logger: logging.Logger,
    started_all: float,
    force_no_dns: bool,
    format_override: str | None,
    dns_mode_override: str | None,
    strict_sources: bool,
    top_domains_override: str | None = None,
) -> Path:

    output_dir_name = config.get("output_dir", "output")
    output_format = str(
        format_override or config.get("output_format", "domains")
    ).lower()
    if output_format not in {"domains", "hosts", "adblock"}:
        raise ValueError(
            f"Unsupported output_format '{output_format}'. Use 'domains', 'hosts', or 'adblock'."
        )

    sort_output = _as_bool(config.get("sort_output", True), key="sort_output")
    strip_www = _as_bool(config.get("strip_www", False), key="strip_www")
    skip_exceptions = _as_bool(config.get("skip_exceptions", True), key="skip_exceptions")
    strict_domain_only = _as_bool(
        config.get("strict_domain_only", True), key="strict_domain_only"
    )
    keep_regex_rules = _as_bool(
        config.get("keep_regex_rules", False), key="keep_regex_rules"
    )
    keep_allow_rules = _as_bool(
        config.get("keep_allow_rules", False), key="keep_allow_rules"
    )
    collapse_subdomains = _as_bool(
        config.get("collapse_subdomains", False), key="collapse_subdomains"
    )
    include_header = _as_bool(config.get("include_header", True), key="include_header")
    fail_on_source_error = strict_sources or _as_bool(
        config.get("fail_on_source_error", False), key="fail_on_source_error"
    )
    accepted_options = _load_accepted_options(config)
    timeout_seconds = _as_number(
        config.get("timeout_seconds", 120), key="timeout_seconds", kind=int, minimum=1
    )
    download_retries = _as_number(
        config.get("download_retries", 3), key="download_retries", kind=int, minimum=0
    )
    download_workers = _as_number(
        config.get("download_workers", 16), key="download_workers", kind=int, minimum=1
    )

    check_dead_domains = (
        False
        if force_no_dns
        else _as_bool(config.get("check_dead_domains", True), key="check_dead_domains")
    )
    dns_server = str(config.get("dns_server", "1.1.1.1")).strip() or "1.1.1.1"
    default_fb = "8.8.8.8" if dns_server == "1.1.1.1" else ""
    raw_fallback = config.get("dns_fallback_server", default_fb)
    dns_fallback_server = str(raw_fallback).strip() if raw_fallback is not None else ""
    dns_failover_threshold = _as_number(
        config.get("dns_failover_threshold", 3),
        key="dns_failover_threshold",
        kind=int,
        minimum=0,
    )
    dns_retries = _as_number(
        config.get("dns_retries", 0), key="dns_retries", kind=int, minimum=0
    )
    raw_resolvers = config.get("dns_resolvers")
    dns_resolvers = (
        [str(r).strip() for r in raw_resolvers if str(r).strip()]
        if isinstance(raw_resolvers, list)
        else None
    )
    dns_mode = str(dns_mode_override or config.get("dns_mode", "auto")).lower()
    if dns_mode not in {"auto", "udp", "doh"}:
        raise ValueError(
            f"Unsupported dns_mode '{dns_mode}'. Use 'auto', 'udp', or 'doh'."
        )
    dns_port = _as_number(
        config.get("dns_port", 53), key="dns_port", kind=int, minimum=1, maximum=65535
    )
    dns_concurrency = _as_number(
        config.get("dns_concurrency", DEFAULT_DNS_CONCURRENCY), key="dns_concurrency", kind=int, minimum=1
    )
    dns_workers = _as_number(
        config.get("dns_workers", 50), key="dns_workers", kind=int, minimum=1
    )
    dns_timeout_seconds = _as_number(
        config.get("dns_timeout_seconds", 2.5),
        key="dns_timeout_seconds",
        kind=float,
        minimum=0.1,
    )
    dns_keep_on_error = _as_bool(
        config.get("dns_keep_on_error", True), key="dns_keep_on_error"
    )
    dns_drop_nodata = _as_bool(config.get("dns_drop_nodata", False), key="dns_drop_nodata")
    dns_confirm_dead_count = _as_number(
        config.get("dns_confirm_dead_count", 3),
        key="dns_confirm_dead_count",
        kind=int,
        minimum=1,
    )
    dns_delay_ms = _as_number(
        config.get("dns_delay_ms", 0.0),
        key="dns_delay_ms",
        kind=float,
        minimum=0.0,
    )
    dns_max_domains_per_sec = _as_number(
        config.get("dns_max_domains_per_sec", DEFAULT_DNS_MAX_DOMAINS_PER_SEC),
        key="dns_max_domains_per_sec",
        kind=float,
        minimum=0.0,
    )

    dns_cache_ttl_days = _as_number(
        config.get("dns_cache_ttl_days", DEFAULT_DNS_CACHE_TTL_DAYS),
        key="dns_cache_ttl_days",
        kind=float,
        minimum=0.0,
    )
    dns_cache_name = str(config.get("dns_cache_file", DEFAULT_DNS_CACHE_FILE) or "").strip()
    dns_dead_cache_ttl_days = _as_number(
        config.get("dns_dead_cache_ttl_days", DEFAULT_DNS_DEAD_CACHE_TTL_DAYS),
        key="dns_dead_cache_ttl_days",
        kind=float,
        minimum=0.0,
    )
    dns_dead_confirm_resolvers = _as_number(
        config.get("dns_dead_confirm_resolvers", DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS),
        key="dns_dead_confirm_resolvers",
        kind=int,
        minimum=1,
    )
    if dns_dead_confirm_resolvers < DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS:
        logger.warning(
            "dns_dead_confirm_resolvers=%d is below the minimum of %d; using %d",
            dns_dead_confirm_resolvers, DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS,
            DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS,
        )
        dns_dead_confirm_resolvers = DEFAULT_DNS_DEAD_CONFIRM_RESOLVERS
    dns_doh_timeout_seconds = _as_number(
        config.get("dns_doh_timeout_seconds", max(DEFAULT_DNS_DOH_TIMEOUT_SECONDS, dns_timeout_seconds)),
        key="dns_doh_timeout_seconds",
        kind=float,
        minimum=0.1,
    )
    blocklist_stale_max_age_days = _as_number(
        config.get("blocklist_stale_max_age_days", DEFAULT_BLOCKLIST_STALE_MAX_AGE_DAYS),
        key="blocklist_stale_max_age_days",
        kind=float,
        minimum=0.0,
    )
    stale_max_age_hours = blocklist_stale_max_age_days * 24.0

    plus_entries = _normalize_plus_entries(config.get("blocklists", []))
    entries = [(name, url) for name, url, _skip_dns in plus_entries]
    skip_dns_map = {
        idx: skip_dns
        for idx, (_name, _url, skip_dns) in enumerate(plus_entries, start=1)
    }
    if not entries:
        raise ValueError("No enabled blocklists found in config.json.")

    logger.debug(
        "Config loaded: format=%s, dns_mode=%s, resolvers=%s, retries=%d, workers=%d",
        output_format, dns_mode, dns_resolvers or [dns_server], dns_retries, download_workers,
    )
    print_banner(len(entries), output_format, check_dead_domains, dns_server, dns_mode, resolver_count=len(dns_resolvers or [dns_server]))
    _offline_probe_dir = app_dir / OFFLINE_CHECK_DIR_NAME
    has_local_offline = _offline_probe_dir.is_dir() and any(
        p.is_file() and p.suffix.lower() in OFFLINE_CHECK_EXTENSIONS
        for p in _offline_probe_dir.iterdir()
    )
    lite_entries = _normalize_lite_entries(config.get("lite_blocklists", []))
    lite_enabled = bool(str(config.get("lite_output_file", "") or "").strip())
    has_offline_sources = bool(
        top_domains_override
        or config.get("top_domains_files")
        or config.get("top_domains_file")
        or has_local_offline
    ) and (check_dead_domains or lite_enabled)
    total_steps = 1 + (1 if has_offline_sources else 0) + (1 if check_dead_domains else 0)
    step_label = f"[1/{total_steps}]"
    print(f"\n{UI.bold(step_label)} Downloading and parsing {len(entries)} blocklists...")

    combined_domains: set[str] | dict[str, None] = set() if sort_output else {}
    bypass_dns_set: set[str] = set()
    combined_regexes: dict[str, None] = {}
    exceptions: set[str] = set()
    total_raw_domains = 0
    total_bytes_parsed = 0
    total_lines_parsed = 0
    successful_sources = 0
    failed_sources: list[str] = []

    blocklists_cache_dir = _resolve_confined_path(
        app_dir, BLOCKLISTS_CACHE_DIR_NAME, label="blocklists"
    )
    blocklists_cache_dir.mkdir(parents=True, exist_ok=True)
    blocklist_cache_max_age_hours = _as_number(
        config.get("blocklist_cache_max_age_hours", DEFAULT_BLOCKLIST_CACHE_MAX_AGE_HOURS),
        key="blocklist_cache_max_age_hours",
        kind=float,
        minimum=0.0,
    )

    def _fetch_and_parse(item: tuple[int, str, str], *, collect_exc: bool = False):
        idx, name, source = item
        t0 = time.monotonic()
        try:
            lines, byte_count = fetch_source(
                source,
                app_dir,
                timeout=timeout_seconds,
                retries=download_retries,
                cache_dir=blocklists_cache_dir,
                cache_max_age_hours=blocklist_cache_max_age_hours,
                cache_name=name,
                stale_max_age_hours=stale_max_age_hours,
            )
        except (
            urllib.error.URLError,
            http.client.HTTPException,
            TimeoutError,
            OSError,
            zlib.error,
            ValueError,
        ) as exc:
            return idx, name, None, str(exc), 0, 0, 0, set(), {}, time.monotonic() - t0

        parsed, raw_hits, line_count, regexes, exc_set = parse_lines_single_pass(
            lines,
            strict_domain_only=strict_domain_only,
            strip_www=strip_www,
            accepted_options=accepted_options,
            collect_regex=keep_regex_rules,
            collect_exc=collect_exc,
        )
        if raw_hits == 0 and not regexes:
            if source.startswith(("http://", "https://")):
                try:
                    _blocklist_cache_path(source, blocklists_cache_dir, cache_name=name).unlink(missing_ok=True)
                except OSError:
                    pass
            return (
                idx,
                name,
                None,
                f"no domains found in {line_count:,} lines (unsupported format, or an error page instead of a list?)",
                byte_count,
                0,
                line_count,
                set(),
                {},
                time.monotonic() - t0,
            )
        return idx, name, parsed, None, byte_count, raw_hits, line_count, exc_set, regexes, time.monotonic() - t0

    # TIF reuses matching Plus downloads while honoring its own skip_dns_check.
    tif_entries = _normalize_plus_entries(config.get("tif_blocklists", []))
    plus_url_by_idx = {idx: source for idx, (_name, source) in enumerate(entries, start=1)}
    tif_skip_by_url: dict[str, bool] = {}
    for _tif_name, tif_url, tif_skip in tif_entries:
        tif_skip_by_url[tif_url] = tif_skip_by_url.get(tif_url, False) or tif_skip
    tif_raw: set[str] = set()
    tif_bypass: set[str] = set()
    tif_regexes: dict = {}
    tif_loaded_urls: set[str] = set()
    tif_raw_hits = 0
    tif_plus_checked: set[str] = set()

    def _add_tif(url: str, parsed: set[str], raw_hits: int, regexes: dict) -> None:
        nonlocal tif_raw_hits
        tif_raw.update(parsed)
        if tif_skip_by_url.get(url, False):
            tif_bypass.update(parsed)
        if regexes:
            tif_regexes.update(regexes)
        tif_raw_hits += raw_hits
        tif_loaded_urls.add(url)

    lite_urls = {source for _n, source, _s in lite_entries} if lite_enabled else set()
    parsed_cache_by_url: dict[str, tuple] = {}
    indexed_entries = [(idx, name, source) for idx, (name, source) in enumerate(entries, start=1)]
    worker_pool_size = min(download_workers, len(indexed_entries))
    dl_started = time.monotonic()
    ok_count = 0
    fail_count = 0

    def _merge_result(res) -> None:
        nonlocal total_bytes_parsed, total_lines_parsed, total_raw_domains, successful_sources
        idx, name, parsed, err, byte_count, raw_hits, line_count, exc_set, regexes, dl_elapsed = res
        if err is not None or parsed is None:
            failed_sources.append(name)
            logger.warning("Source failed [%s]: %s (%.2fs)", name, err, dl_elapsed)
            return
        total_bytes_parsed += byte_count
        total_lines_parsed += line_count
        if exc_set:
            exceptions.update(exc_set)
        if regexes:
            combined_regexes.update(regexes)
        total_raw_domains += raw_hits
        src_url = plus_url_by_idx.get(idx)
        if src_url and src_url in lite_urls:
            parsed_cache_by_url[src_url] = res
        skip_dns = skip_dns_map.get(idx, False)
        if skip_dns:
            bypass_dns_set.update(parsed)
        plus_url = plus_url_by_idx.get(idx)
        if plus_url in tif_skip_by_url:
            _add_tif(plus_url, parsed, raw_hits, regexes)
        before_count = len(combined_domains)
        combined_domains.update(parsed)
        added = len(combined_domains) - before_count
        dupes = raw_hits - added
        successful_sources += 1
        logger.info(
            "Fetched [%s] %.2f MB | %d lines | %d domains (%d new, %d dupes)%s in %.2fs",
            name, byte_count / (1024 * 1024), line_count, raw_hits, added, dupes,
            " (skip DNS)" if skip_dns else "", dl_elapsed,
        )

    pending_ordered: dict[int, tuple] = {}
    next_expected_idx = 1

    with concurrent.futures.ThreadPoolExecutor(max_workers=worker_pool_size) as dl_pool:
        futures = [
            dl_pool.submit(
                _fetch_and_parse,
                item,
                collect_exc=(not skip_exceptions or (keep_allow_rules and item[2] in lite_urls)),
            )
            for item in indexed_entries
        ]
        for done_idx, fut in enumerate(concurrent.futures.as_completed(futures), start=1):
            res = fut.result()
            idx, name, parsed, err = res[0], res[1], res[2], res[3]
            if err is not None or parsed is None:
                fail_count += 1
            else:
                ok_count += 1
            render_download_progress(
                done_idx, len(entries), ok_count, fail_count, time.monotonic() - dl_started, name
            )
            if sort_output:
                _merge_result(res)
            else:
                pending_ordered[idx] = res
                while next_expected_idx in pending_ordered:
                    _merge_result(pending_ordered.pop(next_expected_idx))
                    next_expected_idx += 1

    logger.info(
        "Download/parse stage finished in %.2fs (%d/%d ok, %d unique domains)",
        time.monotonic() - dl_started, successful_sources, len(entries), len(combined_domains),
    )

    if successful_sources == 0:
        raise RuntimeError("All blocklist fetches failed; output file was not updated.")
    if failed_sources:
        if fail_on_source_error:
            raise RuntimeError(
                f"{len(failed_sources)} source(s) failed ({', '.join(failed_sources)}); "
                "output file was not updated (strict mode)."
            )
        print(
            f"\n{UI.yellow('[WARN]')} {len(failed_sources)} source(s) failed and are "
            f"missing from the output: {', '.join(failed_sources)}",
            file=sys.stderr,
        )

    plus_urls = set(plus_url_by_idx.values())
    tif_only = [
        (idx, name, url)
        for idx, (name, url, _skip) in enumerate(tif_entries, start=1)
        if url not in plus_urls
    ]
    if tif_only:
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(download_workers, len(tif_only))
        ) as tif_pool:
            for (_i, _n, tif_url), res in zip(tif_only, tif_pool.map(_fetch_and_parse, tif_only)):
                _idx, name, parsed, err, byte_count, raw_hits, line_count, _exc, regexes, dl_elapsed = res
                if err is not None or parsed is None:
                    logger.warning("TIF source failed [%s]: %s (%.2fs)", name, err, dl_elapsed)
                    print(f"  {UI.yellow('[WARN]')} TIF source failed: {name}", file=sys.stderr)
                    continue
                _add_tif(tif_url, parsed, raw_hits, regexes)
                logger.info(
                    "Fetched TIF source [%s] %.2f MB | %d lines | %d domains%s in %.2fs",
                    name, byte_count / (1024 * 1024), line_count, raw_hits,
                    " (skip DNS)" if tif_skip_by_url.get(tif_url) else "", dl_elapsed,
                )

    unique_parsed_count = len(combined_domains)
    duplicates_removed = total_raw_domains - unique_parsed_count
    subdomains_collapsed = 0
    if collapse_subdomains and sort_output:
        before_collapse = len(combined_domains)
        if before_collapse >= 2:
            kept_domains: list[str] = []
            for d in combined_domains:
                last_dot = d.rfind(".")
                dot = d.find(".")
                covered = False
                while 0 <= dot < last_dot:
                    if d[dot + 1:] in combined_domains:
                        covered = True
                        break
                    dot = d.find(".", dot + 1)
                if not covered:
                    kept_domains.append(d)
            subdomains_collapsed = before_collapse - len(kept_domains)
            combined_domains.clear()
            kept_domains.sort()
            ordered_domains = kept_domains
        else:
            ordered_domains = list(combined_domains)
            combined_domains.clear()
        if subdomains_collapsed:
            print(
                f"  Collapsed {subdomains_collapsed:,} redundant subdomains "
                f"({before_collapse:,} -> {len(ordered_domains):,})"
            )
            logger.info(
                "Collapsed %d redundant subdomains (%d -> %d)",
                subdomains_collapsed, before_collapse, len(ordered_domains),
            )
    else:
        ordered_domains = sorted(combined_domains) if sort_output else list(combined_domains)
        combined_domains.clear()
        if collapse_subdomains:
            before_collapse = len(ordered_domains)
            ordered_domains, subdomains_collapsed = collapse_redundant_subdomains(ordered_domains)
            if subdomains_collapsed:
                print(
                    f"  Collapsed {subdomains_collapsed:,} redundant subdomains "
                    f"({before_collapse:,} -> {len(ordered_domains):,})"
                )
                logger.info(
                    "Collapsed %d redundant subdomains (%d -> %d)",
                    subdomains_collapsed, before_collapse, len(ordered_domains),
                )

    def _apply_allowlists(
        domains: list[str], config_key: str, label: str
    ) -> tuple[list[str], int]:
        """Drop domains covered by the allowlists named in config[config_key]."""
        raw_allows = config.get(config_key)
        allow_sources = (
            [str(x).strip() for x in raw_allows if str(x).strip()]
            if isinstance(raw_allows, list)
            else ([str(raw_allows).strip()] if isinstance(raw_allows, str) and raw_allows.strip() else [])
        )
        if not allow_sources:
            return domains, 0
        allow_exceptions: set[str] = set()
        cache_prefix = f"{label.lower()}_allowlist"

        def _fetch_allow(pair: tuple[int, str]) -> set[str]:
            allow_idx, allow_src = pair
            allow_lines, _ = fetch_source(
                allow_src,
                app_dir,
                timeout=timeout_seconds,
                retries=download_retries,
                cache_dir=blocklists_cache_dir,
                cache_max_age_hours=blocklist_cache_max_age_hours,
                cache_name=f"{cache_prefix}_{allow_idx}",
                stale_max_age_hours=stale_max_age_hours,
            )
            if any(ln.lstrip().startswith("@@") for ln in allow_lines):
                return collect_exceptions(allow_lines, accepted_options=accepted_options)
            plain_domains, _raw_hits, _line_count = parse_lines(
                allow_lines,
                strict_domain_only=True,
                accepted_options=accepted_options,
            )
            return set(plain_domains)

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(download_workers, len(allow_sources))
        ) as allow_pool:
            fut_to_src = {
                allow_pool.submit(_fetch_allow, (allow_idx, allow_src)): allow_src
                for allow_idx, allow_src in enumerate(allow_sources, start=1)
            }
            for fut in concurrent.futures.as_completed(fut_to_src):
                allow_src = fut_to_src[fut]
                try:
                    allow_exceptions.update(fut.result())
                except Exception as exc:
                    logger.warning("%s allowlist failed [%s]: %s", label, allow_src, exc)
                    print(
                        f"  {UI.yellow('[WARN]')} {label} allowlist failed ({allow_src}): {exc}",
                        file=sys.stderr,
                    )
        if not allow_exceptions:
            return domains, 0
        filtered, removed = apply_exceptions(domains, allow_exceptions)
        logger.info(
            "Applied %d %s allowlist rule(s): removed %d domains from %s list",
            len(allow_exceptions), label.lower(), removed, label,
        )
        return filtered, removed

    allowlisted_removed: int | None = None
    if not skip_exceptions:
        ordered_domains, allowlisted_removed = apply_exceptions(
            ordered_domains, exceptions
        )

    ordered_domains, plus_allow_removed = _apply_allowlists(ordered_domains, "plus_allowlists", "Plus")
    if plus_allow_removed:
        allowlisted_removed = (allowlisted_removed or 0) + plus_allow_removed
        print(f"  Plus allowlists removed {plus_allow_removed:,} domains")

    dead_removed = 0
    dead_recheck_candidates: list[str] = []
    dead_recheck_prior_nx: dict[str, set[str]] = {}
    dead_recheck_cache: DnsCache | None = None
    dns_errors_kept: int | None = None
    top_domains_matched: int | None = None
    top_sources: list[str] = []
    if top_domains_override is not None:
        if isinstance(top_domains_override, str) and top_domains_override.strip():
            top_sources.append(top_domains_override.strip())
    else:
        raw_top_list = config.get("top_domains_files")
        raw_top_single = config.get("top_domains_file", "")
        if isinstance(raw_top_list, list):
            top_sources.extend(str(x).strip() for x in raw_top_list if str(x).strip())
        if isinstance(raw_top_single, list):
            top_sources.extend(str(x).strip() for x in raw_top_single if str(x).strip())
        elif isinstance(raw_top_single, str) and raw_top_single.strip():
            if raw_top_single.strip() not in top_sources:
                top_sources.append(raw_top_single.strip())

    lite_output_name = str(config.get("lite_output_file", "") or "").strip()
    lite_output_path: Path | None = (
        _resolve_confined_path(
            app_dir, str(output_dir_name), lite_output_name, label="output_dir/lite_output_file"
        )
        if lite_output_name
        else None
    )
    lite_written_count: int | None = None
    lite_written_files: list[tuple[Path, int]] = []
    comment_prefix = "!" if output_format == "adblock" else "#"
    ordered_allows: list[str] = []

    def _apply_lite_allowlists(domains: list[str]) -> tuple[list[str], int]:
        return _apply_allowlists(domains, "lite_allowlists", "Lite")

    lite_check_domains: list[str] = []
    lite_bypass_domains: list[str] = []
    lite_regexes: dict[str, None] = {}
    lite_list_exceptions: set[str] = set()
    lite_raw_domains = 0
    lite_successful_sources = 0
    lite_failed_sources: list[str] = []

    if lite_output_path is not None and lite_entries:
        print(f"\n{UI.bold('[LITE]')} Downloading and parsing {len(lite_entries)} Lite blocklists...")
        lite_check_set: set[str] | dict[str, None] = set() if sort_output else {}
        lite_bypass_set: set[str] | dict[str, None] = set() if sort_output else {}
        lite_skip_map = {idx: skip_top for idx, (_name, _source, skip_top) in enumerate(lite_entries, start=1)}
        lite_indexed = [(idx, name, source) for idx, (name, source, _skip_top) in enumerate(lite_entries, start=1)]
        lite_pool_size = min(download_workers, len(lite_indexed))
        lite_pending: dict[int, tuple] = {}
        lite_next_idx = 1

        def _merge_lite_result(res) -> None:
            nonlocal lite_raw_domains, lite_successful_sources
            idx, name, parsed, err, byte_count, raw_hits, line_count, exc_set, regexes, dl_elapsed = res
            if err is not None or parsed is None:
                lite_failed_sources.append(name)
                logger.warning("Lite source failed [%s]: %s (%.2fs)", name, err, dl_elapsed)
                return
            if exc_set:
                lite_list_exceptions.update(exc_set)
            if regexes:
                lite_regexes.update(regexes)
            lite_raw_domains += raw_hits
            if lite_skip_map.get(idx, False):
                lite_bypass_set.update(parsed)
            else:
                lite_check_set.update(parsed)
            lite_successful_sources += 1
            logger.info(
                "Fetched Lite [%s] %.2f MB | %d lines | %d domains%s in %.2fs",
                name, byte_count / (1024 * 1024), line_count, raw_hits,
                " (skip top-check)" if lite_skip_map.get(idx, False) else "",
                dl_elapsed,
            )

        lite_uncached: list[tuple[int, str, str]] = []
        for idx, name, source in lite_indexed:
            cached_res = parsed_cache_by_url.get(source)
            if cached_res is not None:
                reused = (idx, name, *cached_res[2:])
                if sort_output:
                    _merge_lite_result(reused)
                else:
                    lite_pending[idx] = reused
            else:
                lite_uncached.append((idx, name, source))
        if lite_uncached:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(lite_pool_size, len(lite_uncached))) as lite_pool:
                lite_futures = [lite_pool.submit(_fetch_and_parse, item, collect_exc=(not skip_exceptions or keep_allow_rules)) for item in lite_uncached]
                for fut in concurrent.futures.as_completed(lite_futures):
                    res = fut.result()
                    idx = res[0]
                    if sort_output:
                        _merge_lite_result(res)
                    else:
                        lite_pending[idx] = res
                        while lite_next_idx in lite_pending:
                            _merge_lite_result(lite_pending.pop(lite_next_idx))
                            lite_next_idx += 1
        while not sort_output and lite_next_idx in lite_pending:
            _merge_lite_result(lite_pending.pop(lite_next_idx))
            lite_next_idx += 1
        parsed_cache_by_url.clear()

        if lite_successful_sources == 0:
            if fail_on_source_error:
                raise RuntimeError("All Lite blocklist fetches failed; Lite output was not updated.")
            logger.warning("All Lite blocklist fetches failed; skipping Lite output.")
            print(
                f"  {UI.yellow('[WARN]')} All Lite blocklist fetches failed; skipping Lite output.",
                file=sys.stderr,
            )
        else:
            if lite_failed_sources:
                if fail_on_source_error:
                    raise RuntimeError(
                        f"{len(lite_failed_sources)} Lite source(s) failed ({', '.join(lite_failed_sources)}); "
                        "Lite output was not updated (strict mode)."
                    )
                print(
                    f"  {UI.yellow('[WARN]')} {len(lite_failed_sources)} Lite source(s) failed: "
                    f"{', '.join(lite_failed_sources)}",
                    file=sys.stderr,
                )
            lite_check_domains = sorted(lite_check_set) if sort_output else list(lite_check_set)
            lite_bypass_domains = sorted(lite_bypass_set) if sort_output else list(lite_bypass_set)
            lite_check_set.clear()
            lite_bypass_set.clear()

    def _finalize_and_write_lite(
        lite_domains_in: list[str],
        *,
        src_ok: int,
        src_total: int,
        raw_count: int,
        regex_dict: dict[str, None] | None = None,
        exc_set: set[str] | None = None,
        note_label: str = "Lite",
    ) -> tuple[list[tuple[Path, int]], int]:
        lite_domains = list(lite_domains_in)
        if collapse_subdomains:
            lite_domains, _lite_collapsed = collapse_redundant_subdomains(lite_domains)
        if not skip_exceptions and exc_set:
            lite_domains, _ = apply_exceptions(lite_domains, exc_set)
        lite_domains, lite_allow_removed = _apply_lite_allowlists(lite_domains)
        lite_ordered_regexes = (
            (sorted(regex_dict) if sort_output else list(regex_dict))
            if regex_dict
            else []
        )
        lite_ordered_allows = (
            (sorted(exc_set) if sort_output else list(exc_set))
            if (keep_allow_rules and exc_set)
            else []
        )
        lite_ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        lite_discarded = max(0, raw_count - len(lite_domains))
        lite_dir = _resolve_confined_path(app_dir, str(output_dir_name), label="output_dir")
        written_files = _write_extrablock_formats(
            lite_dir,
            "Lite",
            lite_domains,
            include_header=include_header,
            timestamp=lite_ts,
            successful_sources=src_ok,
            total_sources=src_total,
            total_raw_domains=raw_count,
            total_discarded=lite_discarded,
            regex_rules=lite_ordered_regexes or None,
            allow_domains=lite_ordered_allows or None,
        )
        written_count = len(lite_domains)
        lite_total_mb = sum(sz for _p, sz in written_files) / (1024 * 1024)
        allow_note = f", {lite_allow_removed:,} allowlisted" if lite_allow_removed else ""
        print(
            f"  {UI.green('[LITE]')} Wrote {written_count:,} {note_label} domains across 3 formats "
            f"({lite_total_mb:.2f} MB total{allow_note}) in {lite_dir}"
        )
        logger.info(
            "Wrote Lite lists (%d domains, %.2f MB total): %s",
            written_count, lite_total_mb, ", ".join(p.name for p, _ in written_files),
        )
        return written_files, written_count

    trusted_skip_dns: list[str] = []
    if check_dead_domains or lite_output_path is not None:
        if check_dead_domains and bypass_dns_set:
            dns_candidate_domains: list[str] = []
            for d in ordered_domains:
                if d in bypass_dns_set:
                    trusted_skip_dns.append(d)
                else:
                    dns_candidate_domains.append(d)
            bypass_dns_set.clear()
            if trusted_skip_dns:
                logger.info(
                    "DNS skip_dns_check: %d domain(s) bypassed live DNS check",
                    len(trusted_skip_dns),
                )
        else:
            bypass_dns_set.clear()
            dns_candidate_domains = ordered_domains
        domains_for_dns = dns_candidate_domains
        if tif_entries and check_dead_domains:
            tif_plus_checked = set(dns_candidate_domains)
        known_alive: list[str] = []
        offline_dir = _resolve_confined_path(app_dir, OFFLINE_CHECK_DIR_NAME, label="offlinecheck")
        offline_dir.mkdir(parents=True, exist_ok=True)
        local_offline_files = sorted(
            p for p in offline_dir.iterdir()
            if p.is_file() and p.suffix.lower() in OFFLINE_CHECK_EXTENSIONS
        )
        if top_sources or local_offline_files:
            top_set: set[str] = set()
            needed_names = build_needed_names(dns_candidate_domains)
            if lite_check_domains:
                needed_names.update(build_needed_names(lite_check_domains))
            top_started = time.monotonic()
            loaded_top_paths: set[Path] = set()
            loaded_top_sources = 0
            # Resolve/download remote top sources first so we can check the unified extracted cache.
            resolved_remote_paths: list[tuple[str, Path]] = []
            failed_remote_sources: list[str] = []
            if top_sources:
                def _resolve_remote_top(src_item: str) -> Path:
                    resolved_src = CISCO_TOP_1M_URL if src_item.strip().lower() in {"cisco", "auto"} else src_item.strip()
                    if resolved_src.startswith(("http://", "https://")):
                        offline_dir.mkdir(parents=True, exist_ok=True)
                        dl_dir = offline_dir / TOP_DOMAINS_DOWNLOAD_SUBDIR
                        dl_dir.mkdir(parents=True, exist_ok=True)
                        parsed_url = urllib.parse.urlparse(resolved_src)
                        url_name = Path(parsed_url.path).name or "top-1m.csv.zip"
                        host_prefix = (parsed_url.hostname or "remote").replace(":", "_")
                        cache_path = _resolve_confined_path(dl_dir, f"{host_prefix}_{url_name}", label="top_domains_file")
                        return _download_top_domains_cached(resolved_src, cache_path, timeout=timeout_seconds).resolve()
                    local_p = Path(resolved_src)
                    if not local_p.is_absolute():
                        cand = app_dir / local_p
                        if not cand.is_file():
                            off_cand = offline_dir / local_p
                            if off_cand.is_file():
                                cand = off_cand
                        local_p = cand
                    if not local_p.is_file():
                        raise FileNotFoundError(f"Top domains file not found: {local_p}")
                    if top_domains_override is None and not local_p.resolve().is_relative_to(app_dir.resolve()):
                        raise ValueError(f"Top domains file escapes the application directory: {local_p}")
                    return local_p.resolve()

                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=min(download_workers, len(top_sources))
                ) as dl_top_pool:
                    fut_to_src = {dl_top_pool.submit(_resolve_remote_top, s): s for s in top_sources}
                    for fut in concurrent.futures.as_completed(fut_to_src):
                        src_item = fut_to_src[fut]
                        try:
                            resolved_remote_paths.append((src_item, fut.result()))
                        except Exception as exc:
                            failed_remote_sources.append(src_item)
                            logger.warning("Top domains source failed [%s]: %s", src_item, exc)
                            print(
                                f"  {UI.yellow('[WARN]')} Top-domains source failed ({src_item}): {exc}",
                                file=sys.stderr,
                            )

            remote_path_set = {rp for _s, rp in resolved_remote_paths}
            remaining_locals = [p for p in local_offline_files if p.resolve() not in remote_path_set]
            all_top_paths = [rp for _s, rp in resolved_remote_paths] + [p.resolve() for p in remaining_locals]

            combined_hit = False
            combined_spec = _combined_top_extracted_spec(offline_dir, all_top_paths)
            if combined_spec is not None:
                combined_path, combined_header = combined_spec
                cached_combined = _read_top_extracted(combined_path, combined_header, needed_names)
                if cached_combined is not None:
                    top_set.update(cached_combined)
                    loaded_top_paths.update(all_top_paths)
                    loaded_top_sources = len(all_top_paths)
                    combined_hit = True
                    logger.info(
                        "Matched %d relevant top domains from unified cache (%d source(s)) in %.2fs",
                        len(top_set), loaded_top_sources, time.monotonic() - top_started,
                    )

            if not combined_hit:
                if resolved_remote_paths:
                    def _load_top_src(item: tuple[str, Path]):
                        src_item, resolved_p = item
                        t0 = time.monotonic()
                        loaded = load_top_domains(
                            str(resolved_p),
                            app_dir,
                            timeout=timeout_seconds,
                            cache_dir=offline_dir,
                            needed=needed_names,
                            confine=top_domains_override is None,
                        )
                        return loaded, resolved_p, time.monotonic() - t0

                    with concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(download_workers, len(resolved_remote_paths))
                    ) as top_pool:
                        fut_to_src = {top_pool.submit(_load_top_src, item): item[0] for item in resolved_remote_paths}
                        for fut in concurrent.futures.as_completed(fut_to_src):
                            src_item = fut_to_src[fut]
                            try:
                                loaded, resolved_p, dt = fut.result()
                                top_set.update(loaded)
                                loaded_top_paths.add(resolved_p)
                                loaded_top_sources += 1
                                logger.info(
                                    "Matched %d relevant top domains from %s in %.2fs",
                                    len(loaded), src_item, dt,
                                )
                            except Exception as exc:
                                logger.warning("Top domains source failed [%s]: %s", src_item, exc)
                                print(
                                    f"  {UI.yellow('[WARN]')} Top-domains source failed ({src_item}): {exc}",
                                    file=sys.stderr,
                                )
                if remaining_locals:
                    def _load_local_top(local_p: Path):
                        t0 = time.monotonic()
                        loaded = load_top_domains(
                            str(local_p.resolve()),
                            app_dir,
                            timeout=timeout_seconds,
                            cache_dir=offline_dir,
                            needed=needed_names,
                        )
                        return loaded, local_p.resolve(), time.monotonic() - t0

                    with concurrent.futures.ThreadPoolExecutor(
                        max_workers=min(download_workers, len(remaining_locals))
                    ) as local_pool:
                        fut_to_local = {
                            local_pool.submit(_load_local_top, p): p for p in remaining_locals
                        }
                        for fut in concurrent.futures.as_completed(fut_to_local):
                            local_p = fut_to_local[fut]
                            try:
                                loaded, resolved_local, dt = fut.result()
                                top_set.update(loaded)
                                loaded_top_paths.add(resolved_local)
                                loaded_top_sources += 1
                                logger.info(
                                    "Matched %d relevant top domains from manual file %s in %.2fs",
                                    len(loaded), local_p.name, dt,
                                )
                            except Exception as exc:
                                logger.warning("Manual offlinecheck file failed [%s]: %s", local_p.name, exc)
                                print(
                                    f"  {UI.yellow('[WARN]')} Offline check file failed ({local_p.name}): {exc}",
                                    file=sys.stderr,
                                )
                if combined_spec is not None and len(loaded_top_paths) == len(all_top_paths):
                    if _build_combined_top_extracted(offline_dir, all_top_paths, combined_spec[0], combined_spec[1]):
                        logger.info("Built unified top-list cache from %d source(s)", len(all_top_paths))
            logger.info(
                "Top-list stage finished in %.2fs (%d source(s), %d matched domains)",
                time.monotonic() - top_started, loaded_top_sources, len(top_set),
            )
            stale_extracted = cleanup_top_extracted(offline_dir)
            if stale_extracted:
                logger.info("Deleted %d unused extracted top-list file(s)", stale_extracted)
            known_alive, domains_for_dns = partition_known_alive_domains(dns_candidate_domains, top_set)
            top_domains_matched = len(known_alive)
            if check_dead_domains and sort_output:
                ordered_domains = []
            offline_step = f"[2/{total_steps}]"
            print(
                f"\n{UI.bold(offline_step)} Top-1M offline check ({loaded_top_sources} list(s)): "
                f"{top_domains_matched:,} matched (DNS skipped), {len(domains_for_dns):,} remaining for online DNS check."
            )
            logger.info(
                "Top-1M offline check (%d source(s)): %d matched, %d remaining for DNS",
                loaded_top_sources, top_domains_matched, len(domains_for_dns),
            )
            if lite_output_path is not None and lite_entries and lite_successful_sources > 0:
                lite_matched, lite_dropped = partition_known_alive_domains(lite_check_domains, top_set)
                logger.info(
                    "Lite Top-1M filter: %d matched, %d dropped, %d raw-inserted (skip_top_check)",
                    len(lite_matched), len(lite_dropped), len(lite_bypass_domains),
                )
                combined_lite = (
                    sorted(set(lite_matched) | set(lite_bypass_domains))
                    if sort_output
                    else list(dict.fromkeys(lite_matched + lite_bypass_domains))
                )
                lite_written_files, lite_written_count = _finalize_and_write_lite(
                    combined_lite,
                    src_ok=lite_successful_sources,
                    src_total=len(lite_entries),
                    raw_count=lite_raw_domains,
                    regex_dict=lite_regexes,
                    exc_set=lite_list_exceptions,
                    note_label="Lite",
                )
            elif lite_output_path is not None and not lite_entries:
                lite_written_files, lite_written_count = _finalize_and_write_lite(
                    known_alive,
                    src_ok=successful_sources,
                    src_total=len(entries),
                    raw_count=total_raw_domains,
                    note_label="top-list",
                )
            del top_set, needed_names
        elif lite_output_path is not None and lite_entries and lite_successful_sources > 0:
            combined_lite = (
                sorted(set(lite_check_domains) | set(lite_bypass_domains))
                if sort_output
                else list(dict.fromkeys(lite_check_domains + lite_bypass_domains))
            )
            lite_written_files, lite_written_count = _finalize_and_write_lite(
                combined_lite,
                src_ok=lite_successful_sources,
                src_total=len(lite_entries),
                raw_count=lite_raw_domains,
                regex_dict=lite_regexes,
                exc_set=lite_list_exceptions,
                note_label="Lite",
            )

    if check_dead_domains:
        resolved_dns_mode = dns_mode
        if resolved_dns_mode == "auto":
            probe_timeout = min(dns_timeout_seconds, 2.0)
            fallback_probe = dns_fallback_server or None
            if fallback_probe == dns_server:
                fallback_probe = None
            primary_candidates = [c for c in (dns_server, fallback_probe) if c]
            all_candidates = list(dict.fromkeys(primary_candidates + list(dns_resolvers or [])))
            udp_ok, probe_summary, probe_failures = _probe_udp_resolvers(
                all_candidates, timeout=probe_timeout, port=dns_port
            )
            if not udp_ok and probe_failures.get("timeout"):
                logger.warning(
                    "UDP DNS probe failed (%s); retrying once in 3s with a longer timeout",
                    probe_summary,
                )
                time.sleep(3.0)
                udp_ok, probe_summary, probe_failures = _probe_udp_resolvers(
                    all_candidates, timeout=max(2.5, probe_timeout), port=dns_port
                )
            if udp_ok:
                logger.info("UDP DNS probe: %s", probe_summary)
            else:
                msg = (
                    f"No DNS resolver answered on UDP port {dns_port} ({probe_summary}). "
                    "Falling back to DoH, which is slower and only uses Cloudflare and Google. "
                    "A VPN, firewall or security software that blocks outside DNS is the usual cause."
                )
                logger.warning(msg)
                print(f"  {UI.yellow('[WARN]')} {msg}", file=sys.stderr)
            resolved_dns_mode = "udp" if udp_ok else "doh"
        effective_dns_timeout = (
            dns_doh_timeout_seconds if resolved_dns_mode == "doh" else dns_timeout_seconds
        )

        dns_cache = DnsCache(
            _resolve_confined_path(app_dir, dns_cache_name, label="dns_cache_file")
            if dns_cache_name
            else None,
            dns_cache_ttl_days,
            dead_ttl_days=dns_dead_cache_ttl_days,
        )
        domains_for_dns_full = domains_for_dns
        cached_alive: list[str] = []
        if dns_cache.enabled:
            cached_alive, domains_for_dns = dns_cache.split(domains_for_dns_full)
            if cached_alive:
                print(
                    f"  DNS cache: {len(cached_alive):,} domains verified alive within the last "
                    f"{dns_cache_ttl_days:g} day(s) skipped; {len(domains_for_dns):,} left to check."
                )
        cached_dead: list[str] = []
        if dns_cache.dead_enabled:
            cached_dead, domains_for_dns = dns_cache.split_dead(domains_for_dns)
            if cached_dead:
                print(
                    f"  DNS cache: {len(cached_dead):,} domains confirmed dead within the last "
                    f"{dns_dead_cache_ttl_days:g} day(s) removed; {len(domains_for_dns):,} left to check."
                )
                logger.info("DNS dead cache: %d confirmed-dead domain(s) removed without a lookup", len(cached_dead))
        logger.info(
            "DNS stage: %d domains to check (%d skipped via cache: %d alive, %d dead), mode=%s, "
            "resolvers=%d, concurrency=%d, rate=%g/s",
            len(domains_for_dns), len(cached_alive) + len(cached_dead), len(cached_alive),
            len(cached_dead), resolved_dns_mode,
            len(dns_resolvers or [dns_server]), dns_concurrency, dns_max_domains_per_sec,
        )
        dns_started = time.monotonic()
        on_verified = dns_cache.mark_alive if dns_cache.enabled else None
        checked_count = len(domains_for_dns)
        errored_domains: list[str] = []
        try:
            dns_alive, dead_removed, dns_errors_kept = filter_dead_domains(
                domains_for_dns,
                dns_server=dns_server,
                dns_fallback_server=dns_fallback_server or None,
                dns_resolvers=dns_resolvers,
                dns_failover_threshold=dns_failover_threshold,
                dns_port=dns_port,
                dns_mode=resolved_dns_mode,
                concurrency=dns_concurrency,
                workers=dns_workers,
                timeout=effective_dns_timeout,
                dns_retries=dns_retries,
                keep_on_error=dns_keep_on_error,
                drop_nodata=dns_drop_nodata,
                dns_confirm_dead_count=dns_confirm_dead_count,
                dns_delay_ms=dns_delay_ms,
                dns_max_domains_per_sec=dns_max_domains_per_sec,
                enable_apex_short_circuit=not collapse_subdomains,
                errored_out=errored_domains,
                step_label=f"[{total_steps}/{total_steps}]",
                on_verified=on_verified,
                nx_votes_out=dead_recheck_prior_nx if dns_cache.dead_enabled else None,
            )
            dns_error_retry_threshold = _as_number(
                config.get("dns_error_retry_threshold", 1000),
                key="dns_error_retry_threshold",
                kind=int,
                minimum=0,
            )
            dns_max_error_retries = _as_number(
                config.get("dns_max_error_retries", 10),
                key="dns_max_error_retries",
                kind=int,
                minimum=0,
            )
            if len(errored_domains) > dns_error_retry_threshold and dns_max_error_retries > 0:
                dns_alive_set = set(dns_alive)
                no_progress_passes = 0
                for retry_pass in range(1, dns_max_error_retries + 1):
                    if len(errored_domains) <= dns_error_retry_threshold:
                        break
                    print(
                        f"\n{UI.yellow(f'[RETRY {retry_pass}]')} Re-running {len(errored_domains):,} "
                        f"DNS-errored domains (target <= {dns_error_retry_threshold:,})..."
                    )
                    logger.info(
                        "DNS error retry pass %d: re-running %d domains",
                        retry_pass, len(errored_domains),
                    )
                    time.sleep(2.0)
                    next_errored: list[str] = []
                    retry_alive, _retry_dead, _retry_err_count = filter_dead_domains(
                        errored_domains,
                        dns_server=dns_server,
                        dns_fallback_server=dns_fallback_server or None,
                        dns_resolvers=dns_resolvers,
                        dns_failover_threshold=dns_failover_threshold,
                        dns_port=dns_port,
                        dns_mode=resolved_dns_mode,
                        concurrency=dns_concurrency,
                        workers=dns_workers,
                        timeout=effective_dns_timeout,
                        dns_retries=dns_retries,
                        keep_on_error=dns_keep_on_error,
                        drop_nodata=dns_drop_nodata,
                        dns_confirm_dead_count=dns_confirm_dead_count,
                        dns_delay_ms=dns_delay_ms,
                        dns_max_domains_per_sec=dns_max_domains_per_sec,
                        enable_apex_short_circuit=not collapse_subdomains,
                        errored_out=next_errored,
                        step_label=None,
                        on_verified=on_verified,
                    )
                    retry_alive_set = set(retry_alive)
                    for d in errored_domains:
                        if d in retry_alive_set:
                            dns_alive_set.add(d)
                        else:
                            dns_alive_set.discard(d)
                    if len(next_errored) >= len(errored_domains):
                        no_progress_passes += 1
                    else:
                        no_progress_passes = 0
                    errored_domains = next_errored
                    if no_progress_passes >= 2:
                        logger.warning(
                            "Stopping DNS error retries after %d passes with no reduction (%d remaining)",
                            no_progress_passes, len(errored_domains),
                        )
                        break
                dns_alive = [d for d in domains_for_dns if d in dns_alive_set]
                dead_removed = checked_count - len(dns_alive)
                dns_errors_kept = len(errored_domains) if dns_keep_on_error else 0
        finally:
            dns_cache.save(force=True)
        if dns_cache.dead_enabled and resolved_dns_mode == "udp":
            not_dead = set(dns_alive)
            not_dead.update(errored_domains)
            dead_recheck_candidates = [d for d in domains_for_dns if d not in not_dead]
            del not_dead
            dead_recheck_cache = dns_cache
        elif dns_cache.dead_enabled and dead_removed > 0:
            msg = (
                "Dead re-check skipped: it needs plain UDP DNS (port 53), and this run used DoH. "
                "Dead domains are not cached this run."
            )
            if dns_mode == "doh":
                logger.info(msg)
            else:
                logger.warning(msg)
                print(f"  {UI.yellow('[WARN]')} {msg}", file=sys.stderr)
        dead_removed += len(cached_dead)
        del cached_dead
        if cached_alive:
            alive_all = set(dns_alive)
            alive_all.update(cached_alive)
            dns_alive = [d for d in domains_for_dns_full if d in alive_all]
            del alive_all
        logger.info(
            "DNS stage finished in %.1fs: %d alive, %d dead removed, %d errors kept",
            time.monotonic() - dns_started, len(dns_alive), dead_removed, dns_errors_kept or 0,
        )
        del domains_for_dns, domains_for_dns_full, cached_alive
        if top_domains_matched is not None or trusted_skip_dns:
            if sort_output:
                ordered_domains = sorted(trusted_skip_dns + known_alive + dns_alive)
                del known_alive, dns_alive, trusted_skip_dns
            else:
                keep_alive_set = set(trusted_skip_dns) | set(known_alive) | set(dns_alive)
                del known_alive, dns_alive, trusted_skip_dns
                ordered_domains = [
                    d for d in ordered_domains if d in keep_alive_set
                ]
                del keep_alive_set
        else:
            ordered_domains = dns_alive
        if dns_errors_kept:
            share = dns_errors_kept / checked_count if checked_count else 0.0
            note = (
                " The dead-domain filter was largely ineffective (rate limiting or "
                "blocked DNS?)."
                if share > 0.05
                else ""
            )
            print(
                f"{UI.yellow('[WARN]')} {dns_errors_kept:,} domains hit DNS lookup "
                f"errors and were handled per dns_keep_on_error.{note}",
                file=sys.stderr,
            )

    output_dir_path = _resolve_confined_path(app_dir, str(output_dir_name), label="output_dir")
    timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    total_discarded = duplicates_removed + subdomains_collapsed + (allowlisted_removed or 0) + dead_removed
    ordered_regexes = sorted(combined_regexes) if sort_output else list(combined_regexes)
    plus_written_files = _write_extrablock_formats(
        output_dir_path,
        "Plus",
        ordered_domains,
        include_header=include_header,
        timestamp=timestamp,
        successful_sources=successful_sources,
        total_sources=len(entries),
        total_raw_domains=total_raw_domains,
        total_discarded=total_discarded,
        regex_rules=ordered_regexes or None,
        allow_domains=ordered_allows or None,
    )
    format_idx = {"hosts": 0, "domains": 1, "adblock": 2}[output_format]
    output_path, output_bytes = plus_written_files[format_idx]
    header_lines = [""] * 9 if include_header else []

    tif_written_files: list[tuple[Path, int]] = []
    tif_ok = sum(1 for _name, url, _skip in tif_entries if url in tif_loaded_urls)
    if tif_entries and tif_ok:
        if collapse_subdomains:
            tif_domains, _tif_collapsed = collapse_redundant_subdomains(sorted(tif_raw))
        else:
            tif_domains = sorted(tif_raw)
        tif_raw.clear()
        tif_domains, _tif_allow_removed = _apply_allowlists(tif_domains, "tif_allowlists", "TIF")
        if check_dead_domains:
            tif_domains, tif_unknown = select_tif_domains(
                tif_domains, tif_bypass, set(ordered_domains), tif_plus_checked
            )
            if tif_unknown:
                tif_cached_alive: list[str] = []
                if dns_cache.enabled:
                    tif_cached_alive, tif_unknown = dns_cache.split(tif_unknown)
                if dns_cache.dead_enabled:
                    _tif_cached_dead, tif_unknown = dns_cache.split_dead(tif_unknown)
                tif_dns_alive: list[str] = []
                tif_errored: list[str] = []
                if tif_unknown:
                    print(f"\n  TIF: checking {len(tif_unknown):,} domains the Plus check did not cover...")
                    try:
                        tif_dns_alive, _tif_dead, _tif_err = filter_dead_domains(
                            tif_unknown,
                            dns_server=dns_server,
                            dns_fallback_server=dns_fallback_server or None,
                            dns_resolvers=dns_resolvers,
                            dns_failover_threshold=dns_failover_threshold,
                            dns_port=dns_port,
                            dns_mode=resolved_dns_mode,
                            concurrency=dns_concurrency,
                            workers=dns_workers,
                            timeout=effective_dns_timeout,
                            dns_retries=dns_retries,
                            keep_on_error=dns_keep_on_error,
                            drop_nodata=dns_drop_nodata,
                            dns_confirm_dead_count=dns_confirm_dead_count,
                            dns_delay_ms=dns_delay_ms,
                            dns_max_domains_per_sec=dns_max_domains_per_sec,
                            enable_apex_short_circuit=not collapse_subdomains,
                            errored_out=tif_errored,
                            step_label=None,
                            on_verified=dns_cache.mark_alive if dns_cache.enabled else None,
                            nx_votes_out=dead_recheck_prior_nx if dead_recheck_cache is not None else None,
                        )
                    finally:
                        dns_cache.save(force=True)
                    if dead_recheck_cache is not None:
                        not_dead = set(tif_dns_alive)
                        not_dead.update(tif_errored)
                        dead_recheck_candidates.extend(d for d in tif_unknown if d not in not_dead)
                tif_domains.extend(tif_cached_alive)
                tif_domains.extend(tif_dns_alive)
            if sort_output:
                tif_domains.sort()
        tif_written_files = _write_extrablock_formats(
            output_dir_path,
            "TIF",
            tif_domains,
            include_header=include_header,
            timestamp=timestamp,
            successful_sources=tif_ok,
            total_sources=len(tif_entries),
            total_raw_domains=tif_raw_hits,
            total_discarded=max(0, tif_raw_hits - len(tif_domains)),
            regex_rules=(sorted(tif_regexes) if sort_output else list(tif_regexes)) or None,
        )
        print(f"  TIF list: {len(tif_domains):,} domains from {tif_ok}/{len(tif_entries)} sources")
        logger.info(
            "Wrote TIF lists (%d domains from %d/%d sources): %s",
            len(tif_domains), tif_ok, len(tif_entries),
            ", ".join(p.name for p, _ in tif_written_files),
        )
    elif tif_entries:
        logger.warning("TIF list not written: none of its %d source(s) could be loaded", len(tif_entries))
        print(f"  {UI.yellow('[WARN]')} TIF list not written: none of its sources could be loaded.", file=sys.stderr)

    bundle_files = sorted(
        [p for p, _ in lite_written_files]
        + [p for p, _ in plus_written_files]
        + [p for p, _ in tif_written_files]
    )
    if bundle_files:
        zip_bundle_path = _resolve_confined_path(output_dir_path, "ExtraBlock.zip", label="ExtraBlock.zip")
        tmp_zip = zip_bundle_path.with_name(f"{zip_bundle_path.name}.{threading.get_ident()}.tmp")
        try:
            with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                for txt_file in bundle_files:
                    zf.write(txt_file, arcname=txt_file.name)
            _atomic_replace(tmp_zip, zip_bundle_path)
            logger.info("Bundled %d files into %s", len(bundle_files), zip_bundle_path)
        except BaseException:
            tmp_zip.unlink(missing_ok=True)
            raise
    allow_written = len(ordered_allows)
    regex_written = len(ordered_regexes)
    output_lines = (
        len(header_lines)
        + len(ordered_domains)
        + (regex_written + allow_written if output_format == "adblock" else 0)
    )
    total_elapsed = time.monotonic() - started_all
    logger.info(
        "Wrote %d domains (%d lines, %.2f MB) to %s in %.2fs total",
        len(ordered_domains), output_lines, output_bytes / (1024 * 1024), output_path, total_elapsed,
    )
    print_summary(
        total_raw=total_raw_domains,
        unique_parsed=unique_parsed_count,
        regex_count=len(combined_regexes),
        allow_count=allow_written,
        duplicates_removed=duplicates_removed,
        subdomains_collapsed=subdomains_collapsed,
        dead_removed=dead_removed,
        remaining=len(ordered_domains),
        total_bytes_parsed=total_bytes_parsed,
        output_bytes=output_bytes,
        total_lines_parsed=total_lines_parsed,
        output_lines=output_lines,
        failed_sources=failed_sources,
        output_path=output_path,
        lite_output_path=lite_written_files[format_idx][0] if lite_written_files else None,
        lite_output_paths=[p for p, _ in lite_written_files] if lite_written_files else None,
        lite_count=lite_written_count,
        elapsed=total_elapsed,
        allowlisted_removed=allowlisted_removed,
        top_domains_matched=top_domains_matched,
        dns_errors_kept=dns_errors_kept,
    )
    if dead_recheck_cache is not None and dead_recheck_candidates:
        _recheck_dead_and_cache(
            dead_recheck_candidates,
            dead_recheck_cache,
            logger=logger,
            resolvers=list(dns_resolvers or [dns_server, dns_fallback_server]),
            dns_port=dns_port,
            timeout=dns_timeout_seconds,
            required_resolvers=dns_dead_confirm_resolvers,
            max_queries_per_sec=dns_max_domains_per_sec,
            concurrency=dns_concurrency,
            query_delay_ms=dns_delay_ms,
            drop_nodata=dns_drop_nodata,
            prior_nx_groups=dead_recheck_prior_nx,
        )
    return output_path


def _recheck_dead_and_cache(
    candidates: list[str],
    dns_cache: DnsCache,
    *,
    logger: logging.Logger,
    resolvers: list[str],
    dns_port: int,
    timeout: float,
    required_resolvers: int,
    max_queries_per_sec: float,
    concurrency: int,
    query_delay_ms: float = 0.0,
    drop_nodata: bool = False,
    prior_nx_groups: dict[str, set[str]] | None = None,
) -> None:
    """Post-output pass: cache domains confirmed NXDOMAIN across multiple DNS providers."""
    clean_resolvers: list[str] = []
    for r in resolvers:
        if r and r not in clean_resolvers:
            clean_resolvers.append(r)
    provider_count = len({_resolver_group(r) for r in clean_resolvers})
    if provider_count < required_resolvers:
        msg = (
            f"Dead re-check skipped: it needs resolvers from {required_resolvers} different "
            f"providers, but dns_resolvers has {provider_count}. Dead domains will not be cached."
        )
        logger.warning(msg)
        print(f"\n{UI.yellow('[WARN]')} {msg}", file=sys.stderr)
        return
    print(
        f"\n{UI.bold('[post]')} Re-checking {len(candidates):,} dead domains on "
        f"{required_resolvers}+ DNS providers before caching them "
        f"(output files are already written; Ctrl+C here is safe)..."
    )
    started = time.monotonic()
    results: dict = {"dead": set(), "alive": set(), "queries": 0, "skipped": "", "starved": 0}
    interrupted = False
    failure: Exception | None = None

    def _save_progress(new_dead: list[str], new_alive: list[str]) -> None:
        if new_dead:
            dns_cache.mark_dead(new_dead)
        if new_alive:
            dns_cache.mark_alive(new_alive)

    try:
        confirm_dead_domains(
            candidates,
            resolvers=clean_resolvers,
            dns_port=dns_port,
            timeout=timeout,
            required_resolvers=required_resolvers,
            max_queries_per_sec=max_queries_per_sec,
            concurrency=concurrency,
            query_delay_ms=query_delay_ms,
            drop_nodata=drop_nodata,
            results=results,
            on_checkpoint=_save_progress,
            prior_nx_groups=prior_nx_groups,
        )
    except KeyboardInterrupt:
        interrupted = True
    except Exception as exc:
        failure = exc
        logger.warning("Dead re-check failed: %s", exc)
        print(f"  {UI.yellow('[WARN]')} Dead re-check failed: {exc}", file=sys.stderr)
    if results["skipped"] and failure is None:
        msg = f"Dead re-check skipped: {results['skipped']}. Dead domains will not be cached this run."
        logger.warning(msg)
        print(f"\n{UI.yellow('[WARN]')} {msg}", file=sys.stderr)
        return
    confirmed = [d for d in candidates if d in results["dead"]]
    came_alive = [d for d in candidates if d in results["alive"]]
    unconfirmed_count = len(candidates) - len(confirmed) - len(came_alive)
    try:
        if confirmed:
            dns_cache.mark_dead(confirmed)
        if came_alive:
            dns_cache.mark_alive(came_alive)
    finally:
        dns_cache.save(force=True)
    if results["starved"]:
        msg = (
            f"Dead re-check: {results['starved']:,} domain(s) could not be confirmed because fewer "
            f"than {required_resolvers} DNS providers were responding at the time (network or "
            "resolver outage?)."
        )
        logger.warning(msg)
        print(f"\n{UI.yellow('[WARN]')} {msg}", file=sys.stderr)
    state = "failed" if failure is not None else ("interrupted" if interrupted else "finished")
    logger.info(
        "Dead re-check %s in %.1fs: %d confirmed dead (cached), %d answered alive, "
        "%d unconfirmed, %d queries",
        state, time.monotonic() - started, len(confirmed), len(came_alive),
        unconfirmed_count, results["queries"],
    )
    if interrupted or failure is not None:
        print(
            f"\n{UI.yellow('[WARN]')} Dead re-check {state}; saved the {len(confirmed):,} confirmed "
            f"dead and {len(came_alive):,} alive domains found so far.",
            file=sys.stderr,
        )
    else:
        print(
            f"\n  Dead re-check: {len(confirmed):,} confirmed dead and cached, "
            f"{len(came_alive):,} answered alive (kept next run), {unconfirmed_count:,} unconfirmed "
            f"(checked normally next run)."
        )


def _probe_single_source(
    source: str, base_dir: Path, timeout: float = 15.0
) -> tuple[bool, str]:
    """Return (is_reachable, status_detail) for a blocklist URL or local path."""
    if not source.startswith(("http://", "https://")):
        try:
            local_path = _resolve_confined_path(base_dir, source, label="local blocklist")
        except ValueError:
            return False, "path outside application directory"
        return (local_path.is_file(), "local file" if local_path.is_file() else "file not found")

    headers = {"User-Agent": "BlocklistCombiner/1.0 (+https://github.com)"}
    for method in ("HEAD", "GET"):
        req_headers = dict(headers)
        if method == "GET":
            req_headers["Range"] = "bytes=0-511"
        req = urllib.request.Request(source, headers=req_headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                status = getattr(resp, "status", 200) or 200
                ctype = (resp.headers.get("Content-Type") or "").lower()
                if method == "HEAD" and "text/html" in ctype:
                    continue
                if method == "GET" and "text/html" in ctype:
                    head_bytes = resp.read(512).lstrip().lower()
                    if head_bytes.startswith((b"<!doctype html", b"<html")):
                        return False, "HTML page (not a blocklist)"
                return (200 <= status < 400, f"HTTP {status}")
        except urllib.error.HTTPError as exc:
            if method == "HEAD" and exc.code in (400, 403, 405, 501):
                continue
            return False, f"HTTP {exc.code}"
        except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            return False, str(exc)
    return False, "unreachable"


def check_sources_reachability(config_path: Path, *, prune: bool = False) -> tuple[int, int]:
    """Check all configured blocklist URLs for reachability and optionally prune dead ones."""
    app_dir = config_path.resolve().parent
    config = load_config(config_path)
    raw_entries = config.get("blocklists", [])
    if not isinstance(raw_entries, list) or not raw_entries:
        raise ValueError("No blocklists found in config.json.")

    timeout = float(config.get("source_check_timeout_seconds", 15))
    urls_to_check: list[tuple[int, str, str]] = []
    for idx, item in enumerate(raw_entries):
        if isinstance(item, str):
            url = item.strip()
            name = f"List {idx + 1}"
        elif isinstance(item, dict):
            url = str(item.get("url", "")).strip()
            name = str(item.get("name", f"List {idx + 1}")).strip() or f"List {idx + 1}"
        else:
            continue
        if url:
            urls_to_check.append((idx, name, url))

    print(f"Checking reachability of {len(urls_to_check)} configured blocklist URLs...")
    results: dict[int, tuple[bool, str]] = {}

    def _check(entry: tuple[int, str, str]) -> tuple[int, bool, str]:
        idx, _name, url = entry
        ok, detail = _probe_single_source(url, app_dir, timeout=timeout)
        return idx, ok, detail

    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for idx, ok, detail in pool.map(_check, urls_to_check):
            results[idx] = (ok, detail)

    alive_indices: set[int] = set()
    dead_count = 0
    for idx, name, url in urls_to_check:
        ok, detail = results[idx]
        if ok:
            alive_indices.add(idx)
            print(f"  {UI.green('[OK]')}   {name} ({detail})")
        else:
            dead_count += 1
            print(f"  {UI.red('[DEAD]')} {name} -> {url} ({detail})")

    if prune and dead_count > 0:
        kept = [item for idx, item in enumerate(raw_entries) if idx in alive_indices]
        config["blocklists"] = kept
        tmp_cfg = config_path.with_name(config_path.name + ".tmp")
        tmp_cfg.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        _atomic_replace(tmp_cfg, config_path)
        print(f"\nPruned {dead_count} dead source(s) from {config_path}. {len(kept)} remaining.")
    elif prune:
        print(f"\nAll {len(alive_indices)} sources are reachable; {config_path} unchanged.")
    else:
        print(f"\nReachable: {len(alive_indices)} | Dead: {dead_count}")

    return len(alive_indices), dead_count


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Combine multiple blocklists, deduplicate, and prune dead domains via 1.1.1.1."
    )
    parser.add_argument(
        "-c",
        "--config",
        type=Path,
        default=resolve_app_dir() / DEFAULT_CONFIG_NAME,
        help="Path to config.json (defaults to config.json next to the script).",
    )
    parser.add_argument(
        "--no-dns",
        action="store_true",
        help="Skip Cloudflare DNS dead-domain check for this run.",
    )
    parser.add_argument(
        "--dns-mode",
        choices=["auto", "udp", "doh"],
        default=None,
        help="DNS lookup mode: auto (prefers fast UDP 53), udp, or doh.",
    )
    parser.add_argument(
        "-f",
        "--format",
        choices=["domains", "hosts", "adblock"],
        default=None,
        help="Override output_format from config.json.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Abort without writing output if any blocklist fails to download or parse.",
    )
    parser.add_argument(
        "--check-sources",
        action="store_true",
        help="Check whether all blocklist URLs in config.json are reachable without downloading full lists.",
    )
    parser.add_argument(
        "--prune-dead-sources",
        action="store_true",
        help="Check all blocklist URLs in config.json and remove any unreachable/dead ones.",
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        default=None,
        help="Override log_level from config.json for combine_blocklists.log.",
    )
    parser.add_argument(
        "--top-domains",
        default=None,
        help="Path to a local top-domains list (.txt, .csv, .gz, .zip) for offline pre-filtering before DNS checks.",
    )
    args = parser.parse_args()

    try:
        if args.check_sources or args.prune_dead_sources:
            check_sources_reachability(args.config, prune=args.prune_dead_sources)
            return 0
        combine_blocklists(
            args.config,
            force_no_dns=args.no_dns,
            format_override=args.format,
            dns_mode_override=args.dns_mode,
            strict_sources=args.strict,
            log_level_override=args.log_level,
            top_domains_override=args.top_domains,
        )
    except KeyboardInterrupt:
        print(f"\n{UI.red('Interrupted:')} output file was not updated.", file=sys.stderr)
        return 130
    except Exception as exc:
        logger = logging.getLogger("blocklist_combiner")
        if logger.handlers:
            logger.exception("Fatal error: %s", exc)
            _close_logger_handlers(logger)
        else:
            print(f"\n{UI.red('Error:')} {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
