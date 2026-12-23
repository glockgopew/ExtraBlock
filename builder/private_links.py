"""Keep private list links out of the repository.

config.json in the repository holds placeholders such as ${NETAPI_TIF_URL} instead of
private links. The Build lists workflow passes the repository's secrets to this script:

    python3 private_links.py fill config.json
        Replaces every ${NAME} with the secret NAME. A list whose secret is not set is
        switched off (or dropped from a plain list of links), with a warning in the run.

    python3 private_links.py redact combine_blocklists.log
        Replaces every secret value in the given files with ***, so the log can be kept
        as a download without showing the links.

Secrets can arrive as JSON in SECRETS_JSON or directly as environment variables.
"""

from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path
from urllib.parse import quote, quote_plus, urlsplit

PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")
ENTRY_LIST_KEYS = {"blocklists", "lite_blocklists", "tif_blocklists"}
KNOWN_SECRET_VARS = (
    "UMBRELLA_TOP1M_URL",
    "TRANCO_TOP1M_URL",
    "BUILTWITH_TOP1M_URL",
    "OPENPAGERANK_TOP10M_URL",
    "PGL_YOYO_URL",
    "NETAPI_TIF_URL",
    "CLOUDFLARE_RADAR_TOKEN",
)


def load_secrets() -> dict[str, str]:
    raw = os.environ.get("SECRETS_JSON")
    if raw:
        try:
            data = json.loads(raw)
            if isinstance(data, dict):
                return {
                    str(name).upper(): value.strip()
                    for name, value in data.items()
                    if isinstance(value, str) and value.strip()
                }
            print("::warning::SECRETS_JSON is not a JSON object; falling back to individual env vars.")
        except json.JSONDecodeError as exc:
            print(f"::warning::SECRETS_JSON is not valid JSON ({exc}); falling back to individual env vars.")
    return {
        name: os.environ[name].strip()
        for name in KNOWN_SECRET_VARS
        if os.environ.get(name, "").strip()
    }


def fill_config(path: Path, secrets: dict[str, str]) -> list[str]:
    """Fill placeholders in path atomically and return the names of missing secrets."""
    config = json.loads(path.read_text(encoding="utf-8"))
    missing: list[str] = []

    def fill(text: str) -> str | None:
        names = [name.upper() for name in PLACEHOLDER.findall(text)]
        absent = [name for name in names if name not in secrets]
        if absent:
            missing.extend(name for name in absent if name not in missing)
            return None
        return PLACEHOLDER.sub(lambda m: secrets[m.group(1).upper()], text)

    def walk(node: object, in_entry_list: bool = False) -> None:
        if isinstance(node, dict):
            is_entry = in_entry_list or "url" in node
            for key, value in list(node.items()):
                if isinstance(value, str):
                    filled = fill(value)
                    if filled is None:
                        node[key] = ""
                        if is_entry:
                            node["enabled"] = False
                    else:
                        node[key] = filled
                else:
                    walk(value, in_entry_list=(key in ENTRY_LIST_KEYS))
        elif isinstance(node, list):
            kept: list[object] = []
            for item in node:
                if isinstance(item, str):
                    filled = fill(item)
                    if filled is not None:
                        kept.append(filled)
                else:
                    walk(item, in_entry_list=in_entry_list)
                    kept.append(item)
            node[:] = kept

    walk(config)
    _atomic_write_text(path, json.dumps(config, indent=2, ensure_ascii=False) + "\n")
    return missing


def _secret_variants(secrets: dict[str, str]) -> list[str]:
    variants: set[str] = set()
    for raw in secrets.values():
        v = raw.strip()
        if len(v) < 6:
            continue
        variants.add(v)
        stripped = v.rstrip("/")
        if len(stripped) >= 6:
            variants.add(stripped)
        variants.add(quote(v, safe=""))
        variants.add(quote_plus(v))
        if "://" in v:
            try:
                parts = urlsplit(v)
                pq = parts.path + (f"?{parts.query}" if parts.query else "")
                if len(pq) >= 10:
                    variants.add(pq)
                    pq_stripped = pq.rstrip("/")
                    if len(pq_stripped) >= 10:
                        variants.add(pq_stripped)
            except ValueError:
                pass
    # Longest first so overlapping variants are masked completely.
    return sorted(variants, key=len, reverse=True)


def _atomic_write_text(path: Path, content: str) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=path.parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as tmp_file:
            tmp_file.write(content)
            tmp_file.flush()
            os.fsync(tmp_file.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def redact_files(paths: list[Path], secrets: dict[str, str]) -> int:
    """Replace every secret value/variant in the files with *** atomically."""
    values = _secret_variants(secrets)
    if not values:
        return 0
    pattern = re.compile("|".join(re.escape(v) for v in values))
    changed = 0
    for path in paths:
        if not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            scrubbed, count = pattern.subn("***", text)
            if count > 0:
                _atomic_write_text(path, scrubbed)
                changed += 1
        except OSError as exc:
            print(f"::warning::Could not redact {path}: {exc}")
    return changed


def main(argv: list[str]) -> int:
    if len(argv) < 3 or argv[1] not in {"fill", "redact"}:
        print(__doc__)
        return 2
    secrets = load_secrets()
    if argv[1] == "fill":
        missing = fill_config(Path(argv[2]), secrets)
        for name in missing:
            print(f"::warning::Secret {name} is not set, so the list that uses it was skipped this run.")
        print(f"Filled private links in {argv[2]}; {len(missing)} secret(s) missing.")
    else:
        changed = redact_files([Path(p) for p in argv[2:]], secrets)
        print(f"Removed private links from {changed} file(s).")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
