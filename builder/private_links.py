"""Keep private list links out of the repository.

config.json in the repository holds placeholders such as ${NETAPI_TIF_URL} instead of
private links. The Build lists workflow passes the repository's secrets to this script:

    python3 private_links.py fill config.json
        Replaces every ${NAME} with the secret NAME. A list whose secret is not set is
        switched off (or dropped from a plain list of links), with a warning in the run.

    python3 private_links.py redact combine_blocklists.log
        Replaces every secret value in the given files with ***, so the log can be kept
        as a download without showing the links.

The secrets arrive as JSON in the SECRETS_JSON environment variable.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

PLACEHOLDER = re.compile(r"\$\{([A-Za-z_][A-Za-z0-9_]*)\}")


def load_secrets() -> dict[str, str]:
    raw = os.environ.get("SECRETS_JSON") or "{}"
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        sys.exit("SECRETS_JSON is not valid JSON")
    return {
        str(name).upper(): value.strip()
        for name, value in data.items()
        if isinstance(value, str) and value.strip()
    }


def fill_config(path: Path, secrets: dict[str, str]) -> list[str]:
    """Fill placeholders in path in place and return the names of missing secrets."""
    config = json.loads(path.read_text(encoding="utf-8"))
    missing: list[str] = []

    def fill(text: str) -> str | None:
        names = [name.upper() for name in PLACEHOLDER.findall(text)]
        absent = [name for name in names if name not in secrets]
        if absent:
            missing.extend(name for name in absent if name not in missing)
            return None
        return PLACEHOLDER.sub(lambda m: secrets[m.group(1).upper()], text)

    def walk(node: object) -> None:
        if isinstance(node, dict):
            for key, value in list(node.items()):
                if isinstance(value, str):
                    filled = fill(value)
                    if filled is None:
                        # A list entry whose secret is missing is switched off, never half-filled.
                        node[key] = ""
                        node["enabled"] = False
                    else:
                        node[key] = filled
                else:
                    walk(value)
        elif isinstance(node, list):
            kept: list[object] = []
            for item in node:
                if isinstance(item, str):
                    filled = fill(item)
                    if filled is not None:
                        kept.append(filled)
                else:
                    walk(item)
                    kept.append(item)
            node[:] = kept

    walk(config)
    path.write_text(json.dumps(config, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return missing


def redact_files(paths: list[Path], secrets: dict[str, str]) -> int:
    """Replace every secret value in the files with *** and return how many were changed."""
    # Longest first, so a link that contains another secret is still removed whole.
    values = sorted({v for v in secrets.values() if len(v) >= 6}, key=len, reverse=True)
    changed = 0
    for path in paths:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        scrubbed = text
        for value in values:
            scrubbed = scrubbed.replace(value, "***")
        if scrubbed != text:
            path.write_text(scrubbed, encoding="utf-8")
            changed += 1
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
