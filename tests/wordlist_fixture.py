"""A synthetic stand-in for a fetched rule wordlist: invented paths only.

``wordlist_dirs`` copies the shipped behaviour rule files into a temporary folder with the
``artex-api-wordlist`` rule's pin (``paths_sha256`` and ``distinctive_sha256``) pointed at
a synthetic file, and writes that file into a temporary data folder. Everything else about
the rule (id, label, thresholds, window) stays as shipped.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from agents.behaviours import DEFAULT_DIR, load_rules

RULE_ID = "artex-api-wordlist"
FILE_NAME = "artex-api-wordlist.txt"

# 116 common-looking invented paths and 10 uncommon ones: 126, as the shipped rule counts.
SYNTHETIC_COMMON = [f"/demo/section{i // 10}/page{i % 10}" for i in range(116)]
SYNTHETIC_RARE = [f"/demo/rare/route-{name}" for name in (
    "amber", "birch", "cedar", "delta", "ember", "fjord", "grove", "heron", "iris", "juniper")]
SYNTHETIC_PATHS = sorted(SYNTHETIC_COMMON + SYNTHETIC_RARE)


def wordlist_bytes(paths=SYNTHETIC_PATHS, comment: str = "# Synthetic test wordlist") -> bytes:
    """A paths file in the fetched format: a comment line, then one path per line, LF."""
    return ("\n".join(([comment] if comment else []) + list(paths)) + "\n").encode("ascii")


def digest(data: bytes | str) -> str:
    return hashlib.sha256(data.encode("ascii") if isinstance(data, str) else data).hexdigest()


def pinned_rule_text(text: str, body: bytes, rare=SYNTHETIC_RARE) -> str:
    """``artex.toml`` text with the wordlist rule's digests pointed at ``body``."""
    text, n = re.subn(r'^paths_sha256 = "[0-9a-f]{64}"$', f'paths_sha256 = "{digest(body)}"',
                      text, flags=re.M)
    assert n == 1
    listed = "".join(f'    "{digest(p)}",\n' for p in rare)
    text, n = re.subn(r"^distinctive_sha256 = \[\n(?:    \"[0-9a-f]{64}\",\n)+\]$",
                      f"distinctive_sha256 = [\n{listed}]", text, flags=re.M)
    assert n == 1
    return text


def wordlist_dirs(tmp_path: Path, paths=SYNTHETIC_PATHS, rare=SYNTHETIC_RARE,
                  write_file: bool = True) -> tuple[Path, Path]:
    """The shipped rule files with the wordlist rule pinned to a synthetic file, and the
    data folder holding that file: (rules folder, data folder)."""
    rules_dir, data_dir = tmp_path / "behaviours", tmp_path / "data"
    rules_dir.mkdir(parents=True, exist_ok=True)
    data_dir.mkdir(parents=True, exist_ok=True)
    body = wordlist_bytes(paths)
    for src in sorted(DEFAULT_DIR.glob("*.toml")):
        text = src.read_text()
        if src.name == "artex.toml":
            text = pinned_rule_text(text, body, rare)
        (rules_dir / src.name).write_text(text)
    if write_file:
        (data_dir / FILE_NAME).write_bytes(body)
    return rules_dir, data_dir


def wordlist_rules(tmp_path: Path, **kw):
    """The shipped rules with the wordlist rule loaded from the synthetic file."""
    rules_dir, data_dir = wordlist_dirs(tmp_path, **kw)
    return load_rules(rules_dir, data_dir)
