"""Relative links in the Markdown documentation point at files and headings that exist.

Anchors follow GitHub's heading slugs: lower case, punctuation dropped, each space a
hyphen, and a repeated heading gets `-1`, `-2` and so on.
"""

import re
from pathlib import Path
from urllib.parse import unquote

import pytest

ROOT = Path(__file__).resolve().parents[1]

FENCE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE = re.compile(r"(`+)(?:(?!\1).)+?\1")
MD_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\[\]]*\])*\]\(\s*<?([^)\s>]+)>?(?:\s+\"[^\"]*\")?\s*\)")
REF_LINK = re.compile(r"^\s{0,3}\[[^\]]+\]:\s*<?(\S+?)>?(?:\s+.*)?$")
HTML_ATTR = re.compile(r"""\b(src|href|srcset)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
HTML_ID = re.compile(r"""<a\s[^>]*\b(?:id|name)\s*=\s*["']([^"']+)["']""", re.IGNORECASE)
SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")


def doc_files():
    files = [ROOT / "README.md", ROOT / "CONTRIBUTING.md", ROOT / "detections" / "README.md"]
    files += sorted((ROOT / "docs").rglob("*.md"))
    files += sorted((ROOT / "deploy").rglob("README.md"))
    return [f for f in files if f.is_file()]


def prose_lines(text):
    """Yield (line number, line) outside fenced code blocks."""
    fence = None
    for number, line in enumerate(text.splitlines(), 1):
        match = FENCE.match(line)
        if match:
            if fence is None:
                fence = match.group(1)
            elif match.group(1) == fence:
                fence = None
            continue
        if fence is None:
            yield number, line


def slug(heading):
    text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
    text = re.sub(r"<[^>]+>", "", text)
    text = text.lower()
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


_ANCHORS = {}


def anchors(path, cache=_ANCHORS):
    if path not in cache:
        found = set()
        counts = {}
        text = path.read_text(encoding="utf-8")
        for _, line in prose_lines(text):
            found.update(HTML_ID.findall(line))
            match = HEADING.match(line)
            if not match:
                continue
            base = slug(match.group(2))
            seen = counts.get(base, 0)
            counts[base] = seen + 1
            found.add(base if seen == 0 else f"{base}-{seen}")
        cache[path] = found
    return cache[path]


def links(path):
    text = path.read_text(encoding="utf-8")
    for number, line in prose_lines(text):
        stripped = INLINE_CODE.sub("", line)
        for target in MD_LINK.findall(stripped):
            yield number, target
        match = REF_LINK.match(stripped)
        if match:
            yield number, match.group(1)
        for attr, value in HTML_ATTR.findall(stripped):
            if attr.lower() == "srcset":
                for candidate in value.split(","):
                    if candidate.strip():
                        yield number, candidate.split()[0]
            else:
                yield number, value


def problems(path, root=ROOT):
    found = []
    for number, target in links(path):
        if SCHEME.match(target) or target.startswith("//"):
            continue
        file_part, _, fragment = target.partition("#")
        if file_part:
            resolved = (path.parent / unquote(file_part)).resolve()
            if not resolved.exists():
                found.append(f"{path.relative_to(root)}:{number}: {target}: no such file")
                continue
        else:
            resolved = path
        if fragment and resolved.is_file() and resolved.suffix == ".md":
            if unquote(fragment) not in anchors(resolved):
                found.append(f"{path.relative_to(root)}:{number}: {target}: no such heading")
    return found


@pytest.mark.parametrize("path", doc_files(), ids=lambda p: str(p.relative_to(ROOT)))
def test_relative_links_resolve(path):
    assert problems(path) == []


def test_slug_rules():
    assert slug("Quick start (local lab)") == "quick-start-local-lab"
    assert slug("`[bait]`: pinning the identity") == "bait-pinning-the-identity"
    assert slug("Blocklist file, `blocklist_format = plain`") == "blocklist-file-blocklist_format--plain"
    assert slug("Console over a tailnet (optional)") == "console-over-a-tailnet-optional"


def test_duplicate_headings_get_numbers(tmp_path):
    page = tmp_path / "page.md"
    page.write_text("# A\n\n## Turning it on\n\n## Turning it on\n\n```\n# not a heading\n```\n",
                    encoding="utf-8")
    assert anchors(page) == {"a", "turning-it-on", "turning-it-on-1"}


def test_broken_links_are_found(tmp_path):
    (tmp_path / "other.md").write_text("# Other\n\n## Real heading\n", encoding="utf-8")
    page = tmp_path / "page.md"
    page.write_text(
        "# Page\n\n[ok](other.md#real-heading) [self](#page) [web](https://example.com/x)\n"
        "[gone](missing.md) [bad](other.md#nope) `[code](missing.md)`\n"
        '<img src="missing.png"> <source srcset="other.md 1x, absent.svg 2x">\n',
        encoding="utf-8")
    assert problems(page, root=tmp_path) == [
        "page.md:4: missing.md: no such file",
        "page.md:4: other.md#nope: no such heading",
        "page.md:5: missing.png: no such file",
        "page.md:5: absent.svg: no such file",
    ]
