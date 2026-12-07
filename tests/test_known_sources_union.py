"""Every reader of the known sources goes through ``agents.knownsources``: no module outside
it reads ``[known_sources]`` alone (``from_config``, ``load``, ``from_entries``,
``parse_entry``) or opens the console's file or the published file by name."""

from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FOLDERS = ("agents", "listeners", "SSH", "scenarios")
OWNER = REPO / "agents" / "knownsources.py"
SECTION_ONLY = {"from_config", "load", "from_entries", "parse_entry", "parse_console",
                "parse_published", "_read_file", "parts", "read_console", "console_view",
                "combine", "config_reader"}
CONSTRUCTED = "KnownSources"        # named in annotations freely; never called outside
FILE_NAMES = {"known_sources.toml", "known_sources.json"}
# Uses of a banned name that are legitimate: (module, name) and why.
ALLOWED = {
    ("agents/__main__.py", "parts"):
        "tells a malformed [known_sources] section from a malformed console file, to let "
        "the console start on the latter only",
    ("agents/ui/knownscreen.py", "read_console"):
        "the console's editor reads the file it is about to change, under its lock",
    ("agents/ui/knownscreen.py", "combine"):
        "the editor checks a change against config.ini's entries before writing it",
    ("agents/__main__.py", "config_reader"):
        "the console's Settings screen checks clashes against [known_sources] as config.ini "
        "holds it now; what the console honors stays the union read at start",
    ("agents/ui/api.py", "console_view"):
        "wraps a console's fixed known sources (tests, the lab) in the live console view",
}


def findings(source: str, name: str = "<test>") -> list[str]:
    """Each place in ``source`` that reads the known sources around the union, as
    ``"<name>:<line>: <what>"``; ``ALLOWED`` uses are left out."""
    return [f for f, used in _findings(source, name) if (name, used) not in ALLOWED]


def _findings(source: str, name: str) -> list[tuple[str, str]]:
    out = []
    tree = ast.parse(source, filename=name)
    aliases = {"knownsources"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in ("agents.knownsources",
                                                                "knownsources"):
            out += [(f"{name}:{node.lineno}: imports {a.name}", a.name) for a in node.names
                    if a.name in SECTION_ONLY]
        if isinstance(node, ast.ImportFrom) and node.module == "agents":
            aliases |= {a.asname for a in node.names if a.name == "knownsources" and a.asname}
        if isinstance(node, ast.Import):
            aliases |= {a.asname for a in node.names
                        if a.name == "agents.knownsources" and a.asname}
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and (
                (isinstance(node.func, ast.Name) and node.func.id == CONSTRUCTED)
                or (isinstance(node.func, ast.Attribute) and node.func.attr == CONSTRUCTED)):
            out.append((f"{name}:{node.lineno}: constructs {CONSTRUCTED}", CONSTRUCTED))
        if isinstance(node, ast.Attribute) and node.attr in SECTION_ONLY \
                and isinstance(node.value, ast.Name) and node.value.id in aliases:
            out.append((f"{name}:{node.lineno}: knownsources.{node.attr}", node.attr))
        if isinstance(node, ast.Attribute) and node.attr in SECTION_ONLY \
                and isinstance(node.value, ast.Attribute) and node.value.attr == "knownsources":
            out.append((f"{name}:{node.lineno}: knownsources.{node.attr}", node.attr))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and any(f in node.value for f in FILE_NAMES) and not _docstring(tree, node):
            out.append((f"{name}:{node.lineno}: names a known sources file", "<file>"))
    return out


def _docstring(tree: ast.AST, const: ast.Constant) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and body[0].value is const:
                return True
    return False


def test_no_module_reads_the_known_sources_around_the_union():
    found = []
    for folder in FOLDERS:
        for path in sorted((REPO / folder).rglob("*.py")):
            if path == OWNER or ".venv" in path.parts:
                continue
            found += findings(path.read_text(encoding="utf-8"), str(path.relative_to(REPO)))
    assert found == []


def test_the_check_finds_each_way_around_the_union():
    for source in ("from agents import knownsources\nknownsources.from_config(cp)\n",
                   "from agents import knownsources\nknown = knownsources.load(cp)[0]\n",
                   "from agents import knownsources as ks\nks.from_entries([])\n",
                   "import agents.knownsources\nagents.knownsources.from_config(cp)\n",
                   "from agents.knownsources import from_config\n",
                   "path = state / 'known_sources.toml'\n",
                   "open(overlay.parent / 'known_sources.json')\n",
                   "from agents import knownsources\nknownsources.parts(cp, state)\n",
                   "from agents import knownsources\nknownsources.read_console(state)\n",
                   "from agents import knownsources\nknownsources.console_view(k, state)\n",
                   "from agents import knownsources\nknownsources.combine(k, ())\n",
                   "from agents.knownsources import read_console\n",
                   "from agents import knownsources\nknownsources.KnownSources(())\n",
                   "from agents.knownsources import KnownSources\nKnownSources(())\n"):
        assert findings(source), source
    for source in ("from agents import knownsources\nknownsources.union(cp, state)\n",
                   '"""Reads known_sources.toml through the union."""\n',
                   "from agents import knownsources\n"
                   "def f(k: knownsources.KnownSources) -> None: ...\n"):
        assert findings(source) == [], source


def test_each_allowed_use_is_still_made_and_has_a_reason():
    for (module, used), reason in ALLOWED.items():
        assert reason.strip(), module
        made = _findings((REPO / module).read_text(encoding="utf-8"), module)
        assert any(u == used for _, u in made), (module, used)
