"""Every module with a state folder loads indicators through ``agents.indicators``'
``load_all`` (each run) or ``for_console`` (the console's live view), which add the
operator's file: no module outside ``agents/indicators.py`` loads the shipped files alone
or reads the operator file by name."""

from __future__ import annotations

import ast
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FOLDERS = ("agents", "listeners", "SSH", "scenarios")
OWNER = REPO / "agents" / "indicators.py"
SHIPPED_ONLY = {"from_config", "load_indicators", "load_file", "read_operator",
                "check_operator_text"}
FILE_NAMES = {"indicators.toml"}
# Uses of a banned name that are legitimate: (module, enclosing function, name), how many
# uses (an import and each call or reference count one), and why.
ALLOWED = {
    ("agents/ui/api.py", "Api._shipped_rules", "load_indicators"):
        (2, "the Rules screen's list when the console is given no list of its own; the "
            "live view adds the operator's indicators after it"),
    ("agents/ui/indicatorscreen.py", "spec.parse", "check_operator_text"):
        (1, "the editor parses the text it is about to save, to list the ids it changes"),
}


def findings(source: str, name: str = "<test>") -> list[str]:
    """Each use of a banned name past the ones ``ALLOWED`` names for its module, enclosing
    function and name, counted: a second call in an allowed function is found too."""
    room = Counter({(m, f, u): n for (m, f, u), (n, _) in ALLOWED.items() if m == name})
    out = []
    for text, used, scope in _findings(source, name):
        key = (name, scope, used)
        if room[key] > 0:
            room[key] -= 1
        else:
            out.append(f"{text} (in {scope})")
    return out


def _scopes(tree: ast.AST) -> dict:
    """Each node's enclosing function or class, as a dotted name, or ``<module>``."""
    owner: dict = {}

    def visit(node, scope):
        for child in ast.iter_child_nodes(node):
            owner[child] = scope
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                visit(child, child.name if scope == "<module>" else f"{scope}.{child.name}")
            else:
                visit(child, scope)

    visit(tree, "<module>")
    return owner


def _findings(source: str, name: str) -> list[tuple[str, str, str]]:
    tree = ast.parse(source, filename=name)
    owner = _scopes(tree)
    return [(text, used, owner.get(node, "<module>"))
            for text, used, node in _raw_findings(tree, name)]


def _raw_findings(tree: ast.AST, name: str) -> list:
    out = []
    aliases = {"indicators"}
    imported: dict[str, str] = {}             # local name -> banned name it imports
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in ("agents.indicators",
                                                                "indicators"):
            for a in node.names:
                if a.name in SHIPPED_ONLY:
                    out.append((f"{name}:{node.lineno}: imports {a.name}", a.name, node))
                    imported[a.asname or a.name] = a.name
        if isinstance(node, ast.ImportFrom) and node.module == "agents":
            aliases |= {a.asname for a in node.names if a.name == "indicators" and a.asname}
        if isinstance(node, ast.Import):
            aliases |= {a.asname for a in node.names
                        if a.name == "agents.indicators" and a.asname}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in SHIPPED_ONLY \
                and isinstance(node.value, ast.Name) and node.value.id in aliases:
            out.append((f"{name}:{node.lineno}: indicators.{node.attr}", node.attr, node))
        if isinstance(node, ast.Attribute) and node.attr in SHIPPED_ONLY \
                and isinstance(node.value, ast.Attribute) and node.value.attr == "indicators":
            out.append((f"{name}:{node.lineno}: indicators.{node.attr}", node.attr, node))
        if isinstance(node, ast.Name) and node.id in imported:
            out.append((f"{name}:{node.lineno}: uses {node.id}", imported[node.id], node))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and any(f in node.value for f in FILE_NAMES) and not _docstring(tree, node):
            out.append((f"{name}:{node.lineno}: names the operator indicator file", "<file>",
                        node))
    return out


def _docstring(tree: ast.AST, const: ast.Constant) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and body[0].value is const:
                return True
    return False


def test_no_module_loads_indicators_around_the_one_function():
    found = []
    for folder in FOLDERS:
        for path in sorted((REPO / folder).rglob("*.py")):
            if path == OWNER or ".venv" in path.parts:
                continue
            found += findings(path.read_text(encoding="utf-8"), str(path.relative_to(REPO)))
    assert found == []


def test_the_check_finds_each_way_around_the_one_function():
    for source in ("from agents.indicators import from_config\n",
                   "from agents.indicators import load_indicators\nload_indicators()\n",
                   "from agents import indicators\nindicators.from_config(cp)\n",
                   "from agents import indicators as ind\nind.load_indicators(p)\n",
                   "import agents.indicators\nagents.indicators.load_indicators(p)\n",
                   "from agents import indicators\nindicators.read_operator(state)\n",
                   "path = state / 'indicators.toml'\n"):
        assert findings(source), source
    for source in ("from agents import indicators\nindicators.load_all(cp, state)\n",
                   "from agents import indicators\nindicators.for_console(cp, state)\n",
                   '"""Reads indicators.toml through load_all."""\n'):
        assert findings(source) == [], source


def test_each_allowed_use_is_made_exactly_as_often_and_has_a_reason():
    for (module, scope, used), (count, reason) in ALLOWED.items():
        assert reason.strip(), module
        made = _findings((REPO / module).read_text(encoding="utf-8"), module)
        assert sum(1 for _, u, s in made if (s, u) == (scope, used)) == count, \
            (module, scope, used)


def test_a_new_use_in_an_allowed_module_or_function_is_found():
    (module, scope, used), (count, _) = next(iter(ALLOWED.items()))
    source = (REPO / module).read_text(encoding="utf-8")
    assert findings(source, module) == []
    # One more use of the allowed name in a new function of the same module.
    extra = (f"\n\ndef _another():\n    from agents.indicators import {used}\n"
             f"    return {used}()\n")
    assert len(findings(source + extra, module)) == 2
    # The allowed use, but in a function the list does not name.
    renamed = "def _elsewhere():\n    from agents import indicators\n" \
        f"    return indicators.{used}()\n"
    assert findings(renamed, module)
