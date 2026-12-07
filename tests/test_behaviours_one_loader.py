"""Every module with a state folder loads behaviour rules through ``agents.behaviours``'
``load_all`` (each run) or ``for_console`` (the console's live view), which add the
operator's file: no module outside ``agents/behaviours.py`` loads the shipped files alone
or reads the operator file by name, except the uses listed with their reason."""

from __future__ import annotations

import ast
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
FOLDERS = ("agents", "listeners", "SSH", "scenarios")
OWNER = REPO / "agents" / "behaviours.py"
SHIPPED_ONLY = {"from_config", "load_rules", "load_file", "read_operator",
                "check_operator_text"}
FILE_NAMES = {"behaviours.toml"}
# Uses of a banned name that are legitimate: (module, name) and why.
ALLOWED = {
    ("agents/__main__.py", "load_rules"):
        "the Rules screen's list of shipped rules, which the live view adds the operator's "
        "rules after; and behaviours --rules and --validate, which check the rule files "
        "named, taken as written",
    ("agents/__main__.py", "from_config"):
        "each rule's kind by id for matches written before they carried their kind; an "
        "operator rule's match always carries its kind",
    ("agents/ui/api.py", "load_rules"):
        "the Rules screen's list when the console is given no list of its own, and the kinds "
        "of matches written before they carried their kind; the live view adds the "
        "operator's rules after the list",
    ("agents/wordlists.py", "load_file"):
        "fetches and checks the pinned data files of the shipped rules; an operator rule "
        "never names a paths_file",
    ("agents/ui/behaviourscreen.py", "check_operator_text"):
        "the editor parses the text it is about to save, to list the ids it changes",
}


def findings(source: str, name: str = "<test>") -> list[str]:
    return [f for f, used in _findings(source, name) if (name, used) not in ALLOWED]


def _findings(source: str, name: str) -> list[tuple[str, str]]:
    out = []
    tree = ast.parse(source, filename=name)
    aliases = {"behaviours"}
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module in ("agents.behaviours",
                                                                "behaviours"):
            out += [(f"{name}:{node.lineno}: imports {a.name}", a.name) for a in node.names
                    if a.name in SHIPPED_ONLY]
        if isinstance(node, ast.ImportFrom) and node.module == "agents":
            aliases |= {a.asname for a in node.names if a.name == "behaviours" and a.asname}
        if isinstance(node, ast.Import):
            aliases |= {a.asname for a in node.names
                        if a.name == "agents.behaviours" and a.asname}
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in SHIPPED_ONLY \
                and isinstance(node.value, ast.Name) and node.value.id in aliases:
            out.append((f"{name}:{node.lineno}: behaviours.{node.attr}", node.attr))
        if isinstance(node, ast.Attribute) and node.attr in SHIPPED_ONLY \
                and isinstance(node.value, ast.Attribute) and node.value.attr == "behaviours":
            out.append((f"{name}:{node.lineno}: behaviours.{node.attr}", node.attr))
        if isinstance(node, ast.Constant) and isinstance(node.value, str) \
                and any(f in node.value for f in FILE_NAMES) and not _docstring(tree, node):
            out.append((f"{name}:{node.lineno}: names the operator behaviour rule file",
                        "<file>"))
    return out


def _docstring(tree: ast.AST, const: ast.Constant) -> bool:
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            body = getattr(node, "body", [])
            if body and isinstance(body[0], ast.Expr) and body[0].value is const:
                return True
    return False


def test_no_module_loads_behaviour_rules_around_the_one_function():
    found = []
    for folder in FOLDERS:
        for path in sorted((REPO / folder).rglob("*.py")):
            if path == OWNER or ".venv" in path.parts:
                continue
            found += findings(path.read_text(encoding="utf-8"), str(path.relative_to(REPO)))
    assert found == []


def test_the_check_finds_each_way_around_the_one_function():
    for source in ("from agents.behaviours import from_config\n",
                   "from agents.behaviours import load_rules\nload_rules()\n",
                   "from agents import behaviours\nbehaviours.from_config(cp)\n",
                   "from agents import behaviours as b\nb.load_rules(p)\n",
                   "import agents.behaviours\nagents.behaviours.load_rules(p)\n",
                   "import agents.behaviours as rb\nrb.load_file(p)\n",
                   "from agents import behaviours\nbehaviours.read_operator(state)\n",
                   "path = state / 'behaviours.toml'\n"):
        assert findings(source), source
    for source in ("from agents import behaviours\nbehaviours.load_all(cp, state)\n",
                   "from agents import behaviours\nbehaviours.for_console(cp, state)\n",
                   '"""Reads behaviours.toml through load_all."""\n'):
        assert findings(source) == [], source


def test_each_allowed_use_is_still_made_and_has_a_reason():
    for (module, used), reason in ALLOWED.items():
        assert reason.strip(), module
        made = _findings((REPO / module).read_text(encoding="utf-8"), module)
        assert any(u == used for _, u in made), (module, used)
