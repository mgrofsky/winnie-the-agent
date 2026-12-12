"""orjson is installed only because langsmith needs it for traces. The dependency audit
ignores its open advisories on that ground, so the ground is checked here."""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRODUCT = ("agents", "listeners", "scenarios", "SSH", "deploy")
TRACING = re.compile(r"LANGSMITH_TRACING|LANGCHAIN_TRACING_V2|LANGSMITH_API_KEY|LANGCHAIN_API_KEY")
SHIPPED = ("Dockerfile", "docker-compose.yml", "docker-compose.lab.yml",
           "deploy/aws/sensor.yaml", "SSH/config.ini.TEMPLATE")


def test_product_code_never_imports_orjson_or_langsmith():
    found = []
    for folder in PRODUCT:
        for path in (ROOT / folder).rglob("*.py"):
            text = path.read_text(encoding="utf-8", errors="replace")
            if re.search(r"^\s*(import|from)\s+(orjson|langsmith)\b", text, re.M):
                found.append(str(path.relative_to(ROOT)))
    assert found == []


def test_nothing_shipped_turns_tracing_on():
    found = [name for name in SHIPPED if TRACING.search((ROOT / name).read_text(encoding="utf-8"))]
    for folder in PRODUCT:
        for path in (ROOT / folder).rglob("*.py"):
            if TRACING.search(path.read_text(encoding="utf-8", errors="replace")):
                found.append(str(path.relative_to(ROOT)))
    assert found == []
