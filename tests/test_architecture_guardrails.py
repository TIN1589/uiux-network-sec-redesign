"""Static architecture and security guardrails enforced in CI.

Complements tests/test_ui_asset_integrity.py by checking Python UTC usage,
/api/v1 in-memory JWT storage, zero CDN references across all templates,
production fail-closed DEMO_MODE contract, and .gitignore coverage.
"""

from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

_JS_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/|(^|[^:\\])//[^\n]*", re.MULTILINE)


def _strip_js_comments(source: str) -> str:
    """Remove block and line comments from JavaScript source while preserving URLs."""
    return _JS_COMMENT_RE.sub(lambda m: m.group(1) if m.group(1) else "", source)


def test_no_datetime_utcnow_in_python_sources() -> None:
    """Forbid naive datetime.utcnow() calls across app/ and scripts/."""
    python_files = list((ROOT / "app").rglob("*.py")) + list((ROOT / "scripts").rglob("*.py"))
    violations: list[str] = []

    for path in python_files:
        tree = ast.parse(path.read_text(encoding="utf-8-sig"), filename=str(path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            if isinstance(func, ast.Attribute) and func.attr == "utcnow":
                violations.append(f"{path.relative_to(ROOT)}:{node.lineno}")
            elif isinstance(func, ast.Name) and func.id == "utcnow":
                violations.append(f"{path.relative_to(ROOT)}:{node.lineno}")

    assert not violations, f"Forbidden utcnow() usage detected: {violations}"


def test_v1_api_client_holds_jwt_strictly_in_memory() -> None:
    """Ensure /api/v1 client never touches Web Storage/cookies and uses credentials: 'omit'."""
    api_client_path = ROOT / "static/js/v1/api-client.js"
    stripped_client = _strip_js_comments(api_client_path.read_text(encoding="utf-8"))

    for forbidden in ("localStorage", "sessionStorage", "document.cookie"):
        assert forbidden not in stripped_client, (
            f"static/js/v1/api-client.js must not reference {forbidden}"
        )

    assert re.search(r"credentials\s*:\s*['\"]omit['\"]", stripped_client), (
        "static/js/v1/api-client.js must enforce credentials: 'omit'"
    )

    token_storage_re = re.compile(
        r"(localStorage|sessionStorage)\s*\.\s*(getItem|setItem|removeItem)\s*\([^)]*(token|jwt|bearer|access_token)",
        re.IGNORECASE,
    )
    for js_path in (ROOT / "static/js/v1").glob("*.js"):
        if js_path.name == "api-client.js":
            continue
        stripped = _strip_js_comments(js_path.read_text(encoding="utf-8"))
        assert not token_storage_re.search(stripped), (
            f"{js_path.relative_to(ROOT)} must not persist auth tokens in Web Storage"
        )


def test_all_templates_and_standalone_have_zero_cdn_hosts() -> None:
    """Verify every Jinja2 template and Standalone index.html has zero external CDN hosts."""
    html_files = list((ROOT / "templates").rglob("*.html")) + [ROOT / "index.html"]
    forbidden_hosts = (
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "cdnjs.cloudflare.com",
        "cdn.jsdelivr.net",
        "unpkg.com",
        "kit.fontawesome.com",
    )
    violations: list[str] = []

    for path in html_files:
        content = path.read_text(encoding="utf-8")
        for host in forbidden_hosts:
            if host in content:
                violations.append(f"{path.relative_to(ROOT)} -> {host}")

    assert not violations, f"External CDN host references found: {violations}"


def test_demo_mode_fails_closed_in_production_source() -> None:
    """Verify app/main.py enforces fail-closed startup when DEMO_MODE is active in production."""
    main_source = (ROOT / "app/main.py").read_text(encoding="utf-8")
    assert re.search(
        r'if\s+DEMO_MODE\s+and\s+ENV\s*==\s*["\']production["\']\s*:\s*\n\s+raise\s+RuntimeError',
        main_source,
    ), "app/main.py must raise RuntimeError when DEMO_MODE is enabled with ENV=production"


def test_sensitive_and_generated_paths_are_gitignored() -> None:
    """Verify .gitignore protects secrets, SQLite DBs, AI agent folders, scratch, and evidence."""
    lines = {
        line.strip()
        for line in (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.strip().startswith("#")
    }
    required_entries = [
        ".env",
        "evidence/",
        ".agents/",
        "graphify-out/",
        "data/*.sqlite3",
    ]
    for entry in required_entries:
        assert entry in lines, f"Missing required .gitignore pattern: {entry}"
    assert "scratch" in lines or "scratch/" in lines, "Missing required .gitignore pattern: scratch/"


def test_no_forbidden_soc_terminology_in_ui_and_runtime() -> None:
    """Forbid SOC / soc.vnpt terminology across runtime code, templates, JS, index.html, and .env.example."""
    forbidden_re = re.compile(r"(?:^|[^a-zA-Z])soc(?:[^a-zA-Z]|$)", re.IGNORECASE)
    targets = [
        ROOT / ".env.example",
        ROOT / "index.html",
        *(ROOT / "app").rglob("*.py"),
        *(ROOT / "app").rglob("*.json"),
        *(ROOT / "templates").rglob("*.html"),
        *(ROOT / "static/js").rglob("*.js"),
        *(ROOT / "static/js").rglob("*.mjs"),
    ]
    violations: list[str] = []
    for path in targets:
        text = path.read_text(encoding="utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if forbidden_re.search(line):
                violations.append(f"{path.relative_to(ROOT)}:{lineno}: {line.strip()[:80]}")
    assert not violations, f"Forbidden SOC terminology detected: {violations}"
