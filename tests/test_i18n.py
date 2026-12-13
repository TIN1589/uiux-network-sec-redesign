"""Tests for the bilingual VI/EN i18n catalog and Jinja2 helpers."""

from __future__ import annotations

import importlib
import re
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from markupsafe import Markup

from app.i18n import (
    CATALOG,
    LANG_COOKIE,
    SUPPORTED_LANGS,
    missing_keys,
    normalize_lang,
    register_jinja_i18n,
    resolve_lang,
    translate,
)

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def client():
    """FastAPI test client for HTTP cookie handling checks."""
    from app import app

    return TestClient(app)


@pytest.fixture
def auth_client():
    """Authenticated FastAPI test client for protected dashboard shell checks."""
    from app import app

    test_client = TestClient(app)
    csrf = test_client.get("/api/auth/csrf-token").json()["csrf_token"]
    response = test_client.post(
        "/api/auth/login",
        data={
            "username": "admin",
            "password": "vnpt-nem-2026",
            "csrf_token": csrf,
        },
    )
    assert response.status_code == 200
    return test_client


def test_supported_langs_and_cookie_constants():
    assert SUPPORTED_LANGS == ("en", "vi")
    assert LANG_COOKIE == "nem_lang"


def test_normalize_lang_allowlist():
    assert normalize_lang("vi") == "vi"
    assert normalize_lang(" VI ") == "vi"
    assert normalize_lang("En") == "en"
    for bad in (None, "", "fr", "<script>", "vi-VN;q=1"):
        assert normalize_lang(bad) == "en"


def test_default_ui_lang_override(monkeypatch):
    import app.i18n as i18n_mod

    try:
        monkeypatch.setenv("DEFAULT_UI_LANG", "vi")
        importlib.reload(i18n_mod)
        assert i18n_mod.DEFAULT_LANG == "vi"
        assert i18n_mod.normalize_lang(None) == "vi"
        assert i18n_mod.normalize_lang("fr") == "vi"

        monkeypatch.setenv("DEFAULT_UI_LANG", "de")
        importlib.reload(i18n_mod)
        assert i18n_mod.DEFAULT_LANG == "en"
        assert i18n_mod.normalize_lang(None) == "en"
    finally:
        monkeypatch.delenv("DEFAULT_UI_LANG", raising=False)
        importlib.reload(i18n_mod)


def test_resolve_lang_reads_cookie_safely():
    assert resolve_lang(SimpleNamespace(cookies={LANG_COOKIE: "vi"})) == "vi"
    assert resolve_lang(SimpleNamespace(cookies={LANG_COOKIE: " VI "})) == "vi"
    assert resolve_lang(SimpleNamespace(cookies={LANG_COOKIE: "invalid"})) == "en"
    assert resolve_lang(SimpleNamespace(cookies={})) == "en"


def test_translate_fallback_chain(monkeypatch):
    import app.i18n as i18n_mod

    assert i18n_mod.translate("nav.overview", "vi") == "Tổng quan"
    assert i18n_mod.translate("nav.overview", "en") == "Overview"
    assert i18n_mod.translate("__missing.key", "vi") == "__missing.key"

    monkeypatch.setitem(i18n_mod.CATALOG, "__en_only.test", {"en": "English Only"})
    assert i18n_mod.translate("__en_only.test", "vi") == "English Only"


def test_translate_params_are_literal():
    assert translate("alerts.selected_count", "vi", count=3) == "Đã chọn 3"
    assert "{count}" in translate("alerts.selected_count", "vi")
    assert translate("alerts.selected_count", "en", count="{0.__class__}") == "{0.__class__} selected"
    assert translate("alerts.selected_count", "en", count=r"\1\g<1>") == r"\1\g<1> selected"


def test_translate_returns_plain_str_not_markup():
    result = translate("nav.overview", "en")
    assert type(result) is str
    assert not isinstance(result, Markup)


def test_every_catalog_entry_has_en():
    assert len(CATALOG) > 0
    assert all(isinstance(v, dict) and isinstance(v.get("en"), str) and v["en"] for v in CATALOG.values())


def test_all_template_keys_exist_in_catalog():
    pattern = re.compile(r"\bt\(\s*['\"]([a-z0-9_.]+)['\"]")
    keys: set[str] = set()
    for tpl_path in (ROOT / "templates").rglob("*.html"):
        keys.update(pattern.findall(tpl_path.read_text(encoding="utf-8")))
    assert missing_keys(keys) == set()


def test_all_js_keys_exist_in_catalog():
    pattern = re.compile(r"NEMI18n\.t\(\s*['\"]([a-z0-9_.]+)")
    keys: set[str] = set()
    for js_path in (ROOT / "static/js").rglob("*.js"):
        if js_path.name == "i18n-catalog.js":
            continue
        keys.update(pattern.findall(js_path.read_text(encoding="utf-8")))
    assert missing_keys(keys) == set()


def test_register_jinja_i18n_registered_on_both_engines():
    from app import main as main_mod
    from app.ui import routes as ui_routes_mod

    for env in (main_mod.templates.env, ui_routes_mod.templates.env):
        assert "t" in env.globals
        assert "current_lang" in env.globals

        tpl = env.from_string("{{ current_lang() }}|{{ t('alerts.selected_count', count=val) }}")
        rendered_default = tpl.render(val="<script>")
        assert rendered_default == "en|&lt;script&gt; selected"

        req_vi = SimpleNamespace(cookies={LANG_COOKIE: "vi"})
        rendered_vi = tpl.render(request=req_vi, val=5)
        assert rendered_vi == "vi|Đã chọn 5"


def test_register_jinja_i18n_works_on_fresh_env_with_none_request():
    import jinja2

    env = jinja2.Environment(autoescape=True)
    register_jinja_i18n(env)
    tpl = env.from_string("{{ current_lang() }}:{{ t('nav.overview') }}")
    assert tpl.render(request=None) == "en:Overview"
    assert tpl.render() == "en:Overview"


def test_invalid_cookie_renders_default_and_is_not_reflected(client):
    client.cookies.set("nem_lang", "<script>")
    r = client.get("/login")
    assert r.status_code == 200
    assert '<html lang="en"' in r.text
    assert "<script>" not in r.text.split("<body")[0]


def test_js_catalog_in_sync():
    from scripts.build_i18n_catalog import OUTPUT_PATH, render

    assert OUTPUT_PATH.exists(), f"Missing generated JS catalog at {OUTPUT_PATH}"
    disk_content = OUTPUT_PATH.read_text(encoding="utf-8")
    assert disk_content == render()


def _extract_button(html: str, btn_id: str) -> str:
    match = re.search(rf'<button\b[^>]*id="{re.escape(btn_id)}"[^>]*>.*?</button>', html, flags=re.DOTALL)
    assert match is not None, f"Expected button #{btn_id} in HTML"
    return match.group(0)


def test_dashboard_shell_renders_lang_toggle_and_scripts(auth_client):
    r_en = auth_client.get("/")
    assert r_en.status_code == 200
    assert '<html lang="en"' in r_en.text
    assert "/static/js/i18n-catalog.js" in r_en.text
    assert "/static/js/i18n.js" in r_en.text
    btn_en = _extract_button(r_en.text, "btn-lang-toggle")
    assert ">VI</button>" in btn_en
    assert 'aria-label="Switch to Tiếng Việt"' in btn_en
    assert "onclick=" not in btn_en

    auth_client.cookies.set(LANG_COOKIE, "vi")
    r_vi = auth_client.get("/")
    assert r_vi.status_code == 200
    assert '<html lang="vi"' in r_vi.text
    btn_vi = _extract_button(r_vi.text, "btn-lang-toggle")
    assert ">EN</button>" in btn_vi
    assert 'aria-label="Switch to English"' in btn_vi


def test_login_shell_renders_lang_toggle_and_nonced_scripts(client):
    r_en = client.get("/login")
    assert r_en.status_code == 200
    assert '<html lang="en"' in r_en.text
    assert re.search(r'<script[^>]*src="/static/js/i18n-catalog\.js"[^>]*nonce="[^"]+"', r_en.text)
    assert re.search(r'<script[^>]*src="/static/js/i18n\.js"[^>]*nonce="[^"]+"', r_en.text)
    btn_en = _extract_button(r_en.text, "public-lang-toggle")
    assert ">VI</button>" in btn_en
    assert 'aria-label="Switch to Tiếng Việt"' in btn_en
    assert "onclick=" not in btn_en

    client.cookies.set(LANG_COOKIE, "vi")
    r_vi = client.get("/login")
    assert r_vi.status_code == 200
    assert '<html lang="vi"' in r_vi.text
    btn_vi = _extract_button(r_vi.text, "public-lang-toggle")
    assert ">EN</button>" in btn_vi
    assert 'aria-label="Switch to English"' in btn_vi


def test_console_shell_renders_lang_toggle_and_scripts(client):
    r_en = client.get("/console")
    assert r_en.status_code == 200
    assert '<html lang="en"' in r_en.text
    assert "/static/js/i18n-catalog.js" in r_en.text
    assert "/static/js/i18n.js" in r_en.text
    btn_en = _extract_button(r_en.text, "v1-lang-toggle")
    assert ">VI</button>" in btn_en
    assert 'aria-label="Switch to Tiếng Việt"' in btn_en
    assert "onclick=" not in btn_en

    client.cookies.set(LANG_COOKIE, "vi")
    r_vi = client.get("/console")
    assert r_vi.status_code == 200
    assert '<html lang="vi"' in r_vi.text
    btn_vi = _extract_button(r_vi.text, "v1-lang-toggle")
    assert ">EN</button>" in btn_vi
    assert 'aria-label="Switch to English"' in btn_vi


def test_standalone_keys_exist_and_match_dynamic_shell():
    """Verify Standalone index.html loads i18n assets, binds #btn-lang-toggle, and matches dynamic shell keys."""
    html = (ROOT / "index.html").read_text(encoding="utf-8")

    theme_pos = html.find("./static/js/theme-init.js")
    catalog_pos = html.find("./static/js/i18n-catalog.js")
    runtime_pos = html.find("./static/js/i18n.js")
    assert theme_pos != -1, "index.html must load ./static/js/theme-init.js"
    assert catalog_pos != -1, "index.html must load ./static/js/i18n-catalog.js"
    assert runtime_pos != -1, "index.html must load ./static/js/i18n.js"
    assert theme_pos < catalog_pos < runtime_pos, "i18n scripts must load right after theme-init.js"

    lang_btn = _extract_button(html, "btn-lang-toggle")
    assert "onclick=" not in lang_btn

    standalone_keys: set[str] = set()
    standalone_keys.update(re.findall(r'data-i18n="([a-z0-9_.]+)"', html))
    for attr_spec in re.findall(r'data-i18n-attr="([^"]+)"', html):
        for pair in attr_spec.split(";"):
            entry = pair.strip()
            if ":" in entry:
                _, key = entry.split(":", 1)
                if key.strip():
                    standalone_keys.add(key.strip())
    standalone_keys.update(re.findall(r"NEMI18n\.t\(\s*['\"]([a-z0-9_.]+)['\"]", html))

    assert len(standalone_keys) > 0, "index.html must declare data-i18n or NEMI18n.t keys"
    assert missing_keys(standalone_keys) == set()
    for key in standalone_keys:
        entry = CATALOG[key]
        assert isinstance(entry.get("en"), str) and entry["en"].strip()
        assert isinstance(entry.get("vi"), str) and entry["vi"].strip()

    sidebar_html = (ROOT / "templates/components/sidebar.html").read_text(encoding="utf-8")
    sidebar_nav_keys = set(re.findall(r"\bt\(\s*['\"](nav\.[a-z0-9_.]+)['\"]", sidebar_html))
    assert sidebar_nav_keys
    assert sidebar_nav_keys <= standalone_keys, f"Missing nav.* keys in index.html: {sorted(sidebar_nav_keys - standalone_keys)}"

    overview_html = (ROOT / "templates/partials/overview_content.html").read_text(encoding="utf-8")
    overview_keys = set(re.findall(r"\bt\(\s*['\"](overview\.[a-z0-9_.]+)['\"]", overview_html))
    overview_keys.discard("overview.queue.inspect_aria")
    assert overview_keys
    assert overview_keys <= standalone_keys, f"Missing overview.* keys in index.html: {sorted(overview_keys - standalone_keys)}"


def test_standalone_telegram_parity_and_i18n_keys():
    """Verify Standalone index.html provides simulated Telegram ChatOps parity without external URLs."""
    html = (ROOT / "index.html").read_text(encoding="utf-8")

    for required_id in (
        'id="tab-telegram"',
        'id="nav-telegram"',
        'id="mob-nav-telegram"',
        'id="btn-drawer-notify-telegram"',
        'id="tg-settings-form"',
        'id="tg-test-form"',
        'id="tg-mute-form"',
        'id="tg-mutes-tbody"',
        'id="tg-deliveries-tbody"',
    ):
        assert required_id in html, f"index.html missing {required_id}"

    assert "window.switchTab('telegram')" in html
    assert "telegram.standalone_notice" not in html
    assert not re.search(r"https?://", html), "index.html must contain zero external http/https URLs"

    tg_script_start = html.index("// Simulated Standalone Telegram ChatOps")
    tg_script_block = html[tg_script_start:]
    assert "innerHTML" not in tg_script_block, "Standalone Telegram renderer must use DOM nodes + textContent only"
    assert "document.createElement" in tg_script_block

    standalone_keys: set[str] = set(re.findall(r'data-i18n="([a-z0-9_.]+)"', html))
    for attr_spec in re.findall(r'data-i18n-attr="([^"]+)"', html):
        for pair in attr_spec.split(";"):
            entry = pair.strip()
            if ":" in entry:
                _, key = entry.split(":", 1)
                if key.strip():
                    standalone_keys.add(key.strip())
    standalone_keys.update(re.findall(r"NEMI18n\.t\(\s*['\"]([a-z0-9_.]+)['\"]", html))
    standalone_keys.update(re.findall(r"tTg\(\s*['\"]([a-z0-9_.]+)['\"]", html))
    standalone_keys.update(re.findall(r"['\"]((?:telegram|toast\.telegram_[a-z_]+|drawer)\.[a-z0-9_.]+)['\"]", html))

    expected_shared_keys = {
        "nav.telegram",
        "nav.telegram_short",
        "drawer.telegram.heading",
        "drawer.notify_telegram",
        "telegram.section_aria",
        "telegram.heading",
        "telegram.subtitle",
        "telegram.mode.simulated",
        "telegram.readonly_notice",
        "telegram.kpi.connection",
        "telegram.kpi.deliveries_24h",
        "telegram.kpi.active_mutes",
        "telegram.kpi.allowed_chats",
        "telegram.settings.title",
        "telegram.settings.save_btn",
        "telegram.test.title",
        "telegram.test.send_btn",
        "telegram.mutes.title",
        "telegram.mutes.add_btn",
        "telegram.mutes.unmute_btn",
        "telegram.deliveries.title",
        "telegram.direction.outbound",
        "telegram.direction.inbound",
        "telegram.action.notify",
        "telegram.action.manual_notify",
        "telegram.action.sync_edit",
        "telegram.action.test",
        "telegram.action.ack",
        "telegram.status.sent",
        "telegram.status.edited",
        "telegram.status.processed",
        "toast.telegram_settings_updated",
        "toast.telegram_test_sent",
        "toast.telegram_mute_created",
        "toast.telegram_mute_deleted",
        "toast.telegram_notify_sent",
    }
    assert expected_shared_keys <= standalone_keys, (
        f"Missing shared Telegram keys in index.html: {sorted(expected_shared_keys - standalone_keys)}"
    )
    assert missing_keys(standalone_keys) == set()
    for key in expected_shared_keys:
        assert translate(key, "en") != key
        assert translate(key, "vi") != key
