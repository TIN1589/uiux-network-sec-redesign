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
