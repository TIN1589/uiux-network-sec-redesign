"""Bilingual VI/EN i18n catalog and Jinja2 template helpers."""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterable
from pathlib import Path
from typing import TYPE_CHECKING

import jinja2
from jinja2 import pass_context

if TYPE_CHECKING:
    from fastapi import Request
    from jinja2.runtime import Context

SUPPORTED_LANGS: tuple[str, ...] = ("en", "vi")
LANG_COOKIE = "nem_lang"

_CATALOG_PATH = Path(__file__).resolve().with_name("catalog.json")
_PARAM_RE = re.compile(r"\{(\w+)\}")


def _read_default_ui_lang() -> str:
    """Resolve system default UI language from DEFAULT_UI_LANG, falling back to 'en'."""
    raw = os.getenv("DEFAULT_UI_LANG", "")
    cleaned = raw.strip().lower()
    return cleaned if cleaned in SUPPORTED_LANGS else "en"


DEFAULT_LANG: str = _read_default_ui_lang()


def _load_catalog() -> dict[str, dict[str, str]]:
    """Load the static bilingual translation catalog from disk."""
    with _CATALOG_PATH.open("r", encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("i18n catalog root must be a JSON object.")
    return data


CATALOG: dict[str, dict[str, str]] = _load_catalog()


def normalize_lang(value: str | None) -> str:
    """Normalize a language tag against SUPPORTED_LANGS, falling back to DEFAULT_LANG."""
    if isinstance(value, str):
        cleaned = value.strip().lower()
        if cleaned in SUPPORTED_LANGS:
            return cleaned
    # Allow runtime DEFAULT_UI_LANG overrides in tests while honoring DEFAULT_LANG otherwise.
    env_override = os.getenv("DEFAULT_UI_LANG")
    if env_override is not None:
        return _read_default_ui_lang()
    return DEFAULT_LANG if DEFAULT_LANG in SUPPORTED_LANGS else "en"


def resolve_lang(request: Request | None) -> str:
    """Read and validate the nem_lang UI preference cookie from a request."""
    if request is None:
        return normalize_lang(None)
    cookies = getattr(request, "cookies", None)
    raw = cookies.get(LANG_COOKIE) if cookies is not None else None
    return normalize_lang(raw)


def translate(key: str, lang: str, **params: object) -> str:
    """Look up a catalog key with vi -> en -> key fallback and safe literal interpolation."""
    norm_lang = normalize_lang(lang)
    entry = CATALOG.get(key)
    if not isinstance(entry, dict):
        template = key
    else:
        template = entry.get(norm_lang) or entry.get("en") or key

    if not params:
        return str(template)

    # Use regex callback rather than str.format/format_map to prevent attribute-traversal
    # gadgets in parameter values and keep missing placeholders intact.
    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        if name in params:
            return str(params[name])
        return match.group(0)

    # Always return plain str (never Markup) so Jinja2 autoescaping protects HTML sinks.
    return str(_PARAM_RE.sub(_replace, template))


def missing_keys(keys: Iterable[str]) -> set[str]:
    """Return any keys absent from CATALOG or missing their mandatory English fallback."""
    return {
        key
        for key in keys
        if key not in CATALOG or not isinstance(CATALOG[key], dict) or "en" not in CATALOG[key]
    }


def register_jinja_i18n(env: jinja2.Environment) -> None:
    """Register `t` and `current_lang` context-aware helpers on a Jinja2 environment."""

    @pass_context
    def _jinja_t(context: Context, key: str, **params: object) -> str:
        request = context.get("request")
        return translate(key, resolve_lang(request), **params)

    @pass_context
    def _jinja_current_lang(context: Context) -> str:
        request = context.get("request")
        return resolve_lang(request)

    env.globals["t"] = _jinja_t
    env.globals["current_lang"] = _jinja_current_lang
