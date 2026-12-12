"""Generate the classic JS i18n catalog from app/i18n/catalog.json."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "app" / "i18n" / "catalog.json"
OUTPUT_PATH = ROOT / "static" / "js" / "i18n-catalog.js"


def render() -> str:
    """Render deterministic classic-script JS defining window.__NEM_I18N_CATALOG__."""
    raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("app/i18n/catalog.json root must be a JSON object.")

    payload = json.dumps(raw, ensure_ascii=False, indent=2, sort_keys=True)
    payload_lines = payload.splitlines()
    indented = "\n".join(
        payload_lines[0] if idx == 0 else f"  {line}"
        for idx, line in enumerate(payload_lines)
    )

    # Classic IIFE avoids ES module exports so file:// standalone index.html can load via <script src>.
    return (
        "// Auto-generated from app/i18n/catalog.json (generated, do not edit).\n"
        "(function initNemI18nCatalog(global) {\n"
        "  'use strict';\n"
        "\n"
        f"  global.__NEM_I18N_CATALOG__ = {indented};\n"
        "}(typeof window !== 'undefined' ? window : globalThis));\n"
    )


def main() -> None:
    """Write the generated catalog script to static/js/i18n-catalog.js with LF line endings."""
    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT_PATH.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(render())


if __name__ == "__main__":
    main()
