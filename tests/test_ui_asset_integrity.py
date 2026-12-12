"""Guardrails for local UI assets and responsive icon coverage."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_every_font_awesome_compat_class_has_a_local_svg_definition():
    """Prevent a newly introduced fa-* class from silently rendering blank."""
    sources = [ROOT / "index.html", ROOT / "app/main.py"]
    sources.extend((ROOT / "templates").rglob("*.html"))
    combined = "\n".join(path.read_text(encoding="utf-8") for path in sources)

    used = set(re.findall(r"\bfa-([a-z][a-z0-9-]*)\b", combined))
    used.difference_update({"solid", "regular", "brands"})

    icon_script = (ROOT / "static/js/icons.js").read_text(encoding="utf-8")
    available = set(re.findall(r"^\s+'([a-z0-9-]+)':", icon_script, flags=re.MULTILINE))

    assert used <= available, f"Missing local SVG definitions: {sorted(used - available)}"


def test_dashboard_and_standalone_have_no_runtime_cdn_dependencies():
    """Fonts, icons and core engines must remain usable without the internet."""
    checked = [ROOT / "templates/base.html", ROOT / "index.html"]
    forbidden_hosts = (
        "fonts.googleapis.com",
        "fonts.gstatic.com",
        "cdnjs.cloudflare.com",
        "cdn.jsdelivr.net",
        "unpkg.com",
    )

    for path in checked:
        content = path.read_text(encoding="utf-8")
        for host in forbidden_hosts:
            assert host not in content, f"{path.name} still depends on {host}"


def test_dynamic_client_does_not_embed_demo_credentials_or_guest_bypass():
    """Keep authentication proof and demo secrets on the server side."""
    dynamic_sources = [ROOT / "static/js/app.js"]
    dynamic_sources.extend((ROOT / "templates").rglob("*.html"))
    combined = "\n".join(path.read_text(encoding="utf-8") for path in dynamic_sources)

    assert "vnpt-nem-2026" not in combined
    assert "?guest=1" not in combined
    assert "auth/guest" not in combined


def test_theme_toggle_and_navigation_icons_have_valid_svg_geometry():
    """Ensure key icons (moon, sun, border-all, triangle-exclamation) have valid SVG geometry."""
    icon_script = (ROOT / "static/js/icons.js").read_text(encoding="utf-8")
    icons = dict(re.findall(r"^\s+'([a-z0-9-]+)':\s*'([^']+)'", icon_script, flags=re.MULTILINE))

    assert "moon" in icons
    assert "sun" in icons
    assert "border-all" in icons
    assert "triangle-exclamation" in icons

    # Moon must use valid, centered crescent path and not broken coordinates
    assert "M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z" in icons["moon"]
    # Border-all must use distinct grid squares, not overlapping thick strokes
    assert 'rect width="7"' in icons["border-all"]


def test_i18n_runtime_assets_exist_and_are_referenced():
    """Verify bilingual runtime scripts exist locally and are loaded in every shell."""
    assert (ROOT / "static/js/i18n-catalog.js").is_file()
    assert (ROOT / "static/js/i18n.js").is_file()

    for rel_path in (
        "templates/base.html",
        "templates/base_public.html",
        "templates/pages/console_v1.html",
    ):
        content = (ROOT / rel_path).read_text(encoding="utf-8")
        assert "i18n-catalog.js" in content, f"{rel_path} must reference i18n-catalog.js"
        assert "i18n.js" in content, f"{rel_path} must reference i18n.js"
        if rel_path == "templates/base_public.html":
            assert 'i18n-catalog.js" nonce="{{ csp_nonce }}"' in content
            assert 'i18n.js" nonce="{{ csp_nonce }}"' in content


def test_self_hosted_fonts_exist_valid_woff2_and_declared_in_css():
    """Verify self-hosted WOFF2 fonts exist, stay non-subsetted for Vietnamese, and match @font-face."""
    font_expectations = {
        "Inter-Variable.woff2": (200_000, 1_000_000),
        "JetBrainsMono-Regular.woff2": (60_000, 500_000),
        "JetBrainsMono-Medium.woff2": (60_000, 500_000),
    }
    css_sources = {
        "static/css/tokens.css": (ROOT / "static/css/tokens.css").read_text(encoding="utf-8"),
        "static/css/variables.css": (ROOT / "static/css/variables.css").read_text(encoding="utf-8"),
    }

    for filename, (min_bytes, max_bytes) in font_expectations.items():
        font_path = ROOT / "static/fonts" / filename
        assert font_path.is_file(), f"Missing self-hosted font: {font_path}"
        raw = font_path.read_bytes()
        assert raw[:4] == b"wOF2", f"{filename} must have valid WOFF2 signature"
        assert min_bytes <= len(raw) <= max_bytes, (
            f"{filename} size {len(raw)} outside expected [{min_bytes}, {max_bytes}] bytes"
        )
        for css_rel, css_text in css_sources.items():
            assert re.search(
                rf"@font-face\s*\{{[^}}]*{re.escape(filename)}[^}}]*format\('woff2'\)",
                css_text,
                flags=re.DOTALL,
            ), f"{css_rel} must declare @font-face for {filename}"

    try:
        from fontTools.ttLib import TTFont
    except ImportError:
        return

    vietnamese_codepoints = {0x1EC7, 0x1EEF, 0x1EE3, 0x0111, 0x0110}
    for filename in font_expectations:
        tt = TTFont(str(ROOT / "static/fonts" / filename))
        cmap = tt.getBestCmap() or {}
        missing = sorted(hex(cp) for cp in vietnamese_codepoints if cp not in cmap)
        assert not missing, f"{filename} missing Vietnamese glyphs: {missing}"
