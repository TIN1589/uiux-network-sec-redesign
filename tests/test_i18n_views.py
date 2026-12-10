"""Bilingual VI/EN view rendering tests for shell, overview, and UI partials (Task 5a)."""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient

from app.i18n import LANG_COOKIE

RAW_KEY_RE = re.compile(r">\s*[a-z]+\.[a-z_]+(\.[a-z_]+)?\s*<")


@pytest.fixture
def client():
    """Unauthenticated FastAPI test client for public UI fragment checks."""
    from app import app

    return TestClient(app)


@pytest.fixture
def auth_client():
    """Authenticated FastAPI test client for protected dashboard view checks."""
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


def _extract_kpi_counts(html: str) -> tuple[int, int, int, int, int]:
    """Extract (total, crit, high, med, low) KPI numbers from rendered overview HTML."""
    ids = ("ov-kpi-total", "ov-kpi-crit", "ov-kpi-high", "ov-kpi-med", "ov-kpi-low")
    values: list[int] = []
    for kpi_id in ids:
        match = re.search(rf'id="{kpi_id}"[^>]*>\s*(\d+)\s*<', html)
        assert match is not None, f"Missing KPI element #{kpi_id}"
        values.append(int(match.group(1)))
    return tuple(values)  # type: ignore[return-value]


@pytest.mark.parametrize("route", ["/", "/views/overview", "/api/overview/stats"])
def test_overview_routes_default_en_preserve_copy(auth_client, route):
    """Default (no cookie) renders exact English labels without raw i18n keys."""
    res = auth_client.get(route)
    assert res.status_code == 200
    html = res.text

    assert "Network Monitoring Dashboard" in html
    assert "Investigation queue" in html
    assert "Severity mix" in html
    assert "Alerts per hour" in html
    assert "Top source IPs" in html
    assert "By device type" in html
    assert "Core infrastructure topology" in html
    assert "Top triggered rules" in html
    if route == "/":
        assert "Overview" in html
        assert "Attack scenarios" in html
        assert "Network Monitoring Dashboard – Network Event Management" in html
    assert not RAW_KEY_RE.search(html)


@pytest.mark.parametrize("route", ["/", "/views/overview", "/api/overview/stats"])
def test_overview_routes_vi_translate_ui_and_preserve_domain_terms(auth_client, route):
    """Cookie nem_lang=vi translates shell/overview copy while keeping technical terms intact."""
    auth_client.cookies.set(LANG_COOKIE, "vi")
    res = auth_client.get(route)
    assert res.status_code == 200
    html = res.text

    # Translated overview headings, KPIs, sections, and workflow badges
    assert "Bảng điều khiển Giám sát Mạng" in html
    assert "TỔNG CẢNH BÁO" in html
    assert "Hàng đợi điều tra" in html
    assert "Cơ cấu mức độ" in html
    assert "Cảnh báo theo giờ" in html
    assert "Top IP nguồn" in html
    assert "Theo loại thiết bị" in html
    assert "Sơ đồ hạ tầng lõi" in html
    assert "Top quy tắc kích hoạt" in html
    assert "Mới" in html

    # Untranslated domain terms & hostnames remain in English
    assert "Critical" in html
    assert "High" in html
    assert "Medium" in html
    assert "Low" in html
    assert "vnpt-core-router-01" in html
    assert "vnpt-edge-fw-01" in html
    assert "vnpt-agg-switch-05" in html
    assert "Router" in html
    assert "Firewall" in html
    assert "Switch" in html

    if route == "/":
        assert '<html lang="vi"' in html
        assert "Tổng quan" in html
        assert "Cảnh báo" in html
        assert "Thiết bị" in html
        assert "Kịch bản tấn công" in html
        assert "Trực tiếp" in html
        assert "GMT+7" in html
        assert "Đang tải chi tiết cảnh báo..." in html

    assert not RAW_KEY_RE.search(html)


@pytest.mark.parametrize("window", ["1h", "24h", "7d"])
def test_overview_event_invariant_identical_in_en_and_vi(auth_client, window):
    """Total events must equal crit + high + med + low and stay identical across en/vi."""
    res_en = auth_client.get(f"/views/overview?window={window}")
    assert res_en.status_code == 200
    counts_en = _extract_kpi_counts(res_en.text)

    auth_client.cookies.set(LANG_COOKIE, "vi")
    res_vi = auth_client.get(f"/views/overview?window={window}")
    assert res_vi.status_code == 200
    counts_vi = _extract_kpi_counts(res_vi.text)

    total, crit, high, med, low = counts_en
    assert total == crit + high + med + low
    assert counts_vi == counts_en


@pytest.mark.parametrize("lang", [None, "vi"])
def test_ui_log_feed_renders_cleanly_in_en_and_vi(client, lang):
    """Public /ui/log-feed endpoint renders cleanly without raw i18n keys."""
    if lang:
        client.cookies.set(LANG_COOKIE, lang)
    res = client.get("/ui/log-feed?size=5")
    assert res.status_code == 200
    assert "log-row" in res.text
    assert not RAW_KEY_RE.search(res.text)


def test_login_ui_partials_render_en_and_vi(client):
    """Public /login partials (_stats, _status_pill, _topology) respect nem_lang."""
    res_en = client.get("/login")
    assert res_en.status_code == 200
    assert "All systems operational" in res_en.text
    assert "Alerts · 24h" in res_en.text
    assert "Devices Online" in res_en.text
    assert "Critical" in res_en.text
    assert "topology-svg" in res_en.text
    assert not RAW_KEY_RE.search(res_en.text)

    client.cookies.set(LANG_COOKIE, "vi")
    res_vi = client.get("/login")
    assert res_vi.status_code == 200
    assert "Mọi hệ thống hoạt động bình thường" in res_vi.text
    assert "Cảnh báo · 24h" in res_vi.text
    assert "Thiết bị trực tuyến" in res_vi.text
    assert "Critical" in res_vi.text
    assert "topology-svg" in res_vi.text
    assert not RAW_KEY_RE.search(res_vi.text)
