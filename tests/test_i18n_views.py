"""Bilingual VI/EN view rendering tests for shell, overview, alerts, and UI partials (Tasks 5a-5b)."""

from __future__ import annotations

import json
import re
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient

from app import AUDIT_LOGS, alerts_store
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
    session_csrf = test_client.get("/api/auth/csrf-token").json()["csrf_token"]
    test_client.headers.update({"X-CSRF-Token": session_csrf})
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


@pytest.mark.parametrize(
    "route",
    ["/alerts", "/views/alerts", "/api/alerts/filter", "/api/alerts/filter?state=New"],
)
def test_alerts_routes_default_en_preserve_copy(auth_client, route):
    """Default (no cookie) renders exact English alerts copy without raw i18n keys."""
    res = auth_client.get(route)
    assert res.status_code == 200
    html = res.text

    assert "Detections" in html
    assert "Investigate" in html
    assert "New" in html
    if route in ("/alerts", "/views/alerts"):
        assert "Alert queue" in html
        assert "Export CSV" in html
        assert "MATCHING ALERTS" in html
        assert "Mark investigating" in html
    assert not RAW_KEY_RE.search(html)


@pytest.mark.parametrize(
    "route",
    ["/alerts", "/views/alerts", "/api/alerts/filter", "/api/alerts/filter?state=New"],
)
def test_alerts_routes_vi_translate_ui_and_preserve_domain_terms(auth_client, route):
    """Cookie nem_lang=vi translates alerts views while keeping technical terms intact."""
    auth_client.cookies.set(LANG_COOKIE, "vi")
    res = auth_client.get(route)
    assert res.status_code == 200
    html = res.text

    assert "Mới" in html
    assert "Critical" in html
    assert "vnpt-agg-switch-05" in html

    if route != "/api/alerts/filter?state=New":
        assert "Đã tiếp nhận" in html
        assert "Đang xử lý" in html
        assert "Đã xử lý" in html

    if route in ("/alerts", "/views/alerts"):
        assert "Hàng đợi cảnh báo" in html
        assert "CẢNH BÁO PHÙ HỢP" in html
        assert "Xuất CSV" in html
        assert "Đánh dấu đang xử lý" in html

    assert not RAW_KEY_RE.search(html)


def test_alert_drawer_en_and_vi_render_disposition_and_preserve_mitre(auth_client):
    """Alert drawer translates workflow/disposition labels in vi while preserving MITRE IDs."""
    new_alert = next(
        a
        for a in alerts_store
        if a["state"] == "New" and a.get("threat") and a["threat"].get("technique")
    )
    event_id = new_alert["eventId"]
    tech_id = new_alert["threat"]["technique"]["id"]

    res_en = auth_client.get(f"/api/alerts/{event_id}/drawer")
    assert res_en.status_code == 200
    assert "INCIDENT ACTIVITY TRAIL" in res_en.text
    assert "False Positive (Tune Rule)" in res_en.text
    assert tech_id in res_en.text
    assert not RAW_KEY_RE.search(res_en.text)

    auth_client.cookies.set(LANG_COOKIE, "vi")
    res_vi = auth_client.get(f"/api/alerts/{event_id}/drawer")
    assert res_vi.status_code == 200
    assert "Mới" in res_vi.text
    assert "Cảnh báo sai" in res_vi.text
    assert "Đóng cảnh báo" in res_vi.text
    assert tech_id in res_vi.text
    assert "GMT+7" in res_vi.text
    assert not RAW_KEY_RE.search(res_vi.text)

    res_crit_vi = auth_client.get("/api/alerts/EVT-2610-095/drawer")
    assert res_crit_vi.status_code == 200
    assert "Critical" in res_crit_vi.text
    assert "T1498" in res_crit_vi.text
    assert not RAW_KEY_RE.search(res_crit_vi.text)


def test_alerts_filter_contract_and_kpi_counts_identical_across_en_and_vi(auth_client):
    """Filter values, hx-* contracts, CSS state classes, and KPI numbers stay identical across en/vi."""
    res_en = auth_client.get("/alerts")
    assert res_en.status_code == 200

    auth_client.cookies.set(LANG_COOKIE, "vi")
    res_vi = auth_client.get("/alerts")
    assert res_vi.status_code == 200

    for contract_token in (
        'hx-get="/api/alerts/filter?state=ALL"',
        'hx-get="/api/alerts/filter?state=New"',
        'hx-get="/api/alerts/filter?state=Investigating"',
        'hx-get="/api/alerts/filter?state=Resolved"',
        'value="Critical"',
        'value="Last 24 hours"',
        "badge-new",
        "badge-acknowledged",
        "badge-investigating",
        "badge-resolved",
        "badge-critical",
    ):
        assert contract_token in res_en.text
        assert contract_token in res_vi.text

    for kpi_id in ("al-kpi-matching", "al-kpi-new", "al-kpi-crit", "al-kpi-high"):
        m_en = re.search(rf'id="{kpi_id}"[^>]*>\s*(\d+)\s*<', res_en.text)
        m_vi = re.search(rf'id="{kpi_id}"[^>]*>\s*(\d+)\s*<', res_vi.text)
        assert m_en is not None and m_vi is not None
        assert m_en.group(1) == m_vi.group(1)


def test_alerts_mutations_hx_trigger_and_encoding_in_vi(auth_client):
    """Alert POST routes emit ASCII-safe HX-Trigger headers decoding to Vietnamese toasts."""
    alert = next(a for a in alerts_store if a["state"] == "New")
    event_id = alert["eventId"]
    original_alert = deepcopy(alert)
    original_audit_len = len(AUDIT_LOGS)
    auth_client.cookies.set(LANG_COOKIE, "vi")

    try:
        res_ack = auth_client.post(f"/api/alerts/{event_id}/ack")
        assert res_ack.status_code == 200
        ack_trigger = json.loads(res_ack.headers["HX-Trigger"])
        assert "Đã cập nhật 1 cảnh báo sang Đã tiếp nhận" in ack_trigger["showToast"]["message"]

        res_state = auth_client.post(f"/api/alerts/{event_id}/state", data={"state": "Investigating"})
        assert res_state.status_code == 200
        state_trigger = json.loads(res_state.headers["HX-Trigger"])
        assert event_id in state_trigger["showToast"]["message"]
        assert "Đang xử lý" in state_trigger["showToast"]["message"]

        res_action = auth_client.post(f"/api/alerts/{event_id}/action/quarantine-port")
        assert res_action.status_code == 200
        action_trigger = json.loads(res_action.headers["HX-Trigger"])
        assert "[SIMULATED]" in action_trigger["showToast"]["message"]
        assert "Đã thực thi" in action_trigger["showToast"]["message"]

        res_resolve = auth_client.post(
            f"/api/alerts/{event_id}/resolve",
            data={"disposition": "False Positive - Tuning Needed"},
        )
        assert res_resolve.status_code == 200
        resolve_trigger = json.loads(res_resolve.headers["HX-Trigger"])
        assert f"Đã xử lý {event_id}" in resolve_trigger["showToast"]["message"]
        assert "Cảnh báo sai" in resolve_trigger["showToast"]["message"]

        res_bulk = auth_client.post(
            "/api/alerts/bulk-state",
            data={"state": "Acknowledged", "event_ids": [event_id]},
        )
        assert res_bulk.status_code == 200
        assert res_bulk.json() == {"success": True, "updated": 1}

        res_missing = auth_client.get("/api/alerts/DOES-NOT-EXIST/drawer")
        assert res_missing.status_code == 404
        assert "Không tìm thấy cảnh báo" in res_missing.text
    finally:
        alert.clear()
        alert.update(original_alert)
        del AUDIT_LOGS[original_audit_len:]
