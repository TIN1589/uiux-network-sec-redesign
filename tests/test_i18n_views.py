"""Bilingual VI/EN view rendering tests for shell, overview, alerts, devices, scenarios, and UI partials (Tasks 5a-5c)."""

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


@pytest.mark.parametrize("route", ["/devices", "/views/devices"])
def test_devices_routes_default_en_preserve_copy(auth_client, route):
    """Default (no cookie) renders exact English devices copy without raw i18n keys."""
    res = auth_client.get(route)
    assert res.status_code == 200
    html = res.text

    assert "Devices" in html
    assert "Silent after 15 minutes without an alert." in html
    assert "REPORTING" in html
    assert "SILENT (NO ALERTS IN 15 MIN)" in html
    assert "Reporting" in html
    assert "Silent" in html
    assert "TELEMETRY" in html
    assert "SECURITY ALERTS" in html
    assert "View alerts for this device →" in html
    if route == "/devices":
        assert "Monitored Devices – Network Security Monitor" in html
    assert not RAW_KEY_RE.search(html)


@pytest.mark.parametrize("route", ["/devices", "/views/devices"])
def test_devices_routes_vi_translate_ui_and_preserve_domain_terms(auth_client, route):
    """Cookie nem_lang=vi translates devices views while preserving hostnames and roles."""
    auth_client.cookies.set(LANG_COOKIE, "vi")
    res = auth_client.get(route)
    assert res.status_code == 200
    html = res.text

    assert "Thiết bị" in html
    assert "Chuyển trạng thái mất tín hiệu sau 15 phút không có cảnh báo." in html
    assert "ĐANG BÁO CÁO" in html
    assert "MẤT TÍN HIỆU (15 PHÚT KHÔNG CẢNH BÁO)" in html
    assert "Đang báo cáo" in html
    assert "Mất tín hiệu" in html
    assert "DỮ LIỆU GIÁM SÁT" in html
    assert "CẢNH BÁO AN NINH" in html
    assert "Xem cảnh báo của thiết bị này →" in html

    # Untranslated domain terms & hostnames remain in English
    assert "vnpt-edge-fw-01" in html
    assert "vnpt-core-router-01" in html
    assert "vnpt-agg-switch-05" in html
    assert "Firewall" in html
    assert "Router" in html
    assert "Switch" in html
    assert "syslog" in html.lower()

    if route == "/devices":
        assert '<html lang="vi"' in html
        assert "Thiết bị giám sát – Network Security Monitor" in html

    assert not RAW_KEY_RE.search(html)


def test_devices_contract_and_kpi_counts_identical_across_en_and_vi(auth_client):
    """Device KPI counts, CSS status classes, and hx-* links stay identical across en/vi."""
    res_en = auth_client.get("/devices")
    assert res_en.status_code == 200

    auth_client.cookies.set(LANG_COOKIE, "vi")
    res_vi = auth_client.get("/devices")
    assert res_vi.status_code == 200

    for contract_token in (
        "badge-reporting",
        "badge-silent",
        'hx-get="/views/alerts?asset=vnpt-edge-fw-01"',
        'hx-target="#main-content"',
    ):
        assert contract_token in res_en.text
        assert contract_token in res_vi.text

    counts_en: list[int] = []
    counts_vi: list[int] = []
    for kpi_id in ("dev-kpi-total", "dev-kpi-reporting", "dev-kpi-silent"):
        m_en = re.search(rf'id="{kpi_id}"[^>]*>\s*(\d+)\s*<', res_en.text)
        m_vi = re.search(rf'id="{kpi_id}"[^>]*>\s*(\d+)\s*<', res_vi.text)
        assert m_en is not None and m_vi is not None
        assert m_en.group(1) == m_vi.group(1)
        counts_en.append(int(m_en.group(1)))
        counts_vi.append(int(m_vi.group(1)))

    assert counts_en[0] == counts_en[1] + counts_en[2]
    assert counts_vi == counts_en


@pytest.mark.parametrize("route", ["/scenarios", "/views/scenarios"])
def test_scenarios_routes_default_en_preserve_copy(auth_client, route):
    """Default (no cookie) renders exact English attack scenarios copy without raw i18n keys."""
    res = auth_client.get(route)
    assert res.status_code == 200
    html = res.text

    assert "Attack scenarios" in html
    assert "Export CSV" in html
    assert "TESTS RUN" in html
    assert "DETECTION RATE" in html
    assert "AVG DETECTION TIME" in html
    assert "RULES COVERED" in html
    assert "MITRE ATT&CK Network Coverage Matrix" in html
    assert "New test" in html
    assert "Within target" in html
    assert "Record test" in html
    assert "Test results" in html
    assert "Detected" in html
    assert "Cancel edit" in html
    if route == "/scenarios":
        assert "Attack Scenarios – Network Security Monitor" in html
    assert not RAW_KEY_RE.search(html)


@pytest.mark.parametrize("route", ["/scenarios", "/views/scenarios"])
def test_scenarios_routes_vi_translate_ui_and_preserve_domain_terms(auth_client, route):
    """Cookie nem_lang=vi translates scenarios views while preserving MITRE ATT&CK terms."""
    auth_client.cookies.set(LANG_COOKIE, "vi")
    res = auth_client.get(route)
    assert res.status_code == 200
    html = res.text

    assert "Kịch bản tấn công" in html
    assert "Xuất CSV" in html
    assert "BÀI KIỂM THỬ" in html
    assert "TỶ LỆ PHÁT HIỆN" in html
    assert "THỜI GIAN PHÁT HIỆN TB" in html
    assert "QUY TẮC ĐƯỢC PHỦ" in html
    assert "Ma trận bao phủ mạng MITRE ATT&amp;CK" in html
    assert "Kiểm thử mới" in html
    assert "Đạt mục tiêu" in html
    assert "Ghi nhận kiểm thử" in html
    assert "Kết quả kiểm thử" in html
    assert "Đã phát hiện" in html
    assert "Hủy chỉnh sửa" in html

    # MITRE ATT&CK tactic/technique IDs and names remain untranslated
    assert "TA0001" in html
    assert "TA0040" in html
    assert "T1046" in html
    assert "T1498" in html
    assert "Initial Access" in html
    assert "Impact" in html
    assert "Valid Accounts" in html
    assert "Network Service Scanning" in html
    assert "Network DoS / Flapping" in html
    assert "MITRE ATT&amp;CK" in html

    if route == "/scenarios":
        assert '<html lang="vi"' in html
        assert "Kịch bản tấn công – Network Security Monitor" in html

    assert not RAW_KEY_RE.search(html)


def test_scenarios_contract_and_kpi_counts_identical_across_en_and_vi(auth_client):
    """Scenario KPI numbers, form values, and hx-* contracts stay identical across en/vi."""
    res_en = auth_client.get("/scenarios")
    assert res_en.status_code == 200

    auth_client.cookies.set(LANG_COOKIE, "vi")
    res_vi = auth_client.get("/scenarios")
    assert res_vi.status_code == 200

    for contract_token in (
        'hx-post="/api/scenarios"',
        'hx-target="#scenarios-table-container"',
        'value="T1046"',
        'value="100200"',
        'value="EVT-2610-089"',
        'name="detected"',
    ):
        assert contract_token in res_en.text
        assert contract_token in res_vi.text

    for kpi_id in ("sc-kpi-runs", "sc-kpi-rate", "sc-kpi-avg", "sc-kpi-rules"):
        m_en = re.search(rf'id="{kpi_id}"[^>]*>([^<]+)<', res_en.text)
        m_vi = re.search(rf'id="{kpi_id}"[^>]*>([^<]+)<', res_vi.text)
        assert m_en is not None and m_vi is not None
        assert m_en.group(1).strip() == m_vi.group(1).strip()


def test_scenarios_mutations_hx_trigger_and_live_status_in_en_and_vi(auth_client):
    """Scenario mutations emit ASCII-safe HX-Trigger Vietnamese toasts and /api/live-status localizes."""
    from app import main as app_main

    res_live_en = auth_client.get("/api/live-status")
    assert res_live_en.status_code == 200
    assert "Live · updated" in res_live_en.text
    assert "ago · GMT+7" in res_live_en.text

    auth_client.cookies.set(LANG_COOKIE, "vi")
    res_live_vi = auth_client.get("/api/live-status")
    assert res_live_vi.status_code == 200
    assert "Trực tiếp · cập nhật" in res_live_vi.text
    assert "trước · GMT+7" in res_live_vi.text

    original = deepcopy(app_main.scenarios_store)
    try:
        res_create = auth_client.post(
            "/api/scenarios",
            data={
                "id": "",
                "code": "T1046",
                "tool": "nmap 7.94",
                "rule": "100200",
                "linkedEventId": "EVT-2610-089",
                "detected": "true",
                "notes": "Test note",
            },
        )
        assert res_create.status_code == 200
        create_trigger = json.loads(res_create.headers["HX-Trigger"])
        assert create_trigger["showToast"]["message"] == "Đã ghi nhận kiểm thử T1046"
        assert "Kết quả kiểm thử" in res_create.text
        assert "Đã phát hiện" in res_create.text

        created_id = app_main.scenarios_store[0]["id"]
        res_update = auth_client.post(
            "/api/scenarios",
            data={
                "id": created_id,
                "code": "T1046",
                "tool": "nmap 7.95",
                "rule": "100200",
                "linkedEventId": "EVT-2610-089",
                "detected": "true",
                "notes": "Updated note",
            },
        )
        assert res_update.status_code == 200
        update_trigger = json.loads(res_update.headers["HX-Trigger"])
        assert update_trigger["showToast"]["message"] == "Đã cập nhật kiểm thử T1046"

        res_delete = auth_client.delete(f"/api/scenarios/{created_id}")
        assert res_delete.status_code == 200
        del_trigger = json.loads(res_delete.headers["HX-Trigger"])
        assert del_trigger["showToast"]["message"] == "Đã xóa bản ghi kiểm thử"
        assert "Kết quả kiểm thử" in res_delete.text
    finally:
        app_main.scenarios_store[:] = original


def test_auth_fields_macro_en_and_vi():
    """Auth password field macro translates aria-label and Caps Lock hint when given request context."""
    from types import SimpleNamespace

    from app import main as app_main

    tmpl = app_main.templates.env.from_string(
        "{% import 'macros/fields.html' as fields with context %}"
        "{{ fields.password_field('password', 'Password') }}"
    )

    html_en = tmpl.render(request=SimpleNamespace(cookies={}))
    assert 'aria-label="Show password"' in html_en
    assert "Caps Lock is on" in html_en
    assert not RAW_KEY_RE.search(html_en)

    html_vi = tmpl.render(request=SimpleNamespace(cookies={LANG_COOKIE: "vi"}))
    assert 'aria-label="Hiện mật khẩu"' in html_vi
    assert "Đang bật Caps Lock" in html_vi
    assert not RAW_KEY_RE.search(html_vi)


@pytest.mark.parametrize("route", ["/telegram", "/partials/telegram", "/partials/telegram/panel"])
def test_telegram_routes_en_and_vi_for_tier2_and_tier1_readonly(client, monkeypatch, route):
    """Telegram ChatOps views render clean EN/VI labels, tier1 read-only guard, and zero leaked keys/secrets."""
    from app import main as app_main
    from app.telegram_service import SimulatedTelegramTransport, TelegramService

    svc = TelegramService(
        env={
            "TELEGRAM_MODE": "simulated",
            "TELEGRAM_BOT_TOKEN": "999999:SUPER_SECRET_BOT_TOKEN_TEST",
            "TELEGRAM_WEBHOOK_SECRET": "SUPER_SECRET_WEBHOOK_TOKEN_TEST",
            "TELEGRAM_MIN_SEVERITY": "high",
        },
        transport=SimulatedTelegramTransport(),
    )
    svc.create_mute("100305", 30, reason="Planned maintenance", target="vnpt-edge-fw-01", muted_by="tier2")
    monkeypatch.setattr(app_main, "telegram_service", svc)

    # 1. Tier-2 analyst (mutating controls enabled)
    csrf_t2 = client.get("/api/auth/csrf-token").json()["csrf_token"]
    login_t2 = client.post(
        "/api/auth/login",
        data={"username": "tier2", "password": "vnpt-nem-2026", "csrf_token": csrf_t2},
    )
    assert login_t2.status_code == 200

    res_en = client.get(route)
    assert res_en.status_code == 200
    html_en = res_en.text
    assert "CONNECTION &amp; MODE" in html_en
    assert "Notification Settings" in html_en
    assert "Active Rule Mutes" in html_en
    assert "Delivery &amp; Two-Way Sync History" in html_en
    assert 'id="tg-readonly-notice"' not in html_en
    assert 'hx-post="/api/telegram/settings"' in html_en
    assert 'hx-target="#telegram-panel-body"' in html_en
    assert 'hx-swap="outerHTML"' in html_en
    assert 'name="bot_token"' not in html_en
    assert "SUPER_SECRET_BOT_TOKEN_TEST" not in html_en
    assert "SUPER_SECRET_WEBHOOK_TOKEN_TEST" not in html_en
    assert "telegram." not in html_en
    assert not RAW_KEY_RE.search(html_en)
    if route == "/telegram":
        assert 'id="nav-telegram"' in html_en
        assert 'id="mob-nav-telegram"' in html_en
        assert "Telegram ChatOps" in html_en

    client.cookies.set(LANG_COOKIE, "vi")
    res_vi = client.get(route)
    assert res_vi.status_code == 200
    html_vi = res_vi.text
    assert "KẾT NỐI &amp; CHẾ ĐỘ" in html_vi
    assert "Cấu hình Thông báo" in html_vi
    assert "Quy tắc Đang tắt tiếng" in html_vi
    assert "Lịch sử Gửi tin &amp; Đồng bộ Hai chiều" in html_vi
    assert "Mô phỏng (Simulated)" in html_vi
    assert "telegram." not in html_vi
    assert not RAW_KEY_RE.search(html_vi)

    # 2. Tier-1 responder (read-only notice + disabled controls)
    client.cookies.clear()
    csrf_t1 = client.get("/api/auth/csrf-token").json()["csrf_token"]
    login_t1 = client.post(
        "/api/auth/login",
        data={"username": "tier1", "password": "vnpt-nem-2026", "csrf_token": csrf_t1},
    )
    assert login_t1.status_code == 200

    res_t1_en = client.get(route)
    assert res_t1_en.status_code == 200
    assert 'id="tg-readonly-notice"' in res_t1_en.text
    assert "Read-only access (Tier-1)" in res_t1_en.text
    assert re.search(r'id="tg-save-settings-btn"[^>]*disabled', res_t1_en.text)
    assert re.search(r'id="tg-send-test-btn"[^>]*disabled', res_t1_en.text)
    assert re.search(r'id="tg-add-mute-btn"[^>]*disabled', res_t1_en.text)
    assert not RAW_KEY_RE.search(res_t1_en.text)

    client.cookies.set(LANG_COOKIE, "vi")
    res_t1_vi = client.get(route)
    assert res_t1_vi.status_code == 200
    assert "Chế độ chỉ đọc (Tier-1)" in res_t1_vi.text
    assert not RAW_KEY_RE.search(res_t1_vi.text)


def test_alert_drawer_renders_telegram_notify_button_en_and_vi(auth_client):
    """Alert drawer includes localized Telegram notify button with tier2 RBAC and HTMX contract."""
    event_id = alerts_store[0]["eventId"]

    res_en = auth_client.get(f"/api/alerts/{event_id}/drawer")
    assert res_en.status_code == 200
    assert 'id="btn-drawer-notify-telegram"' in res_en.text
    assert f'hx-post="/api/telegram/alerts/{event_id}/notify"' in res_en.text
    assert 'data-min-role="tier2"' in res_en.text
    assert "Send to Telegram" in res_en.text
    assert not RAW_KEY_RE.search(res_en.text)

    auth_client.cookies.set(LANG_COOKIE, "vi")
    res_vi = auth_client.get(f"/api/alerts/{event_id}/drawer")
    assert res_vi.status_code == 200
    assert 'id="btn-drawer-notify-telegram"' in res_vi.text
    assert "Gửi tới Telegram" in res_vi.text
    assert not RAW_KEY_RE.search(res_vi.text)


def test_telegram_htmx_mutations_emit_localized_vi_toasts(auth_client, monkeypatch):
    """Telegram HTMX POST/DELETE endpoints emit ASCII-safe Vietnamese HX-Trigger toasts."""
    from app import main as app_main
    from app.telegram_service import SimulatedTelegramTransport, TelegramService

    svc = TelegramService(
        env={"TELEGRAM_MODE": "simulated", "TELEGRAM_MIN_SEVERITY": "high"},
        transport=SimulatedTelegramTransport(),
    )
    monkeypatch.setattr(app_main, "telegram_service", svc)
    auth_client.cookies.set(LANG_COOKIE, "vi")
    hx_headers = {"HX-Request": "true"}

    res_settings = auth_client.post(
        "/api/telegram/settings",
        data={"enabled": "true", "min_severity": "critical", "rate_limit": "15", "rate_window_seconds": "60", "timezone": "Asia/Ho_Chi_Minh"},
        headers=hx_headers,
    )
    assert res_settings.status_code == 200
    assert json.loads(res_settings.headers["HX-Trigger"])["showToast"]["message"] == "Đã cập nhật cấu hình Telegram"

    res_test = auth_client.post("/api/telegram/test", data={"message": "Ping"}, headers=hx_headers)
    assert res_test.status_code == 200
    assert json.loads(res_test.headers["HX-Trigger"])["showToast"]["message"] == "Đã gửi tin nhắn thử Telegram"

    res_mute = auth_client.post(
        "/api/telegram/mutes",
        data={"rule_key": "100305", "duration_minutes": "45", "reason": "Bao tri"},
        headers=hx_headers,
    )
    assert res_mute.status_code == 200
    assert "Đã tắt tiếng quy tắc 100305 trong 45 phút" in json.loads(res_mute.headers["HX-Trigger"])["showToast"]["message"]

    mute_id = svc.list_mutes()[0]["id"]
    res_unmute = auth_client.delete(f"/api/telegram/mutes/{mute_id}", headers=hx_headers)
    assert res_unmute.status_code == 200
    assert f"Đã gỡ bỏ tắt tiếng {mute_id}" in json.loads(res_unmute.headers["HX-Trigger"])["showToast"]["message"]

    event_id = alerts_store[0]["eventId"]
    res_notify = auth_client.post(f"/api/telegram/alerts/{event_id}/notify", headers=hx_headers)
    assert res_notify.status_code == 204
    assert f"Đã gửi cảnh báo {event_id} tới Telegram" in json.loads(res_notify.headers["HX-Trigger"])["showToast"]["message"]

