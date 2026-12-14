"""Integration and security tests for Telegram ChatOps routes, webhook, 2-way sync, and deep links."""

from __future__ import annotations

import asyncio
import json
import re
from copy import deepcopy

import pytest
from fastapi.testclient import TestClient

from app import main as app_main
from app.telegram_service import SimulatedTelegramTransport, TelegramService


def _public_csrf_token(client: TestClient) -> str:
    response = client.get("/login")
    match = re.search(r'name="csrf_token" value="([^"]+)"', response.text)
    assert match, "Login page did not render a CSRF token"
    return match.group(1)


def _authenticate(client: TestClient, username: str) -> str:
    client.cookies.clear()
    client.headers.pop("X-CSRF-Token", None)
    response = client.post(
        "/login",
        data={
            "username": username,
            "password": "vnpt-nem-2026",
            "csrf_token": _public_csrf_token(client),
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    token_response = client.get("/api/auth/csrf-token")
    assert token_response.status_code == 200
    token = token_response.json()["csrf_token"]
    client.headers.update({"X-CSRF-Token": token})
    return token


@pytest.fixture
def isolated_telegram(monkeypatch: pytest.MonkeyPatch):
    """Install a fresh SimulatedTelegramTransport-backed service and restore app stores after each test."""
    orig_alerts = deepcopy(app_main.alerts_store)
    orig_scenarios = deepcopy(app_main.scenarios_store)
    orig_audit = deepcopy(app_main.AUDIT_LOGS)
    orig_service = app_main.telegram_service

    svc = TelegramService(
        env={
            "TELEGRAM_MODE": "simulated",
            "TELEGRAM_MIN_SEVERITY": "high",
            "TELEGRAM_APP_URL": "https://nem.vnpt.local",
        },
        transport=SimulatedTelegramTransport(),
    )
    monkeypatch.setattr(app_main, "telegram_service", svc)
    try:
        yield svc
    finally:
        app_main.alerts_store[:] = orig_alerts
        app_main.scenarios_store[:] = orig_scenarios
        app_main.AUDIT_LOGS[:] = orig_audit
        monkeypatch.setattr(app_main, "telegram_service", orig_service)


@pytest.fixture
def client(isolated_telegram: TelegramService) -> TestClient:
    del isolated_telegram
    with TestClient(app_main.app) as test_client:
        yield test_client


@pytest.mark.parametrize("path", ["/telegram", "/partials/telegram", "/partials/telegram/panel", "/alerts/EVT-2610-099"])
def test_unauthenticated_page_and_partial_routes_redirect_to_login(client: TestClient, path: str) -> None:
    resp = client.get(path, follow_redirects=False)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/login"

    hx_resp = client.get(path, headers={"HX-Request": "true"})
    assert hx_resp.status_code == 401
    assert hx_resp.headers["HX-Redirect"] == "/login"


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("GET", "/api/telegram/status"),
        ("PATCH", "/api/telegram/settings"),
        ("POST", "/api/telegram/settings"),
        ("POST", "/api/telegram/test"),
        ("POST", "/api/telegram/alerts/EVT-2610-099/notify"),
        ("GET", "/api/telegram/mutes"),
        ("POST", "/api/telegram/mutes"),
        ("DELETE", "/api/telegram/mutes/mute-123"),
        ("GET", "/api/telegram/deliveries"),
    ],
)
def test_unauthenticated_api_telegram_routes_return_401(client: TestClient, method: str, path: str) -> None:
    resp = client.request(method, path)
    assert resp.status_code == 401
    assert resp.json() == {"detail": "Authentication required"}


def test_rbac_and_csrf_enforced_across_telegram_control_plane(
    client: TestClient,
    isolated_telegram: TelegramService,
) -> None:
    mute = isolated_telegram.create_mute("100999", 30, reason="setup")

    _authenticate(client, "tier1")
    assert client.get("/telegram").status_code == 200
    assert client.get("/partials/telegram").status_code == 200
    assert client.get("/partials/telegram/panel").status_code == 200
    status_resp = client.get("/api/telegram/status")
    assert status_resp.status_code == 200
    assert status_resp.json()["mode"] == "simulated"
    assert client.get("/api/telegram/mutes").status_code == 200
    assert client.get("/api/telegram/deliveries").status_code == 200

    # Tier1 read-only role is blocked from all mutating Telegram endpoints.
    assert client.patch("/api/telegram/settings", json={"enabled": False}).status_code == 403
    assert client.post("/api/telegram/settings", data={"enabled": "false"}).status_code == 403
    assert client.post("/api/telegram/test", json={"message": "ping"}).status_code == 403
    assert client.post("/api/telegram/alerts/EVT-2610-099/notify").status_code == 403
    assert client.post("/api/telegram/mutes", json={"rule_key": "100200", "duration_minutes": 15}).status_code == 403
    assert client.delete(f"/api/telegram/mutes/{mute['id']}").status_code == 403

    # Tier2 without CSRF is rejected with 403.
    _authenticate(client, "tier2")
    saved_csrf = client.headers["X-CSRF-Token"]
    client.headers.update({"X-CSRF-Token": ""})
    assert client.patch("/api/telegram/settings", json={"enabled": False}).status_code == 403
    assert client.post("/api/telegram/test", json={"message": "ping"}).status_code == 403
    assert client.post("/api/telegram/alerts/EVT-2610-099/notify").status_code == 403
    assert client.post("/api/telegram/mutes", json={"rule_key": "100200", "duration_minutes": 15}).status_code == 403
    assert client.delete(f"/api/telegram/mutes/{mute['id']}").status_code == 403

    # Tier2 with valid CSRF succeeds and validates inputs strictly.
    client.headers.update({"X-CSRF-Token": saved_csrf})
    assert client.patch("/api/telegram/settings", json={"bot_token": "leak"}).status_code == 422
    assert client.patch("/api/telegram/settings", json={"rate_limit": 0}).status_code == 422

    ok_settings = client.patch(
        "/api/telegram/settings",
        json={"min_severity": "critical", "rate_limit": 10},
    )
    assert ok_settings.status_code == 200
    assert ok_settings.json()["min_severity"] == "critical"

    htmx_settings = client.post(
        "/api/telegram/settings",
        data={"enabled": "true", "min_severity": "high", "rate_limit": "20"},
        headers={"HX-Request": "true"},
    )
    assert htmx_settings.status_code == 200
    assert "HX-Trigger" in htmx_settings.headers
    assert json.loads(htmx_settings.headers["HX-Trigger"])["showToast"]["style"] == "light"

    test_msg = client.post("/api/telegram/test", json={"message": "VNPT check"})
    assert test_msg.status_code == 200
    assert test_msg.json()["status"] == "sent"

    missing_notify = client.post("/api/telegram/alerts/EVT-NOPE/notify")
    assert missing_notify.status_code == 404

    manual_notify = client.post("/api/telegram/alerts/EVT-2610-099/notify")
    assert manual_notify.status_code == 200
    assert manual_notify.json()["alert_id"] == "EVT-2610-099"
    assert len(manual_notify.json()["deliveries"]) == 1

    assert client.post("/api/telegram/mutes", json={"rule_key": "100200", "duration_minutes": 10081}).status_code == 422
    created_mute = client.post(
        "/api/telegram/mutes",
        json={"rule_key": "100200", "duration_minutes": 30, "reason": "Maintenance"},
    )
    assert created_mute.status_code == 201
    created_id = created_mute.json()["id"]

    filtered_deliveries = client.get("/api/telegram/deliveries?limit=10&status=sent&alert_id=EVT-2610-099")
    assert filtered_deliveries.status_code == 200
    assert filtered_deliveries.json()["total"] == 1
    assert filtered_deliveries.json()["items"][0]["chat_id_masked"] == "***-nem"

    del_resp = client.delete(f"/api/telegram/mutes/{created_id}")
    assert del_resp.status_code == 200
    assert del_resp.json() == {"deleted": True, "id": created_id}
    assert client.delete(f"/api/telegram/mutes/{created_id}").status_code == 404


def test_send_test_rejects_unlisted_chat_id_in_live_mode(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    live_svc = TelegramService(
        env={
            "TELEGRAM_MODE": "live",
            "TELEGRAM_BOT_TOKEN": "123456:TESTTOKEN",
            "TELEGRAM_ALLOWED_CHAT_IDS": "-1001234567890",
        },
        transport=SimulatedTelegramTransport(),
    )
    monkeypatch.setattr(app_main, "telegram_service", live_svc)
    _authenticate(client, "tier2")

    forbidden = client.post("/api/telegram/test", json={"chat_id": "-1009999999"})
    assert forbidden.status_code == 403


def test_webhook_fail_closed_and_two_way_ack_without_outbound_echo(
    client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Webhook without configured TELEGRAM_WEBHOOK_SECRET fails closed with 503.
    unset_resp = client.post("/api/telegram/webhook", json={"update_id": 1})
    assert unset_resp.status_code == 503

    # 2. Configure live webhook secret and allowlist with SimulatedTelegramTransport.
    transport = SimulatedTelegramTransport()
    svc = TelegramService(
        env={
            "TELEGRAM_MODE": "live",
            "TELEGRAM_BOT_TOKEN": "123456:SECRETTOKEN",
            "TELEGRAM_WEBHOOK_SECRET": "nem-hook-secret-2026",
            "TELEGRAM_ALLOWED_CHAT_IDS": "-1001234567890",
            "TELEGRAM_APP_URL": "https://nem.vnpt.local",
        },
        transport=transport,
    )
    monkeypatch.setattr(app_main, "telegram_service", svc)

    # Wrong and non-ASCII secrets must return 403.
    assert client.post("/api/telegram/webhook", json={}).status_code == 403
    assert (
        client.post(
            "/api/telegram/webhook",
            json={},
            headers={"X-Telegram-Bot-Api-Secret-Token": "wrong-secret"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/telegram/webhook",
            json={},
            headers={b"X-Telegram-Bot-Api-Secret-Token": "bí-mật-việt".encode("utf-8")},
        ).status_code
        == 403
    )

    # Notify EVT-2610-099 so a tracked Telegram message exists.
    asyncio.run(svc.notify_alert(app_main.alerts_store[0]))
    assert len(transport.sent_history) == 1
    msg_id = transport.sent_history[0]["message_id"]

    # Unlisted chat_id rejected even with valid webhook secret.
    unlisted = client.post(
        "/api/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": "nem-hook-secret-2026"},
        json={
            "callback_query": {
                "id": "cq-bad",
                "from": {"username": "stranger"},
                "message": {"chat": {"id": "-100777777"}, "message_id": msg_id},
                "data": "a:EVT-2610-099",
            }
        },
    )
    assert unlisted.status_code == 403
    assert unlisted.json()["reason"] == "unauthorized_chat"

    # Valid secret + allowed chat_id triggers 2-way ACK in alerts_store & AUDIT_LOGS, with zero sync_edit echo.
    audit_before = len(app_main.AUDIT_LOGS)
    valid_ack = client.post(
        "/api/telegram/webhook",
        headers={"X-Telegram-Bot-Api-Secret-Token": "nem-hook-secret-2026"},
        json={
            "callback_query": {
                "id": "cq-good",
                "from": {"username": "tg_lead"},
                "message": {"chat": {"id": "-1001234567890"}, "message_id": msg_id},
                "data": "a:EVT-2610-099",
            }
        },
    )
    assert valid_ack.status_code == 200
    assert valid_ack.json()["ok"] is True
    assert app_main.alerts_store[0]["state"] == "Acknowledged"
    assert app_main.alerts_store[0]["ackedBy"] == "tg_lead"
    assert len(app_main.AUDIT_LOGS) == audit_before + 1
    assert app_main.AUDIT_LOGS[-1]["actor"] == "tg_lead"
    assert app_main.AUDIT_LOGS[-1]["targetEventId"] == "EVT-2610-099"
    # Card was edited inline once by inbound callback, and NO sync_edit outbound entry was recorded.
    assert transport.messages[("-1001234567890", msg_id)]["edits"] == 1
    assert not any(entry["action"] == "sync_edit" for entry in svc.get_delivery_log(limit=20))


def test_web_ack_and_resolve_sync_to_telegram_and_deep_link_preserves_export(
    client: TestClient,
    isolated_telegram: TelegramService,
) -> None:
    transport = isolated_telegram.transport
    assert isinstance(transport, SimulatedTelegramTransport)

    alert = app_main.alerts_store[0]
    event_id = alert["eventId"]
    asyncio.run(isolated_telegram.notify_alert(alert))
    msg_id = transport.sent_history[0]["message_id"]

    _authenticate(client, "tier2")

    # Web acknowledge syncs edit to tracked Telegram card.
    ack_resp = client.post(f"/api/alerts/{event_id}/ack")
    assert ack_resp.status_code == 200
    assert alert["state"] == "Acknowledged"
    assert transport.messages[("simulated-nem", msg_id)]["edits"] == 1

    # Web resolve syncs edit to tracked Telegram card.
    resolve_resp = client.post(
        f"/api/alerts/{event_id}/resolve",
        data={"disposition": "True Positive - Malicious", "notes": "Contained"},
    )
    assert resolve_resp.status_code == 200
    assert alert["state"] == "Resolved"
    assert transport.messages[("simulated-nem", msg_id)]["edits"] == 2
    sync_logs = [d for d in isolated_telegram.get_delivery_log(limit=20) if d["action"] == "sync_edit"]
    assert len(sync_logs) == 2

    # Deep-link passes event_id into /alerts HTML without breaking CSV export.
    deep_link = client.get(f"/alerts/{event_id}")
    assert deep_link.status_code == 200
    assert f'data-deep-link-event-id="{event_id}"' in deep_link.text

    csv_export = client.get("/api/export/alerts.csv")
    assert csv_export.status_code == 200
    assert "text/csv" in csv_export.headers["content-type"]
    assert event_id in csv_export.text


def test_auto_notify_on_scenario_alert_respects_severity_and_mute(
    client: TestClient,
    isolated_telegram: TelegramService,
) -> None:
    _authenticate(client, "admin")

    # 1. Recording a detected scenario against a new High alert auto-notifies Telegram.
    res_new = client.post(
        "/api/scenarios",
        data={
            "id": "",
            "code": "T1498",
            "tool": "hping3",
            "rule": "100305",
            "linkedEventId": "EVT-SC-9001",
            "detected": "true",
            "notes": "SYN flood simulation",
        },
    )
    assert res_new.status_code == 200
    assert any(a["eventId"] == "EVT-SC-9001" for a in app_main.alerts_store)
    deliveries = isolated_telegram.get_delivery_log(limit=20)
    assert any(d["event_id"] == "EVT-SC-9001" and d["action"] == "notify" for d in deliveries)

    # 2. Muting rule 100305 suppresses subsequent auto-notify for a new scenario alert on that rule.
    isolated_telegram.create_mute("100305", 30, reason="Test suppression")
    res_muted = client.post(
        "/api/scenarios",
        data={
            "id": "",
            "code": "T1498",
            "tool": "hping3",
            "rule": "100305",
            "linkedEventId": "EVT-SC-9002",
            "detected": "true",
            "notes": "Muted flood simulation",
        },
    )
    assert res_muted.status_code == 200
    deliveries_after_mute = isolated_telegram.get_delivery_log(limit=20)
    assert not any(d["event_id"] == "EVT-SC-9002" for d in deliveries_after_mute)

    # 3. Medium alert ingested directly is suppressed when min_severity is high.
    isolated_telegram.delete_mute(isolated_telegram.list_mutes()[0]["id"])
    asyncio.run(
        app_main.ingest_alert_event(
            {
                "eventId": "EVT-MED-9003",
                "ruleId": "100400",
                "title": "Low priority scan",
                "severity": "Medium",
                "state": "New",
                "srcIp": "198.51.100.10",
                "dstIp": "10.0.0.1",
                "asset": "vnpt-edge-fw-01",
                "observedDate": "26 Oct 2026",
                "observedTime": "01:00:00 GMT+7",
                "ageMinutes": 0,
                "hits": 1,
            }
        )
    )
    assert not any(d["event_id"] == "EVT-MED-9003" for d in isolated_telegram.get_delivery_log(limit=20))
    assert isolated_telegram.get_status()["poll_active"] is False
