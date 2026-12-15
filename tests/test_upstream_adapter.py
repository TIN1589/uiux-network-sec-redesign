"""Tests for UPSTREAM_API_URL live bridge adapter and graceful fallback in redesign."""

from __future__ import annotations

import html
import io
import json
import re
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.error import URLError

import pytest
from fastapi.testclient import TestClient

from app import main as app_main
from app.telegram_service import SimulatedTelegramTransport, TelegramService
from app.upstream_adapter import upstream_adapter

AGG_OSPF = "a" * 64
AGG_SCAN = "b" * 64


class _FakeHttpResponse:
    def __init__(self, payload: dict[str, Any], status: int = 200) -> None:
        self._body = json.dumps(payload).encode("utf-8")
        self.status = status

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeHttpResponse:
        return self

    def __exit__(self, *args: Any) -> bool:
        return False


def _extract_hourly_series(markup: str) -> dict[str, list[int]]:
    match = re.search(r"data-hourly-series='([^']+)'", markup)
    assert match is not None, "Expected data-hourly-series attribute on #hourlyBarChart"
    return json.loads(html.unescape(match.group(1)))


def _login_admin(client: TestClient) -> str:
    login_page = client.get("/login")
    assert login_page.status_code == 200
    pub_csrf = app_main._jinja_csrf_token()
    resp = client.post(
        "/api/auth/login",
        data={
            "username": "admin",
            "password": app_main._ADMIN_PWD_PLAIN,
            "csrf_token": pub_csrf,
        },
    )
    assert resp.status_code == 200
    csrf_resp = client.get("/api/auth/csrf-token")
    assert csrf_resp.status_code == 200
    return csrf_resp.json()["csrf_token"]


def test_upstream_adapter_disabled_preserves_baseline() -> None:
    upstream_adapter.invalidate_cache()
    alerts, devices, live = upstream_adapter.fetch_snapshot(app_main.alerts_store, app_main.DEVICES)
    assert live is False
    assert alerts == app_main.alerts_store
    assert devices == app_main.DEVICES


def test_upstream_adapter_renders_live_gns3_devices_and_write_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.now(UTC)
    monkeypatch.setenv("UPSTREAM_API_URL", "http://127.0.0.1:8000/api/v1")
    monkeypatch.setenv("UPSTREAM_API_TOKEN", "service-token-secret")
    monkeypatch.setenv("UPSTREAM_CACHE_TTL_SECONDS", "0")
    upstream_adapter.invalidate_cache()

    calls: list[tuple[str, str, dict[str, Any] | None]] = []

    def fake_urlopen(req: Any, timeout: float = 2.5) -> _FakeHttpResponse:
        url = req.full_url
        method = req.get_method()
        auth = req.headers.get("Authorization")
        assert auth == "Bearer service-token-secret"
        body = json.loads(req.data.decode("utf-8")) if req.data else None
        calls.append((method, url, body))

        if url.endswith("/alerts?page_size=200"):
            return _FakeHttpResponse(
                {
                    "items": [
                        {
                            "aggregate_id": AGG_OSPF,
                            "rule_id": "ospf-adjacency",
                            "event_family": "ospf_adjacency",
                            "device_name": "R1",
                            "interface_name": "ether3",
                            "event_types": ["routing_neighbor_down"],
                            "window_start": (now - timedelta(minutes=2)).isoformat(),
                            "window_end": now.isoformat(),
                            "count": 2,
                            "first_seen": (now - timedelta(minutes=2)).isoformat(),
                            "last_seen": now.isoformat(),
                            "severity": "critical",
                            "status": "new",
                            "status_changed_at": now.isoformat(),
                            "created_at": now.isoformat(),
                            "updated_at": now.isoformat(),
                        },
                        {
                            "aggregate_id": AGG_SCAN,
                            "rule_id": "repeated-firewall-denies",
                            "event_family": "firewall",
                            "device_name": "FW1-pfSense",
                            "interface_name": "em0",
                            "event_types": ["acl_deny"],
                            "window_start": (now - timedelta(minutes=5)).isoformat(),
                            "window_end": now.isoformat(),
                            "count": 22,
                            "first_seen": (now - timedelta(minutes=5)).isoformat(),
                            "last_seen": now.isoformat(),
                            "severity": "high",
                            "status": "acknowledged",
                            "acknowledged_by": "admin",
                            "status_changed_at": now.isoformat(),
                            "created_at": now.isoformat(),
                            "updated_at": now.isoformat(),
                        },
                    ],
                    "total": 2,
                }
            )
        if "/events?page_size=100" in url:
            return _FakeHttpResponse(
                {
                    "items": [
                        {
                            "device_name": "R1",
                            "source_ip": "198.51.100.1",
                            "destination_ip": "198.51.100.2",
                            "raw_message": "<134> R1 route,ospf,error state change to Down",
                            "timestamp": now.isoformat(),
                        },
                        {
                            "device_name": "FW1-pfSense",
                            "source_ip": "203.0.113.45",
                            "destination_ip": "10.10.10.10",
                            "raw_message": "FW1-pfSense filterlog[100]: block in em0 203.0.113.45 -> 10.10.10.10",
                            "timestamp": now.isoformat(),
                        },
                    ]
                }
            )
        if "/devices?page_size=100" in url:
            return _FakeHttpResponse({"items": []})
        if url.endswith(f"/alerts/{AGG_OSPF}/evidence"):
            return _FakeHttpResponse(
                {
                    "alert_id": AGG_OSPF,
                    "event_refs": [{"event_id": "e" * 64, "source_ip": "198.51.100.1"}],
                    "history": [
                        {
                            "previous_status": None,
                            "status": "new",
                            "source": "system",
                            "actor": "processor",
                            "note": "Dual CHR Down correlated",
                            "changed_at": now.isoformat(),
                        }
                    ],
                    "ospf": {
                        "adjacency": {"link_id": "r1-r2-transit", "area": "0.0.0.0"},
                        "reporters": [
                            {"device_name": "R1", "router_id": "192.0.2.1", "latest_state": "DOWN"},
                            {"device_name": "R2", "router_id": "192.0.2.2", "latest_state": "DOWN"},
                        ],
                    },
                }
            )
        if url.endswith(f"/alerts/{AGG_OSPF}/acknowledge"):
            return _FakeHttpResponse({"aggregate_id": AGG_OSPF, "status": "acknowledged"})
        if url.endswith(f"/alerts/{AGG_OSPF}/status"):
            return _FakeHttpResponse({"aggregate_id": AGG_OSPF, "status": "resolved"})
        raise AssertionError(f"Unexpected upstream request: {method} {url}")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    with TestClient(app_main.app) as client:
        csrf = _login_admin(client)

        overview = client.get("/")
        assert overview.status_code == 200
        assert "R1" in overview.text
        assert "R2" in overview.text
        assert "FW1-pfSense" in overview.text
        assert "vnpt-core-router-01" not in overview.text
        assert 'hx-trigger="every 5s"' in overview.text
        assert '<span class="mob-tab-badge">1</span>' in overview.text
        series_24h = _extract_hourly_series(overview.text)
        assert len(series_24h["crit"]) == 24
        assert sum(series_24h["crit"]) == 2
        assert sum(series_24h["high"]) == 22
        assert sum(series_24h["med"]) == 0
        assert sum(series_24h["low"]) == 0

        ov_1h = client.get("/api/overview/stats?window=1h")
        assert ov_1h.status_code == 200
        series_1h = _extract_hourly_series(ov_1h.text)
        assert len(series_1h["crit"]) == 12
        assert sum(series_1h["crit"]) + sum(series_1h["high"]) == 24

        ov_7d = client.get("/api/overview/stats?window=7d")
        assert ov_7d.status_code == 200
        series_7d = _extract_hourly_series(ov_7d.text)
        assert len(series_7d["crit"]) == 7
        assert sum(series_7d["crit"]) + sum(series_7d["high"]) == 24

        devices = client.get("/devices")
        assert devices.status_code == 200
        assert "FW1-pfSense" in devices.text
        assert "SW1" in devices.text

        alerts = client.get("/alerts")
        assert alerts.status_code == 200
        assert AGG_OSPF in alerts.text
        assert "OSPFv2 Neighbor Adjacency Down (R1)" in alerts.text

        drawer = client.get(f"/api/alerts/{AGG_OSPF}/drawer")
        assert drawer.status_code == 200
        assert "r1-r2-transit" in drawer.text
        assert "Dual CHR Down correlated" in drawer.text

        ack = client.post(
            f"/api/alerts/{AGG_OSPF}/ack",
            headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
        )
        assert ack.status_code == 200

        state_resp = client.post(
            f"/api/alerts/{AGG_OSPF}/state",
            headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
            data={"state": "Investigating"},
        )
        assert state_resp.status_code == 200
        assert "r1-r2-transit" in state_resp.text

        resolve = client.post(
            f"/api/alerts/{AGG_OSPF}/resolve",
            headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
            data={"disposition": "True Positive - Malicious", "notes": "Link restored"},
        )
        assert resolve.status_code == 200
        assert "r1-r2-transit" in resolve.text

    assert any(c[0] == "POST" and c[1].endswith(f"/alerts/{AGG_OSPF}/acknowledge") for c in calls)
    assert any(
        c[0] == "PATCH" and c[1].endswith(f"/alerts/{AGG_OSPF}/status") and c[2] == {"status": "resolved", "note": "True Positive - Malicious | Link restored"}
        for c in calls
    )


def test_upstream_adapter_falls_back_cleanly_when_upstream_unreachable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("UPSTREAM_API_URL", "http://127.0.0.1:8000/api/v1")
    monkeypatch.setenv("UPSTREAM_CACHE_TTL_SECONDS", "0")
    upstream_adapter.invalidate_cache()

    def failing_urlopen(req: Any, timeout: float = 2.5) -> io.BytesIO:
        raise URLError("connection refused")

    monkeypatch.setattr("urllib.request.urlopen", failing_urlopen)

    with TestClient(app_main.app) as client:
        _login_admin(client)
        overview = client.get("/")
        assert overview.status_code == 200
        assert "vnpt-core-router-01" in overview.text
        assert 'hx-trigger="every 5s"' not in overview.text
        assert "data-hourly-series=" not in overview.text


def test_fixture_profile_gns3_aligns_fallback_and_offline_views(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("FIXTURE_PROFILE", "gns3")
    monkeypatch.setenv("UPSTREAM_API_URL", "http://127.0.0.1:8000/api/v1")
    monkeypatch.setenv("UPSTREAM_CACHE_TTL_SECONDS", "0")
    upstream_adapter.invalidate_cache()

    def failing_urlopen(req: Any, timeout: float = 2.5) -> io.BytesIO:
        raise URLError("connection refused")

    monkeypatch.setattr("urllib.request.urlopen", failing_urlopen)

    with TestClient(app_main.app) as client:
        _login_admin(client)

        overview = client.get("/")
        assert overview.status_code == 200
        assert "R1" in overview.text
        assert "R2" in overview.text
        assert "FW1-pfSense" in overview.text
        assert "SW1" in overview.text
        assert "vnpt-core-router-01" not in overview.text
        assert 'hx-trigger="every 5s"' not in overview.text
        series = _extract_hourly_series(overview.text)
        assert len(series["crit"]) == 24
        assert sum(series["crit"]) + sum(series["high"]) + sum(series["med"]) + sum(series["low"]) == 14

        alerts = client.get("/alerts")
        assert alerts.status_code == 200
        assert "GNS3-OSPF-001" in alerts.text
        assert "FW1-pfSense" in alerts.text

        devices = client.get("/devices")
        assert devices.status_code == 200
        assert "R1" in devices.text
        assert "SW1" in devices.text


def test_one_origin_https_webauthn_and_pwa_headers() -> None:
    assert app_main._webauthn_rp_id("nem.vnpt-lab.local") == "nem.vnpt-lab.local"
    assert app_main._webauthn_origins(
        "https://nem.vnpt-lab.local", "nem.vnpt-lab.local"
    ) == ("https://nem.vnpt-lab.local",)

    with pytest.raises(RuntimeError):
        app_main._webauthn_origins("http://192.168.1.50:8080", "192.168.1.50")

    with TestClient(app_main.app) as client:
        manifest = client.get("/manifest.webmanifest")
        assert manifest.status_code == 200
        assert "application/manifest+json" in manifest.headers["content-type"]
        assert manifest.json()["display"] == "standalone"

        sw = client.get("/sw.js")
        assert sw.status_code == 200
        assert sw.headers.get("Service-Worker-Allowed") == "/"
        assert "no-store" in sw.headers.get("Cache-Control", "")
        assert "/api/v1" in sw.text
        assert "/grafana/" in sw.text


def test_upstream_telegram_notify_proxies_live_and_handles_failure_and_gns3_fallback(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    now = datetime.now(UTC)
    monkeypatch.setenv("UPSTREAM_API_URL", "http://127.0.0.1:8000/api/v1")
    monkeypatch.setenv("UPSTREAM_API_TOKEN", "service-token-secret")
    monkeypatch.setenv("UPSTREAM_CACHE_TTL_SECONDS", "0")
    upstream_adapter.invalidate_cache()

    sim_transport = SimulatedTelegramTransport()
    sim_service = TelegramService(
        env={"TELEGRAM_MODE": "simulated"},
        transport=sim_transport,
    )
    monkeypatch.setattr(app_main, "telegram_service", sim_service)

    notify_calls: list[tuple[str, str, float]] = []
    state: dict[str, Any] = {"fail_notify": False, "unreachable": False}

    def fake_urlopen(req: Any, timeout: float = 2.5) -> _FakeHttpResponse:
        if state["unreachable"]:
            raise URLError("connection refused")
        url = req.full_url
        method = req.get_method()
        assert req.headers.get("Authorization") == "Bearer service-token-secret"

        if url.endswith("/alerts?page_size=200"):
            return _FakeHttpResponse(
                {
                    "items": [
                        {
                            "aggregate_id": AGG_OSPF,
                            "rule_id": "ospf-adjacency",
                            "event_family": "ospf_adjacency",
                            "device_name": "R1",
                            "interface_name": "ether3",
                            "event_types": ["routing_neighbor_down"],
                            "window_start": (now - timedelta(minutes=2)).isoformat(),
                            "window_end": now.isoformat(),
                            "count": 2,
                            "first_seen": (now - timedelta(minutes=2)).isoformat(),
                            "last_seen": now.isoformat(),
                            "severity": "critical",
                            "status": "new",
                            "status_changed_at": now.isoformat(),
                            "created_at": now.isoformat(),
                            "updated_at": now.isoformat(),
                        }
                    ],
                    "total": 1,
                }
            )
        if "/events?page_size=100" in url or "/devices?page_size=100" in url:
            return _FakeHttpResponse({"items": []})
        if url.endswith(f"/telegram/alerts/{AGG_OSPF}/notify"):
            notify_calls.append((method, url, timeout))
            if state["fail_notify"]:
                raise URLError("telegram gateway timeout")
            return _FakeHttpResponse(
                {
                    "alert_id": AGG_OSPF,
                    "deliveries": [
                        {
                            "id": 1,
                            "chat_id_masked": "***7890",
                            "status": "sent",
                            "mode": "live",
                            "message_id": 42,
                        }
                    ],
                }
            )
        raise AssertionError(f"Unexpected upstream request: {method} {url}")

    monkeypatch.setattr("urllib.request.urlopen", fake_urlopen)

    with TestClient(app_main.app) as client:
        csrf = _login_admin(client)

        # 1. Positive: live 64-hex alert proxies to NetworkSec control plane (HTMX + JSON).
        hx_ok = client.post(
            f"/api/telegram/alerts/{AGG_OSPF}/notify",
            headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
        )
        assert hx_ok.status_code == 204
        toast_ok = json.loads(hx_ok.headers["HX-Trigger"])["showToast"]
        assert toast_ok["style"] == "light"
        assert AGG_OSPF in toast_ok["message"]

        json_ok = client.post(
            f"/api/telegram/alerts/{AGG_OSPF}/notify",
            headers={"X-CSRF-Token": csrf},
        )
        assert json_ok.status_code == 200
        body_ok = json_ok.json()
        assert body_ok["alert_id"] == AGG_OSPF
        assert body_ok["sent"] is True
        assert len(body_ok["deliveries"]) == 1
        assert body_ok["deliveries"][0]["message_id"] == 42
        assert len(notify_calls) == 2
        assert all(call[0] == "POST" and call[2] >= 8.0 for call in notify_calls)

        # 2. Negative: upstream notify network failure degrades gracefully (no 500).
        state["fail_notify"] = True
        hx_fail = client.post(
            f"/api/telegram/alerts/{AGG_OSPF}/notify",
            headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
        )
        assert hx_fail.status_code == 204
        toast_fail = json.loads(hx_fail.headers["HX-Trigger"])["showToast"]
        assert toast_fail["style"] == "error"

        json_fail = client.post(
            f"/api/telegram/alerts/{AGG_OSPF}/notify",
            headers={"X-CSRF-Token": csrf},
        )
        assert json_fail.status_code == 200
        assert json_fail.json() == {"alert_id": AGG_OSPF, "sent": False, "deliveries": []}

        # 3. Boundary: unknown 64-hex alert returns 404 without calling upstream /notify.
        unknown_id = "f" * 64
        calls_before_unknown = len(notify_calls)
        not_found = client.post(
            f"/api/telegram/alerts/{unknown_id}/notify",
            headers={"X-CSRF-Token": csrf},
        )
        assert not_found.status_code == 404
        assert len(notify_calls) == calls_before_unknown

        # 4. Offline GNS3 fallback: non-hex alert ID resolves via _find_alert_by_id & local TelegramService.
        monkeypatch.setenv("FIXTURE_PROFILE", "gns3")
        state["unreachable"] = True
        upstream_adapter.invalidate_cache()
        gns3_resp = client.post(
            "/api/telegram/alerts/GNS3-OSPF-001/notify",
            headers={"X-CSRF-Token": csrf},
        )
        assert gns3_resp.status_code == 200
        gns3_body = gns3_resp.json()
        assert gns3_body["alert_id"] == "GNS3-OSPF-001"
        assert gns3_body["sent"] is True
        assert len(sim_transport.sent_history) == 1
