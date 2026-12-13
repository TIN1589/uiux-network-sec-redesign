"""Tests for UPSTREAM_API_URL live bridge adapter and graceful fallback in redesign."""

from __future__ import annotations

import io
import json
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.error import URLError

import pytest
from fastapi.testclient import TestClient

from app import main as app_main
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

        resolve = client.post(
            f"/api/alerts/{AGG_OSPF}/resolve",
            headers={"X-CSRF-Token": csrf, "HX-Request": "true"},
            data={"disposition": "True Positive - Malicious", "notes": "Link restored"},
        )
        assert resolve.status_code == 200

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
