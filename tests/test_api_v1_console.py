"""Contract, RBAC, XSS, Error Handling, and Mobile 375px E2E Tests for /console (/api/v1)."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

from fastapi.testclient import TestClient
from playwright.sync_api import expect, sync_playwright

BASE_URL = "http://127.0.0.1:8000"


def test_console_route_and_dynamic_csp_connect_src(monkeypatch):
    from app import main as app_main

    monkeypatch.setenv("API_BASE_URL", "http://10.0.0.5:8088/api/v1/")
    client = TestClient(app_main.app)

    res = client.get("/console")
    assert res.status_code == 200
    assert '<meta name="api-base-url" content="http://10.0.0.5:8088/api/v1" />' in res.text
    assert "connect-src 'self' http://10.0.0.5:8088;" in res.headers["content-security-policy"]
    assert "vnpt-nem-2026" not in res.text


def test_app_mode_api_v1_serves_console_at_root(monkeypatch):
    from app import main as app_main

    monkeypatch.setenv("APP_MODE", "api_v1")
    client = TestClient(app_main.app)

    res = client.get("/", follow_redirects=False)
    assert res.status_code == 200
    assert "Network Monitoring Dashboard – Network Event Management" in res.text


def _install_api_v1_mock(page, *, role: str = "admin", state: dict | None = None):
    state = state if state is not None else {}
    state.setdefault("requests", [])
    state.setdefault("alert_status", "new")
    state.setdefault("cursor_expired", False)
    state.setdefault("health_status", "ok")
    state.setdefault("events_empty", False)
    state.setdefault("dashboard_503", False)
    state.setdefault("force_error", {})
    state.setdefault("telegram_settings", {
        "enabled": True,
        "mode": "simulated",
        "configured": True,
        "bot_token_configured": False,
        "webhook_secret_configured": False,
        "bot_username": "nem_soc_bot",
        "allowed_chat_count": 1,
        "allowed_chat_ids_masked": ["-100***9876"],
        "min_severity": "high",
        "rate_limit": 20,
        "rate_window_seconds": 60,
        "timezone": "Asia/Ho_Chi_Minh",
        "poll_active": False,
        "last_delivery_at": "2026-12-07T10:00:00Z",
        "last_error": None,
    })
    state.setdefault("telegram_mutes", [])
    state.setdefault("telegram_deliveries", [{
        "id": "dlv-init-1",
        "direction": "outbound",
        "action": "notify",
        "status": "sent",
        "mode": "simulated",
        "alert_id": "c" * 64,
        "chat_id_masked": "-100***9876",
        "message_id": 101,
        "actor": "system",
        "error": None,
        "created_at": "2026-12-07T10:00:00Z",
    }])

    def handle_route(route):
        req = route.request
        parsed = urlparse(req.url)
        path = parsed.path
        qs = parse_qs(parsed.query)
        headers = req.headers

        state["requests"].append({
            "method": req.method,
            "path": path,
            "query": qs,
            "auth": headers.get("authorization"),
            "body": req.post_data,
        })

        forced = state["force_error"].get(path)
        if forced == "network" and req.method != "OPTIONS":
            return route.abort("failed")
        if isinstance(forced, dict) and req.method != "OPTIONS":
            status_code = int(forced.get("status", 500))
            return route.fulfill(
                status=status_code,
                headers={
                    "Content-Type": "application/json",
                    "X-Request-ID": f"req-{status_code}",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
                    "Access-Control-Expose-Headers": "X-Request-ID, Retry-After, Content-Disposition, X-Report-Truncated",
                },
                body=json.dumps({"detail": forced.get("detail", f"HTTP {status_code}")}),
            )
        if isinstance(forced, int) and req.method != "OPTIONS":
            detail_map = {
                401: "Session revoked",
                403: "Forbidden",
            }
            return route.fulfill(
                status=forced,
                headers={
                    "Content-Type": "application/json",
                    "X-Request-ID": f"req-{forced}",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
                    "Access-Control-Expose-Headers": "X-Request-ID, Retry-After, Content-Disposition, X-Report-Truncated",
                },
                body=json.dumps({"detail": detail_map.get(forced, f"HTTP {forced}")}),
            )

        def fulfill_json(status: int, payload, extra_headers: dict | None = None):
            h = {
                "Content-Type": "application/json",
                "X-Request-ID": f"req-{status}",
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Headers": "Authorization, Content-Type",
                "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
                "Access-Control-Expose-Headers": "X-Request-ID, Retry-After, Content-Disposition, X-Report-Truncated",
            }
            if extra_headers:
                h.update(extra_headers)
            route.fulfill(status=status, headers=h, body=json.dumps(payload))

        if req.method == "OPTIONS":
            return route.fulfill(
                status=204,
                headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Headers": "Authorization, Content-Type",
                    "Access-Control-Allow-Methods": "GET, POST, PATCH, DELETE, OPTIONS",
                    "Access-Control-Expose-Headers": "X-Request-ID, Retry-After, Content-Disposition, X-Report-Truncated",
                },
            )

        if path == "/api/v1/auth/login" and req.method == "POST":
            body = json.loads(req.post_data or "{}")
            if body.get("username") == "ratelimited":
                return fulfill_json(429, {"detail": "Too many attempts"}, {"Retry-After": "12"})
            if body.get("username") == "bad422":
                return fulfill_json(422, {"detail": [{"loc": ["body", "username"], "type": "value_error", "msg": "Invalid user"}]})
            if body.get("password") == "wrong":
                return fulfill_json(401, {"detail": "Invalid username or password"})
            return fulfill_json(200, {
                "access_token": f"token-{role}",
                "token_type": "bearer",
                "expires_at": "2026-12-08T00:00:00Z",
                "user": {"username": body.get("username", role), "role": role},
            })

        if path == "/api/v1/auth/logout":
            return route.fulfill(
                status=204,
                headers={
                    "X-Request-ID": "req-204",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Expose-Headers": "X-Request-ID",
                },
            )

        if path == "/api/v1/storage/health":
            return fulfill_json(200, {
                "status": state["health_status"],
                "loki": "unavailable" if state["health_status"] == "degraded" else "ready",
                "postgres": "ready",
                "checked_at": "2026-12-07T10:00:00Z",
            })

        if path == "/api/v1/dashboard/summary":
            if state["dashboard_503"]:
                return fulfill_json(503, {"detail": "Loki backend unreachable"})
            payload = {
                "start": "2026-12-06T00:00:00Z",
                "end": "2026-12-07T00:00:00Z",
                "coverage_start": "2026-11-01T00:00:00Z",
                "total_events": 0 if state["events_empty"] else 42,
                "by_severity": {"critical": 4} if not state["events_empty"] else {},
                "by_category": {"routing": 10} if not state["events_empty"] else {},
                "by_source": {},
                "active_incidents": 0 if state["events_empty"] else 3,
                "resolved_incidents": 0 if state["events_empty"] else 5,
                "critical_incidents": 0 if state["events_empty"] else 1,
                "high_incidents": 0 if state["events_empty"] else 2,
                "mean_resolution_seconds": None,
                "registered_devices": 12,
                "device_status": {"active": 9, "stale": 2, "unknown": 1, "disabled": 0},
                "links": [],
                "link_availability": None,
                "events_per_second": 0.0 if state["events_empty"] else 1.5,
                "trend": [],
                "ingestion_trend": [],
                "last_ingested_at": "2026-12-07T10:00:00Z",
            }
            if role != "viewer":
                payload["significant_events"] = [] if state["events_empty"] else [{
                    "event_id": "a" * 64,
                    "event_timestamp": "2026-12-07T10:00:00Z",
                    "received_at": "2026-12-07T10:00:01Z",
                    "device_id": "11111111-1111-4111-8111-111111111111",
                    "device_name": "core-rtr-01",
                    "collector_ip": "10.0.0.254",
                    "source_ip": "10.0.0.1",
                    "vendor": "cisco",
                    "severity": "critical",
                    "event_type": "routing_neighbor_down",
                    "category": "routing",
                    "message": "BGP flap",
                    "parser_name": "cisco_ios",
                }]
            return fulfill_json(200, payload)

        if path == "/api/v1/grafana/link":
            return fulfill_json(200, {"url": "https://grafana.example.local/d/net?from=now-24h"})

        if path == "/api/v1/events/catalog":
            if state["events_empty"]:
                return fulfill_json(200, {"items": [], "total": 0, "page": 1, "page_size": 50})
            page_num = int((qs.get("page") or ["1"])[0])
            return fulfill_json(200, {
                "items": [{
                    "event_id": "a" * 64,
                    "event_timestamp": "2026-12-07T10:00:00Z",
                    "received_at": "2026-12-07T10:00:01Z",
                    "device_id": "11111111-1111-4111-8111-111111111111",
                    "device_name": "core-rtr-01",
                    "collector_ip": "10.0.0.254",
                    "source_ip": "10.0.0.1",
                    "vendor": "cisco",
                    "severity": "critical",
                    "event_type": "routing_neighbor_down",
                    "category": "routing",
                    "message": f"Page {page_num} event <img src=x onerror=window.__xss=1>",
                    "parser_name": "cisco_ios",
                }],
                "total": 100,
                "page": page_num,
                "page_size": 50,
            })

        if path == f"/api/v1/events/{'a' * 64}":
            include_raw = (qs.get("include_raw") or ["false"])[0] == "true"
            return fulfill_json(200, {
                "event": {
                    "event_id": "a" * 64,
                    "event_timestamp": "2026-12-07T10:00:00Z",
                    "received_at": "2026-12-07T10:00:01Z",
                    "device_id": "11111111-1111-4111-8111-111111111111",
                    "device_name": "core-rtr-01",
                    "collector_ip": "10.0.0.254",
                    "source_ip": "10.0.0.1",
                    "vendor": "cisco",
                    "severity": "critical",
                    "event_type": "routing_neighbor_down",
                    "category": "routing",
                    "message": "<img src=x onerror=window.__xss=1>",
                    "parser_name": "cisco_ios",
                },
                "event_id": "a" * 64,
                "parsing_status": "parsed",
                "correlation_status": "correlated",
                "related_incident_ids": ["c" * 64],
                "facility": 20,
                "raw_message": "REDACTED RAW PAYLOAD" if include_raw else None,
                "payload_status": "unavailable",
                "metadata": {},
            })

        if path == f"/api/v1/events/{'a' * 64}/related":
            return fulfill_json(200, {"incident_ids": ["c" * 64], "related_event_ids": ["d" * 64]})

        if path == "/api/v1/events":
            cursor = (qs.get("cursor") or [None])[0]
            if cursor == "expired-cur" and not state["cursor_expired"]:
                state["cursor_expired"] = True
                return fulfill_json(400, {"detail": "Expired cursor"})
            return fulfill_json(200, {
                "schema_version": "1.0",
                "items": [{
                    "schema_version": "1.1",
                    "event_id": "b" * 64,
                    "timestamp": "2026-12-07T09:00:00Z",
                    "received_at": "2026-12-07T09:00:01Z",
                    "vendor": "cisco",
                    "product": "ios",
                    "event_type": "routing_neighbor_down",
                    "severity": "high",
                    "device_name": "edge-rtr-02",
                    "message": "OSPF neighbor down",
                    "raw_message": "[restricted]",
                    "parser_name": "cisco_ios",
                }],
                "page_size": 50,
                "next_cursor": None if cursor else "expired-cur",
            })

        if path == "/api/v1/alerts":
            if state["events_empty"]:
                return fulfill_json(200, {"schema_version": "1.0", "items": [], "total": 0, "page": 1, "page_size": 50})
            return fulfill_json(200, {
                "schema_version": "1.0",
                "items": [{
                    "schema_version": "1.0",
                    "aggregate_id": "c" * 64,
                    "rule_id": "ospf-flap",
                    "event_family": "routing",
                    "device_name": "core-rtr-01",
                    "interface_name": "GigabitEthernet0/1",
                    "event_types": ["routing_neighbor_down"],
                    "window_start": "2026-12-07T09:50:00Z",
                    "window_end": "2026-12-07T10:00:00Z",
                    "count": 3,
                    "first_seen": "2026-12-07T09:50:00Z",
                    "last_seen": "2026-12-07T10:00:00Z",
                    "severity": "critical",
                    "status": state["alert_status"],
                    "status_changed_at": "2026-12-07T10:00:00Z",
                    "created_at": "2026-12-07T09:50:00Z",
                    "updated_at": "2026-12-07T10:00:00Z",
                }],
                "total": 1,
                "page": 1,
                "page_size": 50,
            })

        if path == f"/api/v1/alerts/{'c' * 64}":
            return fulfill_json(200, {
                "schema_version": "1.0",
                "aggregate_id": "c" * 64,
                "rule_id": "ospf-flap",
                "event_family": "routing",
                "device_name": "core-rtr-01",
                "interface_name": "GigabitEthernet0/1",
                "event_types": ["routing_neighbor_down"],
                "window_start": "2026-12-07T09:50:00Z",
                "window_end": "2026-12-07T10:00:00Z",
                "count": 3,
                "first_seen": "2026-12-07T09:50:00Z",
                "last_seen": "2026-12-07T10:00:00Z",
                "severity": "critical",
                "status": state["alert_status"],
                "status_changed_at": "2026-12-07T10:00:00Z",
                "created_at": "2026-12-07T09:50:00Z",
                "updated_at": "2026-12-07T10:00:00Z",
            })

        if path == f"/api/v1/alerts/{'c' * 64}/evidence":
            return fulfill_json(200, {
                "schema_version": "1.0",
                "alert_id": "c" * 64,
                "event_refs": [{"event_id": "a" * 64, "timestamp": "2026-12-07T10:00:00Z", "event_type": "routing_neighbor_down", "reporter_router_id": "1.1.1.1", "is_current": True, "source_ip": "10.0.0.1"}],
                "history": [{"previous_status": None, "status": "new", "source": "rule", "actor": None, "note": None, "changed_at": "2026-12-07T09:50:00Z"}],
                "ospf": {"adjacency": {"scope": "area0", "protocol": "ospf", "area": "0", "router_ids": ["1.1.1.1", "2.2.2.2"]}, "technical_recovered_at": None, "superseded_at": None, "reporters": []},
            })

        if path == f"/api/v1/alerts/{'c' * 64}/acknowledge":
            state["alert_status"] = "acknowledged"
            return fulfill_json(200, {"aggregate_id": "c" * 64, "status": "acknowledged"})

        if path == f"/api/v1/alerts/{'c' * 64}/status":
            body = json.loads(req.post_data or "{}")
            assert body.get("status") in {"new", "acknowledged", "resolved"}
            state["alert_status"] = body.get("status", "resolved")
            return fulfill_json(200, {"aggregate_id": "c" * 64, "status": state["alert_status"]})

        if path == "/api/v1/topology":
            return fulfill_json(200, {
                "truncated": True,
                "nodes": [
                    {"id": "11111111-1111-4111-8111-111111111111", "name": "core-rtr-01", "device_type": "router", "vendor": "cisco", "status": "active", "active_incident_count": 1},
                    {"id": "syn-peer-1", "name": "peer-rtr-02", "device_type": "router", "vendor": "mikrotik", "status": "active", "active_incident_count": 0},
                ],
                "links": [
                    {"id": "lnk-1", "source": "11111111-1111-4111-8111-111111111111", "target": "syn-peer-1", "kind": "configured", "status": "down"},
                    {"id": "lnk-2", "source": "11111111-1111-4111-8111-111111111111", "target": None, "kind": "unmapped", "status": "unknown"},
                ],
            })

        if path == "/api/v1/topology/nodes/11111111-1111-4111-8111-111111111111":
            node_payload = {"id": "11111111-1111-4111-8111-111111111111", "name": "core-rtr-01", "device_type": "router", "vendor": "cisco", "status": "active", "active_incident_count": 1}
            if role != "viewer":
                node_payload["management_ip"] = "10.0.0.1"
            return fulfill_json(200, node_payload)

        if path == "/api/v1/reports/summary":
            return fulfill_json(200, {"total_events": 42})
        if path == "/api/v1/reports/devices":
            return fulfill_json(200, {"items": [{"device_id": "11111111-1111-4111-8111-111111111111", "name": "core-rtr-01", "device_type": "router", "status": "active", "enabled": True, "event_count": 42}], "total": 1, "page": 1, "page_size": 50})
        if path == "/api/v1/reports/export":
            return route.fulfill(
                status=200,
                headers={
                    "Content-Type": "text/csv",
                    "Content-Disposition": 'attachment; filename="devices_export.csv"',
                    "X-Report-Truncated": "true",
                    "X-Request-ID": "req-csv",
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Expose-Headers": "X-Request-ID, Content-Disposition, X-Report-Truncated",
                },
                body="name,enabled\ncore-rtr-01,true\n",
            )

        if path == "/api/v1/devices" and req.method == "GET":
            return fulfill_json(200, {
                "items": [{
                    "device_id": "11111111-1111-4111-8111-111111111111",
                    "name": "core-rtr-01",
                    "device_type": "router",
                    "vendor": "cisco",
                    "management_ip": "10.0.0.1",
                    "source_addresses": ["10.0.0.1", "10.0.0.2"],
                    "status": "active",
                    "enabled": True,
                }],
                "total": 1,
                "page": 1,
                "page_size": 50,
            })

        if path == "/api/v1/devices" and req.method == "POST":
            body = json.loads(req.post_data or "{}")
            allowed = {"name", "hostname", "management_ip", "source_addresses", "device_type", "vendor", "model", "location", "description", "enabled", "expected_interval_seconds"}
            assert set(body.keys()) <= allowed, f"Extra keys in DeviceCreate: {set(body.keys()) - allowed}"
            assert "name" in body and "device_type" in body
            return fulfill_json(201, {
                "device_id": "22222222-2222-4222-8222-222222222222",
                "name": body["name"],
                "device_type": body["device_type"],
                "vendor": body.get("vendor"),
                "management_ip": body.get("management_ip"),
                "source_addresses": body.get("source_addresses", []),
                "status": "unknown",
                "enabled": body.get("enabled", True),
            })

        if path == "/api/v1/devices/11111111-1111-4111-8111-111111111111" and req.method in ("GET", "PATCH"):
            if req.method == "PATCH":
                body = json.loads(req.post_data or "{}")
                allowed = {"name", "hostname", "management_ip", "source_addresses", "device_type", "vendor", "model", "location", "description", "enabled", "expected_interval_seconds"}
                assert set(body.keys()) <= allowed, f"Extra keys in DevicePatch: {set(body.keys()) - allowed}"
            return fulfill_json(200, {
                "device_id": "11111111-1111-4111-8111-111111111111",
                "name": "core-rtr-01",
                "device_type": "router",
                "vendor": "cisco",
                "management_ip": "10.0.0.1",
                "source_addresses": ["10.0.0.1", "10.0.0.2"],
                "status": "active",
                "enabled": True,
            })

        if path.startswith("/api/v1/devices/11111111-1111-4111-8111-111111111111/"):
            return fulfill_json(200, {"items": [], "total": 0, "page": 1, "page_size": 20})

        if path == "/api/v1/users" and req.method == "GET":
            return fulfill_json(200, [{"username": "admin", "role": "admin", "enabled": True}])

        if path == "/api/v1/users" and req.method == "POST":
            body = json.loads(req.post_data or "{}")
            assert set(body.keys()) == {"username", "role", "password"}, f"Unexpected UserCreate keys: {set(body.keys())}"
            return fulfill_json(201, {"username": body["username"], "role": body["role"], "enabled": True})

        if path == "/api/v1/rules" and req.method == "GET":
            return fulfill_json(200, [{
                "id": "ospf-flap",
                "enabled": True,
                "origin": "built_in",
                "definition": {"enabled": True, "scope": "area0", "max_clock_skew_seconds": 30, "links": []},
            }])

        if path == "/api/v1/rules" and req.method == "POST":
            body = json.loads(req.post_data or "{}")
            assert set(body.keys()) <= {"id", "enabled", "definition"}
            assert "id" in body and "definition" in body
            d_keys = {"name", "description", "priority", "severity", "category", "event_types", "recovery_types", "vendors", "group_by", "threshold", "window_seconds", "dedup_seconds"}
            assert set(body["definition"].keys()) <= d_keys
            assert {"name", "severity", "category", "event_types", "group_by"} <= set(body["definition"].keys())
            return fulfill_json(201, {"id": body["id"], "enabled": body.get("enabled", True), "definition": body["definition"], "revision": 1})

        if path == "/api/v1/rules/ospf-flap/validate":
            return fulfill_json(200, {"valid": True, "reason": None})

        if path == "/api/v1/audit-logs":
            return fulfill_json(200, {
                "items": [{
                    "audit_id": 1,
                    "timestamp": "2026-12-07T10:00:00Z",
                    "actor_id": "admin",
                    "action": "login",
                    "resource_type": "session",
                    "resource_id": "sess-1",
                    "request_id": "req-1",
                    "outcome": "success",
                    "metadata": {},
                }],
                "total": 1,
                "page": 1,
                "page_size": 50,
            })

        if path == "/api/v1/telegram/status" and req.method == "GET":
            sent_24h = sum(1 for d in state["telegram_deliveries"] if d.get("status") in {"sent", "edited"})
            failed_24h = sum(1 for d in state["telegram_deliveries"] if d.get("status") == "failed")
            return fulfill_json(200, {
                **state["telegram_settings"],
                "stats": {
                    "sent_24h": sent_24h,
                    "failed_24h": failed_24h,
                    "active_mutes": len(state["telegram_mutes"]),
                },
            })

        if path == "/api/v1/telegram/settings" and req.method == "PATCH":
            if role == "viewer":
                return fulfill_json(403, {"detail": "Forbidden"})
            body = json.loads(req.post_data or "{}")
            for key in ("enabled", "min_severity", "timezone", "rate_limit", "rate_window_seconds"):
                if key in body:
                    state["telegram_settings"][key] = body[key]
            sent_24h = sum(1 for d in state["telegram_deliveries"] if d.get("status") in {"sent", "edited"})
            failed_24h = sum(1 for d in state["telegram_deliveries"] if d.get("status") == "failed")
            return fulfill_json(200, {
                **state["telegram_settings"],
                "stats": {
                    "sent_24h": sent_24h,
                    "failed_24h": failed_24h,
                    "active_mutes": len(state["telegram_mutes"]),
                },
            })

        if path == "/api/v1/telegram/test" and req.method == "POST":
            if role == "viewer":
                return fulfill_json(403, {"detail": "Forbidden"})
            entry = {
                "id": f"dlv-test-{len(state['telegram_deliveries']) + 1}",
                "direction": "outbound",
                "action": "test",
                "status": "sent",
                "mode": state["telegram_settings"]["mode"],
                "alert_id": None,
                "chat_id_masked": "-100***9876",
                "message_id": 200 + len(state["telegram_deliveries"]),
                "actor": role,
                "error": None,
                "created_at": "2026-12-07T10:05:00Z",
            }
            state["telegram_deliveries"].insert(0, entry)
            state["telegram_settings"]["last_delivery_at"] = entry["created_at"]
            return fulfill_json(200, entry)

        if path.startswith("/api/v1/telegram/alerts/") and path.endswith("/notify") and req.method == "POST":
            if role == "viewer":
                return fulfill_json(403, {"detail": "Forbidden"})
            alert_id = path.split("/")[5]
            entry = {
                "id": f"dlv-notify-{len(state['telegram_deliveries']) + 1}",
                "direction": "outbound",
                "action": "manual_notify",
                "status": "sent",
                "mode": state["telegram_settings"]["mode"],
                "alert_id": alert_id,
                "chat_id_masked": "-100***9876",
                "message_id": 300 + len(state["telegram_deliveries"]),
                "actor": role,
                "error": None,
                "created_at": "2026-12-07T10:06:00Z",
            }
            state["telegram_deliveries"].insert(0, entry)
            return fulfill_json(200, {"alert_id": alert_id, "sent": True, "deliveries": [entry]})

        if path == "/api/v1/telegram/mutes" and req.method == "GET":
            return fulfill_json(200, {"items": list(state["telegram_mutes"])})

        if path == "/api/v1/telegram/mutes" and req.method == "POST":
            if role == "viewer":
                return fulfill_json(403, {"detail": "Forbidden"})
            body = json.loads(req.post_data or "{}")
            mute = {
                "id": f"mute-{len(state['telegram_mutes']) + 1}",
                "rule_key": body["rule_key"],
                "target": body.get("target"),
                "reason": body.get("reason", ""),
                "muted_by": role,
                "duration_minutes": int(body["duration_minutes"]),
                "created_at": "2026-12-07T10:07:00Z",
                "expires_at": "2026-12-07T11:07:00Z",
            }
            state["telegram_mutes"].append(mute)
            return fulfill_json(201, mute)

        if path.startswith("/api/v1/telegram/mutes/") and req.method == "DELETE":
            if role == "viewer":
                return fulfill_json(403, {"detail": "Forbidden"})
            mute_id = path.rsplit("/", 1)[-1]
            before = len(state["telegram_mutes"])
            state["telegram_mutes"] = [m for m in state["telegram_mutes"] if m["id"] != mute_id]
            if len(state["telegram_mutes"]) == before:
                return fulfill_json(404, {"detail": "Mute not found"})
            return fulfill_json(200, {"deleted": True, "id": mute_id})

        if path == "/api/v1/telegram/deliveries" and req.method == "GET":
            return fulfill_json(200, {"items": list(state["telegram_deliveries"]), "total": len(state["telegram_deliveries"])})

        if path == "/api/v1/unauthorized-trigger":
            return fulfill_json(401, {"detail": "Session revoked"})

        return fulfill_json(404, {"detail": "Not mocked"})

    page.route("**/api/v1/**", handle_route)
    return state


def test_api_v1_console_p0_p1_p2_and_rbac_flows():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)

        # 1. Admin flow: Auth errors (429/422) -> Login -> Dashboard KPIs -> Events XSS & unavailable -> Alerts -> Topology -> Reports CSV -> Devices PATCH -> Rules/Users/Audit
        ctx = browser.new_context(viewport={"width": 1440, "height": 900}, accept_downloads=True)
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        state = _install_api_v1_mock(page, role="admin")

        page.goto(f"{BASE_URL}/console", wait_until="networkidle")

        # 429 rate-limit lock
        page.fill("#v1-login-username", "ratelimited")
        page.fill("#v1-login-password", "pw")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-login-submit")).to_be_disabled()
        expect(page.locator("#v1-login-submit")).to_contain_text("Retry in 12s")

        # Reset page & test 422 array validation
        page.goto(f"{BASE_URL}/console", wait_until="networkidle")
        page.fill("#v1-login-username", "bad422")
        page.fill("#v1-login-password", "pw")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-login-err-username")).to_have_text("Invalid user")
        expect(page.locator("#v1-login-error")).to_contain_text("X-Request-ID: req-422")

        # Successful admin login (token kept only in memory)
        page.fill("#v1-login-username", "admin")
        page.fill("#v1-login-password", "pw")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-app-shell")).to_be_visible()
        assert page.evaluate("() => localStorage.length") == 0 or page.evaluate("() => !JSON.stringify(localStorage).includes('token-admin')")
        assert page.evaluate("() => sessionStorage.length") == 0

        # Dashboard KPI invariants
        expect(page.locator("#v1-coverage-start")).to_contain_text("2026-11-01")
        expect(page.locator("#kpi-registered-devices")).to_have_text("12")
        expect(page.locator("#kpi-mean-resolution")).to_have_text("—")
        expect(page.locator("#kpi-link-availability")).to_have_text("N/A")
        expect(page.locator("#v1-by-severity-card")).to_contain_text("high: 0")

        # Events: frozen range pagination + XSS escape + payload_status="unavailable" + include_raw=true
        page.click("#v1-nav-events")
        expect(page.locator("#v1-events-results")).to_contain_text("Page 1 event")
        page.fill("#v1-filter-start", "2026-12-01T00:00:00Z")
        page.fill("#v1-filter-end", "2026-12-07T00:00:00Z")
        page.click("#v1-ev-apply-btn")
        page.click("#v1-events-next")
        catalog_reqs = [r for r in state["requests"] if r["path"] == "/api/v1/events/catalog"]
        assert catalog_reqs[-1]["query"]["start"] == ["2026-12-01T00:00:00Z"]
        assert catalog_reqs[-1]["query"]["page"] == ["2"]

        page.locator(".v1-event-detail-btn").first.click()
        expect(page.locator("#v1-payload-unavailable-notice")).to_be_visible()
        expect(page.locator("#v1-event-message-pre")).to_contain_text("<img src=x onerror=window.__xss=1>")
        expect(page.locator("#v1-event-relations-pre")).to_contain_text("related_event_ids")
        assert page.evaluate("() => window.__xss") is None
        page.click("#v1-event-include-raw-btn")
        expect(page.locator("#v1-event-raw-pre")).to_contain_text("REDACTED RAW PAYLOAD")
        page.click("#v1-drawer-close")

        # Legacy cursor + 400 auto-reset + [restricted]
        page.click("#v1-events-tab-cursor")
        expect(page.locator("#v1-events-results")).to_contain_text("[restricted]")
        page.click("#v1-cursor-next-btn")
        expect(page.locator("#v1-cursor-reset-banner")).to_be_visible()

        # Alerts: acknowledge + status with 'new' option for admin (only new|acknowledged|resolved)
        page.click("#v1-nav-alerts")
        page.locator(".v1-alert-inspect-btn").first.click()
        expect(page.locator("#v1-alert-status-select option[value='new']")).to_have_count(1)
        expect(page.locator("#v1-alert-status-select option[value='investigating']")).to_have_count(0)
        page.click("#v1-alert-ack-btn")
        expect(page.locator("#v1-alert-action-msg")).to_contain_text("acknowledged")
        page.click("#v1-drawer-close")

        # Topology: truncated banner + unmapped node + 4 OSPF states + management_ip visible for admin
        page.click("#v1-nav-topology")
        expect(page.locator("#v1-topology-truncated-banner")).to_be_visible()
        expect(page.locator("#v1-topology-svg")).to_contain_text("Unmapped / Unknown")
        page.locator("#v1-topology-svg g[data-node-id='11111111-1111-4111-8111-111111111111']").click()
        expect(page.locator("#v1-topology-inspector")).to_contain_text("10.0.0.1")

        # Reports: enabled filter sync + CSV export + X-Report-Truncated warning
        page.click("#v1-nav-reports")
        page.click("#v1-report-tab-devices")
        page.select_option("#v1-rep-enabled", "true")
        with page.expect_download() as dl_info:
            page.click("#v1-export-csv-btn")
        dl = dl_info.value
        assert dl.suggested_filename == "devices_export.csv"
        expect(page.locator("#v1-report-export-banner")).to_contain_text("X-Report-Truncated=true")
        export_req = [r for r in state["requests"] if r["path"] == "/api/v1/reports/export"][-1]
        assert export_req["query"].get("enabled") == ["true"]

        # P1 Devices: Create + PATCH sends full source_addresses & DeviceCreate/DevicePatch schema
        page.click("#v1-nav-devices")
        page.fill("#v1-dev-new-name", "edge-rtr-03")
        page.click("#v1-dev-create-btn")
        expect(page.locator("#v1-dev-create-msg")).to_contain_text("Device created")
        page.locator(".v1-device-inspect-btn").first.click()
        page.click("#v1-dev-save-btn")
        patch_req = [r for r in state["requests"] if r["method"] == "PATCH" and "/devices/" in r["path"]][-1]
        assert json.loads(patch_req["body"])["source_addresses"] == ["10.0.0.1", "10.0.0.2"]
        page.click("#v1-drawer-close")

        # P2 Rules: built_in delete disabled + validate + RuleCreate schema
        page.click("#v1-nav-rules")
        expect(page.locator(".v1-rule-delete-btn").first).to_be_disabled()
        page.locator(".v1-rule-validate-btn").first.click()
        expect(page.locator("#v1-rule-test-output")).to_contain_text('"valid": true')
        page.fill("#v1-rule-new-id", "custom-ospf-flap")
        page.fill("#v1-rule-new-name", "Custom OSPF Flap")
        page.click("#v1-rule-create-btn")
        expect(page.locator("#v1-rules-status")).to_contain_text("Rule created")

        # P2 Users (UserCreate schema) & Audit Logs accessible
        page.click("#v1-nav-users")
        expect(page.locator("#v1-users-list")).to_contain_text("admin")
        page.fill("#v1-user-new-name", "ops.tester")
        page.fill("#v1-user-new-pwd", "very-strong-password-2026")
        page.click("#v1-user-create-btn")
        expect(page.locator("#v1-users-status")).to_contain_text("User created")
        page.click("#v1-nav-audit-logs")
        expect(page.locator("#v1-audit-results")).to_contain_text("login")

        assert errors == []
        ctx.close()

        # 2. Analyst vs Viewer RBAC checks
        for role_name, expected_nav in (
            ("analyst", ["Dashboard", "Topology", "Events", "Alerts", "Telegram ChatOps", "Devices", "Reports"]),
            ("viewer", ["Dashboard", "Topology", "Telegram ChatOps", "Reports"]),
        ):
            r_ctx = browser.new_context(viewport={"width": 1280, "height": 800})
            r_page = r_ctx.new_page()
            _install_api_v1_mock(r_page, role=role_name)
            r_page.goto(f"{BASE_URL}/console", wait_until="networkidle")
            r_page.fill("#v1-login-username", role_name)
            r_page.fill("#v1-login-password", "pw")
            r_page.click("#v1-login-submit")
            expect(r_page.locator("#v1-app-shell")).to_be_visible()
            nav_texts = r_page.locator("#v1-nav-list .v1-nav-btn").all_inner_texts()
            assert nav_texts == expected_nav

            if role_name == "viewer":
                r_page.click("#v1-nav-topology")
                r_page.locator("#v1-topology-svg g[data-node-id='11111111-1111-4111-8111-111111111111']").click()
                expect(r_page.locator("#v1-topology-inspector")).to_contain_text("Management IP: —")
                r_page.click("#v1-nav-reports")
                expect(r_page.locator("#v1-report-tab-events")).to_have_count(0)
            r_ctx.close()

        # 3. Mobile 375px layout, empty (0 rows) & degraded (503 / storage/health degraded) verification
        m_ctx = browser.new_context(viewport={"width": 375, "height": 812})
        m_page = m_ctx.new_page()
        m_errors = []
        m_page.on("pageerror", lambda err: m_errors.append(str(err)))
        m_state = _install_api_v1_mock(m_page, role="admin", state={"health_status": "degraded", "events_empty": True})

        m_page.goto(f"{BASE_URL}/console", wait_until="networkidle")
        m_page.fill("#v1-login-username", "admin")
        m_page.fill("#v1-login-password", "pw")
        m_page.click("#v1-login-submit")
        expect(m_page.locator("#v1-health-degraded-banner")).to_be_visible()
        expect(m_page.locator("#v1-dashboard-empty")).to_be_visible()

        for nav_id in ("#v1-nav-dashboard", "#v1-nav-events", "#v1-nav-alerts", "#v1-nav-telegram", "#v1-nav-topology"):
            m_page.click("#v1-mobile-menu-btn")
            m_page.click(nav_id)
            m_page.wait_for_timeout(150)
            overflow = m_page.evaluate("() => document.documentElement.scrollWidth > document.documentElement.clientWidth")
            assert overflow is False, f"Horizontal overflow at 375px on {nav_id}"

        # Trigger 503 degraded dashboard state and verify banner + Retry
        m_state["dashboard_503"] = True
        m_page.click("#v1-mobile-menu-btn")
        m_page.click("#v1-nav-dashboard")
        expect(m_page.locator("#v1-dashboard-error")).to_be_visible()

        assert m_errors == []
        m_ctx.close()
        browser.close()


def test_console_in_place_vi_en_switch_preserves_memory_session():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        state = _install_api_v1_mock(page, role="admin")

        page.goto(f"{BASE_URL}/console", wait_until="networkidle")
        page.fill("#v1-login-username", "admin")
        page.fill("#v1-login-password", "pw")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-app-shell")).to_be_visible()
        expect(page.locator("#kpi-registered-devices")).to_have_text("12")

        load_events = []
        page.on("load", lambda: load_events.append(page.url))
        initial_url = page.url

        page.click("#v1-lang-toggle")
        assert load_events == []
        assert page.url == initial_url
        assert page.evaluate("() => document.documentElement.lang") == "vi"
        expect(page.locator("#v1-lang-toggle")).to_have_text("EN")
        expect(page.locator("#v1-lang-toggle")).to_have_attribute("aria-label", "Switch to English")
        expect(page.locator("#v1-nav-dashboard")).to_have_text("Bảng điều khiển")
        expect(page.locator("#v1-nav-alerts")).to_have_text("Cảnh báo")
        expect(page.locator("#v1-logout-btn")).to_have_text("Đăng xuất")
        expect(page.locator("#v1-user-badge")).to_contain_text("Quản trị viên")
        expect(page.locator(".v1-page-title")).to_have_text("Bảng điều khiển Giám sát Mạng")

        # Session preserved: navigating to Alerts still sends Bearer token without re-login
        page.click("#v1-nav-alerts")
        expect(page.locator(".v1-page-title")).to_have_text("Cảnh báo & Sự cố")
        alert_reqs = [r for r in state["requests"] if r["path"] == "/api/v1/alerts"]
        assert alert_reqs and alert_reqs[-1]["auth"] == "Bearer token-admin"
        page.locator(".v1-alert-inspect-btn").first.click()
        expect(page.locator("#v1-alert-status-select option[value='acknowledged']")).to_have_text("Đã tiếp nhận")
        expect(page.locator("#v1-alert-status-select option[value='resolved']")).to_have_text("Đã xử lý")
        page.click("#v1-drawer-close")

        # Web Storage invariant: only theme/lang keys allowed, zero token/jwt/bearer
        storage_check = page.evaluate("""() => {
            const lsKeys = Object.keys(localStorage);
            const ssKeys = Object.keys(sessionStorage);
            const allText = JSON.stringify(localStorage) + JSON.stringify(sessionStorage);
            return {
                lsKeys,
                ssKeys,
                hasSecret: /token|jwt|bearer|access_token/i.test(allText),
            };
        }""")
        assert storage_check["ssKeys"] == []
        assert set(storage_check["lsKeys"]) <= {"nem-theme", "nem-lang"}
        assert storage_check["hasSecret"] is False

        # Toggle back to EN in-place
        page.click("#v1-lang-toggle")
        assert load_events == []
        assert page.evaluate("() => document.documentElement.lang") == "en"
        expect(page.locator("#v1-lang-toggle")).to_have_text("VI")
        page.click("#v1-nav-events")
        ev_reqs = [r for r in state["requests"] if r["path"] == "/api/v1/events/catalog"]
        assert ev_reqs and ev_reqs[-1]["auth"] == "Bearer token-admin"
        expect(page.locator(".v1-page-title")).to_have_text("Network Events")

        assert errors == []
        ctx.close()
        browser.close()


def test_console_api_errors_translate_to_vi():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1280, "height": 800})
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        state = _install_api_v1_mock(page, role="admin")

        page.goto(f"{BASE_URL}/console", wait_until="networkidle")
        page.fill("#v1-login-username", "admin")
        page.fill("#v1-login-password", "pw")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-app-shell")).to_be_visible()

        page.click("#v1-lang-toggle")
        assert page.evaluate("() => document.documentElement.lang") == "vi"

        # 403 Forbidden: keeps session, shows Vietnamese console.error.403
        state["force_error"]["/api/v1/reports/summary"] = 403
        page.click("#v1-nav-reports")
        expect(page.locator("#v1-global-banner")).to_be_visible()
        expect(page.locator("#v1-global-banner-text")).to_contain_text("không có quyền")
        expect(page.locator("#v1-app-shell")).to_be_visible()

        # Network error: shows Vietnamese console.error.network
        state["force_error"]["/api/v1/devices"] = "network"
        page.click("#v1-nav-devices")
        expect(page.locator("#v1-global-banner")).to_be_visible()
        expect(page.locator("#v1-global-banner-text")).to_contain_text("Kết nối mạng thất bại")

        # 503 with English JSON detail ("Loki backend unreachable"): must translate via console.error.503 in vi
        state["dashboard_503"] = True
        page.click("#v1-nav-dashboard")
        expect(page.locator("#v1-dashboard-error")).to_be_visible()
        expect(page.locator("#v1-dashboard-error")).to_contain_text("Dịch vụ phụ thuộc (Loki, PostgreSQL hoặc Grafana) tạm thời không khả dụng.")
        expect(page.locator("#v1-dashboard-error")).not_to_contain_text("Loki backend unreachable")
        state["dashboard_503"] = False

        # 400 with English JSON detail ("Expired cursor"): must translate via console.error.400 in vi
        page.click("#v1-nav-events")
        page.click("#v1-events-tab-cursor")
        page.click("#v1-cursor-next-btn")
        expect(page.locator("#v1-cursor-reset-banner")).to_be_visible()
        expect(page.locator("#v1-cursor-reset-banner")).to_contain_text("Con trỏ hoặc tham số yêu cầu không hợp lệ")
        expect(page.locator("#v1-cursor-reset-banner")).not_to_contain_text("Expired cursor")

        # 401 Unauthorized: clears session, returns to sign-in card with Vietnamese console.error.401
        state["force_error"]["/api/v1/audit-logs"] = 401
        page.click("#v1-nav-audit-logs")
        expect(page.locator("#v1-signin-view")).to_be_visible()
        expect(page.locator("#v1-login-notice")).to_be_visible()
        expect(page.locator("#v1-login-notice")).to_contain_text("Phiên đăng nhập đã hết hạn hoặc bị thu hồi")
        expect(page.locator("#v1-login-submit")).to_have_text("Đăng nhập")

        assert errors == []
        ctx.close()
        browser.close()


def test_console_login_401_and_en_raw_detail_precedence():
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1280, "height": 800})
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        state = _install_api_v1_mock(page, role="admin")

        page.goto(f"{BASE_URL}/console", wait_until="networkidle")

        # Failed login 401 in EN must show credential error, not session expired
        page.fill("#v1-login-username", "admin")
        page.fill("#v1-login-password", "wrong")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-login-error")).to_be_visible()
        expect(page.locator("#v1-login-error")).to_contain_text("Invalid username or password")
        expect(page.locator("#v1-login-error")).not_to_contain_text("Session expired")

        # Sign in cleanly, switch to VI, sign out -> failed login 401 in VI must localize
        page.fill("#v1-login-username", "admin")
        page.fill("#v1-login-password", "pw")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-app-shell")).to_be_visible()
        page.click("#v1-lang-toggle")
        assert page.evaluate("() => document.documentElement.lang") == "vi"
        page.click("#v1-logout-btn")
        expect(page.locator("#v1-signin-view")).to_be_visible()

        page.fill("#v1-login-username", "admin")
        page.fill("#v1-login-password", "wrong")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-login-error")).to_be_visible()
        expect(page.locator("#v1-login-error")).to_contain_text("Tên đăng nhập hoặc mật khẩu không đúng")
        expect(page.locator("#v1-login-error")).not_to_contain_text("Phiên đăng nhập đã hết hạn")

        # Sign in again (still VI): custom 403 rawDetail renders console.error.403
        page.fill("#v1-login-username", "admin")
        page.fill("#v1-login-password", "pw")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-app-shell")).to_be_visible()

        state["force_error"]["/api/v1/reports/summary"] = {
            "status": 403,
            "detail": "Custom forbidden reason",
        }
        page.click("#v1-nav-reports")
        expect(page.locator("#v1-global-banner")).to_be_visible()
        expect(page.locator("#v1-global-banner-text")).to_contain_text("Tài khoản của bạn không có quyền thực hiện thao tác này.")
        expect(page.locator("#v1-global-banner-text")).not_to_contain_text("Custom forbidden reason")

        # Switch to EN: custom 403 rawDetail is preserved
        page.click("#v1-lang-toggle")
        assert page.evaluate("() => document.documentElement.lang") == "en"
        page.click("#v1-nav-reports")
        expect(page.locator("#v1-global-banner")).to_be_visible()
        expect(page.locator("#v1-global-banner-text")).to_contain_text("Custom forbidden reason")

        assert errors == []
        ctx.close()
        browser.close()


def test_console_telegram_chatops_rbac_deeplink_and_vi_en():
    alert_id = "c" * 64
    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)

        # 1. Analyst: ?alert=<id> deep-link -> Drawer Send to Telegram -> Telegram ChatOps CRUD -> VI/EN in-place switch -> 390px layout
        ctx = browser.new_context(viewport={"width": 1440, "height": 900})
        page = ctx.new_page()
        errors = []
        page.on("pageerror", lambda err: errors.append(str(err)))
        state = _install_api_v1_mock(page, role="analyst")

        page.goto(f"{BASE_URL}/console?alert={alert_id}", wait_until="networkidle")
        page.fill("#v1-login-username", "analyst")
        page.fill("#v1-login-password", "pw")
        page.click("#v1-login-submit")
        expect(page.locator("#v1-app-shell")).to_be_visible()

        # Deep-link opens drawer once and clears ?alert= from URL
        expect(page.locator("#v1-drawer-backdrop")).to_be_visible()
        expect(page.locator("#v1-alert-notify-telegram-btn")).to_be_visible()
        assert "alert=" not in page.url

        page.click("#v1-alert-notify-telegram-btn")
        expect(page.locator("#v1-alert-telegram-msg")).to_contain_text("Telegram")
        notify_reqs = [r for r in state["requests"] if r["path"] == f"/api/v1/telegram/alerts/{alert_id}/notify"]
        assert len(notify_reqs) == 1
        assert notify_reqs[0]["auth"] == "Bearer token-analyst"
        page.click("#v1-drawer-close")

        # Navigate to Telegram ChatOps; drawer must stay closed
        page.click("#v1-nav-telegram")
        expect(page.locator("#v1-drawer-backdrop")).to_be_hidden()
        expect(page.locator("#v1-tg-kpi-mode")).to_have_text("Simulated")
        expect(page.locator("#v1-tg-readonly-notice")).to_have_count(0)
        assert page.locator("input[name='bot_token'], input[name='webhook_secret']").count() == 0

        # Update settings
        page.select_option("#v1-tg-min-severity", "critical")
        page.click("#v1-tg-save-btn")
        expect(page.locator("#v1-tg-action-status")).to_contain_text("updated")
        patch_reqs = [r for r in state["requests"] if r["path"] == "/api/v1/telegram/settings" and r["method"] == "PATCH"]
        assert len(patch_reqs) == 1
        assert json.loads(patch_reqs[0]["body"])["min_severity"] == "critical"

        # Send test message
        page.fill("#v1-tg-test-message", "Console E2E check")
        page.click("#v1-tg-send-test-btn")
        expect(page.locator("#v1-tg-action-status")).to_contain_text("sent")
        expect(page.locator("#v1-tg-deliveries-table")).to_contain_text("Test message")

        # Add & delete mute
        page.fill("#v1-tg-mute-rule", "100305")
        page.fill("#v1-tg-mute-duration", "45")
        page.fill("#v1-tg-mute-target", "core-rtr-01")
        page.fill("#v1-tg-mute-reason", "Planned maintenance")
        page.click("#v1-tg-add-mute-btn")
        expect(page.locator("#v1-tg-mutes-table")).to_contain_text("100305")
        expect(page.locator("#v1-tg-mutes-table")).to_contain_text("GMT+7")
        page.locator(".v1-tg-unmute-btn").first.click()
        expect(page.locator("#v1-tg-mutes-table")).to_contain_text("No active rule mutes.")

        # Switch VI/EN in-place without clearing RAM JWT
        load_events = []
        page.on("load", lambda: load_events.append(page.url))
        page.click("#v1-lang-toggle")
        assert load_events == []
        expect(page.locator(".v1-page-title")).to_have_text("Telegram ChatOps")
        expect(page.locator("#v1-tg-save-btn")).to_have_text("Lưu cấu hình")
        expect(page.locator("#v1-tg-send-test-btn")).to_have_text("Gửi tin nhắn thử")
        expect(page.locator("#v1-tg-mutes-table")).to_contain_text("Không có quy tắc nào đang bị tắt tiếng.")
        assert page.locator("#v1-nav-list .v1-nav-btn").all_inner_texts() == [
            "Bảng điều khiển",
            "Sơ đồ mạng",
            "Sự kiện",
            "Cảnh báo",
            "Telegram ChatOps",
            "Thiết bị",
            "Báo cáo",
        ]
        storage_check = page.evaluate("""() => ({
            lsKeys: Object.keys(localStorage),
            ssKeys: Object.keys(sessionStorage),
            hasSecret: /token|jwt|bearer|access_token/i.test(JSON.stringify(localStorage) + JSON.stringify(sessionStorage)),
        })""")
        assert storage_check["ssKeys"] == []
        assert set(storage_check["lsKeys"]) <= {"nem-theme", "nem-lang"}
        assert storage_check["hasSecret"] is False

        # Mobile 390px zero horizontal overflow on Telegram view
        page.set_viewport_size({"width": 390, "height": 844})
        page.wait_for_timeout(150)
        assert page.evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")

        assert errors == []
        ctx.close()

        # 2. Viewer: read-only Telegram UI & hidden drawer Send to Telegram
        v_ctx = browser.new_context(viewport={"width": 1280, "height": 800})
        v_page = v_ctx.new_page()
        v_errors = []
        v_page.on("pageerror", lambda err: v_errors.append(str(err)))
        _install_api_v1_mock(v_page, role="viewer", state={
            "telegram_mutes": [{
                "id": "mute-v1",
                "rule_key": "100305",
                "target": None,
                "reason": "Hold",
                "muted_by": "analyst",
                "duration_minutes": 30,
                "created_at": "2026-12-07T10:00:00Z",
                "expires_at": "2026-12-07T10:30:00Z",
            }],
        })

        v_page.goto(f"{BASE_URL}/console", wait_until="networkidle")
        v_page.fill("#v1-login-username", "viewer")
        v_page.fill("#v1-login-password", "pw")
        v_page.click("#v1-login-submit")
        expect(v_page.locator("#v1-app-shell")).to_be_visible()

        v_page.click("#v1-nav-telegram")
        expect(v_page.locator("#v1-tg-readonly-notice")).to_be_visible()
        expect(v_page.locator("#v1-tg-save-btn")).to_be_disabled()
        expect(v_page.locator("#v1-tg-send-test-btn")).to_be_disabled()
        expect(v_page.locator("#v1-tg-add-mute-btn")).to_be_disabled()
        expect(v_page.locator(".v1-tg-unmute-btn").first).to_be_disabled()

        # Opening an alert from delivery history must NOT expose Send to Telegram to viewer
        v_page.locator(".v1-tg-open-alert-btn").first.click()
        expect(v_page.locator("#v1-drawer-backdrop")).to_be_visible()
        expect(v_page.locator("#v1-alert-notify-telegram-btn")).to_have_count(0)
        expect(v_page.locator("#v1-alert-ack-btn")).to_have_count(0)

        # Viewer nav in VI
        v_page.click("#v1-drawer-close")
        v_page.click("#v1-lang-toggle")
        assert v_page.locator("#v1-nav-list .v1-nav-btn").all_inner_texts() == [
            "Bảng điều khiển",
            "Sơ đồ mạng",
            "Telegram ChatOps",
            "Báo cáo",
        ]

        assert v_errors == []
        v_ctx.close()
        browser.close()
