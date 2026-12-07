"""Contract, RBAC, XSS, Error Handling, and Mobile 375px E2E Tests for /console (/api/v1)."""

from __future__ import annotations

import json
import os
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
                "loki": "degraded" if state["health_status"] == "degraded" else "ok",
                "postgres": "ok",
            })

        if path == "/api/v1/dashboard/summary":
            if state["dashboard_503"]:
                return fulfill_json(503, {"detail": "Loki backend unreachable"})
            payload = {
                "coverage_start": "2026-11-01T00:00:00Z",
                "window_start": "2026-12-06T00:00:00Z",
                "window_end": "2026-12-07T00:00:00Z",
                "total_events": 0 if state["events_empty"] else 42,
                "total_alerts": 0 if state["events_empty"] else 3,
                "registered_devices": 12,
                "device_status": {"active": 9, "stale": 2, "unknown": 1, "disabled": 0},
                "by_severity": {"critical": 4} if not state["events_empty"] else {},
                "by_category": {"routing": 10} if not state["events_empty"] else {},
                "mean_resolution_seconds": None,
                "link_availability": None,
            }
            if role != "viewer":
                payload["significant_events"] = [] if state["events_empty"] else [
                    {"timestamp": "2026-12-07T10:00:00Z", "device_name": "core-rtr-01", "severity": "critical", "message": "BGP flap"}
                ]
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
                    "timestamp": "2026-12-07T10:00:00Z",
                    "device_name": "core-rtr-01",
                    "severity": "critical",
                    "category": "routing",
                    "message": f"Page {page_num} event <img src=x onerror=window.__xss=1>",
                }],
                "total": 100,
                "page": page_num,
                "page_size": 50,
            })

        if path == f"/api/v1/events/{'a' * 64}":
            include_raw = (qs.get("include_raw") or ["false"])[0] == "true"
            return fulfill_json(200, {
                "event_id": "a" * 64,
                "timestamp": "2026-12-07T10:00:00Z",
                "device_name": "core-rtr-01",
                "severity": "critical",
                "category": "routing",
                "payload_status": "unavailable",
                "message": "<img src=x onerror=window.__xss=1>",
                "raw_message": "REDACTED RAW PAYLOAD" if include_raw else None,
            })

        if path == f"/api/v1/events/{'a' * 64}/related":
            return fulfill_json(200, {"items": []})

        if path == "/api/v1/events":
            cursor = (qs.get("cursor") or [None])[0]
            if cursor == "expired-cur" and not state["cursor_expired"]:
                state["cursor_expired"] = True
                return fulfill_json(400, {"detail": "Expired cursor"})
            return fulfill_json(200, {
                "items": [{
                    "event_id": "b" * 64,
                    "timestamp": "2026-12-07T09:00:00Z",
                    "device_name": "edge-rtr-02",
                    "severity": "high",
                    "message": "OSPF neighbor down",
                    "raw_message": "[restricted]",
                }],
                "next_cursor": None if cursor else "expired-cur",
            })

        if path == "/api/v1/alerts":
            if state["events_empty"]:
                return fulfill_json(200, {"items": [], "total": 0, "page": 1, "page_size": 50})
            return fulfill_json(200, {
                "items": [{
                    "alert_id": "c" * 64,
                    "rule_id": "ospf-flap",
                    "severity": "critical",
                    "status": state["alert_status"],
                    "device_name": "core-rtr-01",
                    "last_seen": "2026-12-07T10:00:00Z",
                }],
                "total": 1,
                "page": 1,
                "page_size": 50,
            })

        if path == f"/api/v1/alerts/{'c' * 64}":
            return fulfill_json(200, {
                "alert_id": "c" * 64,
                "rule_id": "ospf-flap",
                "severity": "critical",
                "status": state["alert_status"],
                "device_name": "core-rtr-01",
                "interface_name": "GigabitEthernet0/1",
                "first_seen": "2026-12-07T09:50:00Z",
                "last_seen": "2026-12-07T10:00:00Z",
            })

        if path == f"/api/v1/alerts/{'c' * 64}/evidence":
            return fulfill_json(200, {"event_refs": [{"event_id": "a" * 64}], "history": [{"status": "new"}], "ospf": {"state": "down"}})

        if path == f"/api/v1/alerts/{'c' * 64}/acknowledge":
            state["alert_status"] = "acknowledged"
            return fulfill_json(200, {"alert_id": "c" * 64, "status": "acknowledged"})

        if path == f"/api/v1/alerts/{'c' * 64}/status":
            body = json.loads(req.post_data or "{}")
            state["alert_status"] = body.get("status", "resolved")
            return fulfill_json(200, {"alert_id": "c" * 64, "status": state["alert_status"]})

        if path == "/api/v1/topology":
            return fulfill_json(200, {
                "truncated": True,
                "nodes": [
                    {"device_id": "11111111-1111-4111-8111-111111111111", "label": "core-rtr-01", "ospf_state": "up"},
                    {"device_id": "syn-peer-1", "label": "peer-rtr-02", "ospf_state": "transitioning"},
                ],
                "links": [
                    {"source": "11111111-1111-4111-8111-111111111111", "target": "syn-peer-1", "ospf_state": "down"},
                    {"source": "11111111-1111-4111-8111-111111111111", "target": None, "kind": "unmapped", "ospf_state": "unknown"},
                ],
            })

        if path == "/api/v1/topology/nodes/11111111-1111-4111-8111-111111111111":
            node_payload = {"device_id": "11111111-1111-4111-8111-111111111111", "label": "core-rtr-01", "ospf_state": "up"}
            if role != "viewer":
                node_payload["management_ip"] = "10.0.0.1"
            return fulfill_json(200, node_payload)

        if path == "/api/v1/reports/summary":
            return fulfill_json(200, {"total_events": 42})
        if path == "/api/v1/reports/devices":
            return fulfill_json(200, {"items": [{"device_name": "core-rtr-01", "enabled": True}], "total": 1, "page": 1, "page_size": 50})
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
                body="device_name,enabled\ncore-rtr-01,true\n",
            )

        if path == "/api/v1/devices" and req.method == "GET":
            return fulfill_json(200, {
                "items": [{
                    "device_id": "11111111-1111-4111-8111-111111111111",
                    "device_name": "core-rtr-01",
                    "vendor": "cisco",
                    "management_ip": "10.0.0.1",
                    "source_addresses": ["10.0.0.1", "10.0.0.2"],
                    "enabled": True,
                }],
                "total": 1,
                "page": 1,
                "page_size": 50,
            })

        if path == "/api/v1/devices/11111111-1111-4111-8111-111111111111" and req.method in ("GET", "PATCH"):
            return fulfill_json(200, {
                "device_id": "11111111-1111-4111-8111-111111111111",
                "device_name": "core-rtr-01",
                "vendor": "cisco",
                "management_ip": "10.0.0.1",
                "source_addresses": ["10.0.0.1", "10.0.0.2"],
                "enabled": True,
            })

        if path.startswith("/api/v1/devices/11111111-1111-4111-8111-111111111111/"):
            return fulfill_json(200, {"items": [], "total": 0})

        if path == "/api/v1/users":
            return fulfill_json(200, [{"username": "admin", "role": "admin", "enabled": True}])

        if path == "/api/v1/rules":
            return fulfill_json(200, [{"rule_id": "ospf-flap", "severity": "critical", "built_in": True, "enabled": True}])

        if path == "/api/v1/rules/ospf-flap/validate":
            return fulfill_json(200, {"valid": True})

        if path == "/api/v1/audit-logs":
            return fulfill_json(200, {"items": [{"timestamp": "2026-12-07T10:00:00Z", "actor": "admin", "action": "login", "outcome": "success"}], "total": 1})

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
        assert page.evaluate("() => window.__xss") is None
        page.click("#v1-event-include-raw-btn")
        expect(page.locator("#v1-event-raw-pre")).to_contain_text("REDACTED RAW PAYLOAD")
        page.click("#v1-drawer-close")

        # Legacy cursor + 400 auto-reset + [restricted]
        page.click("#v1-events-tab-cursor")
        expect(page.locator("#v1-events-results")).to_contain_text("[restricted]")
        page.click("#v1-cursor-next-btn")
        expect(page.locator("#v1-cursor-reset-banner")).to_be_visible()

        # Alerts: acknowledge + status with 'new' option for admin
        page.click("#v1-nav-alerts")
        page.locator(".v1-alert-inspect-btn").first.click()
        expect(page.locator("#v1-alert-status-select option[value='new']")).to_have_count(1)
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

        # P1 Devices: PATCH sends full source_addresses
        page.click("#v1-nav-devices")
        page.locator(".v1-device-inspect-btn").first.click()
        page.click("#v1-dev-save-btn")
        patch_req = [r for r in state["requests"] if r["method"] == "PATCH" and "/devices/" in r["path"]][-1]
        assert json.loads(patch_req["body"])["source_addresses"] == ["10.0.0.1", "10.0.0.2"]
        page.click("#v1-drawer-close")

        # P2 Rules: built_in delete disabled + validate works
        page.click("#v1-nav-rules")
        expect(page.locator(".v1-rule-delete-btn").first).to_be_disabled()
        page.locator(".v1-rule-validate-btn").first.click()
        expect(page.locator("#v1-rule-test-output")).to_contain_text('"valid": true')

        # P2 Users & Audit Logs accessible
        page.click("#v1-nav-users")
        expect(page.locator("#v1-users-list")).to_contain_text("admin")
        page.click("#v1-nav-audit-logs")
        expect(page.locator("#v1-audit-results")).to_contain_text("login")

        assert errors == []
        ctx.close()

        # 2. Analyst vs Viewer RBAC checks
        for role_name, expected_nav in (
            ("analyst", ["Dashboard", "Topology", "Events", "Alerts", "Devices", "Reports"]),
            ("viewer", ["Dashboard", "Topology", "Reports"]),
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

        for nav_id in ("#v1-nav-dashboard", "#v1-nav-events", "#v1-nav-alerts", "#v1-nav-topology"):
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
