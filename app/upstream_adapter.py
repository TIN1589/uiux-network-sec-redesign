"""Stdlib-only live adapter bridging NetworkSec /api/v1 operational state into redesign HTMX views."""

from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

logger = logging.getLogger("nem.upstream")

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_TOKEN_REDACT_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._-]+", re.IGNORECASE)

_STATE_FROM_UPSTREAM = {
    "new": "New",
    "acknowledged": "Acknowledged",
    "investigating": "Investigating",
    "resolved": "Resolved",
    "suppressed": "Resolved",
}

_STATE_TO_UPSTREAM = {
    "New": "new",
    "Acknowledged": "acknowledged",
    "Investigating": "resolved",
    "Resolved": "resolved",
}


def _ho_chi_minh_tz() -> Any:
    try:
        return ZoneInfo("Asia/Ho_Chi_Minh")
    except ZoneInfoNotFoundError:
        return timezone(timedelta(hours=7), name="Asia/Ho_Chi_Minh")


def _parse_utc(value: str | None) -> datetime:
    if not value:
        return datetime.now(UTC)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt.astimezone(UTC) if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return datetime.now(UTC)


def _format_gmt7(dt_utc: datetime) -> tuple[str, str, str]:
    local_dt = dt_utc.astimezone(_ho_chi_minh_tz())
    return (
        local_dt.strftime("%d %b %Y"),
        f"{local_dt.strftime('%H:%M:%S')} GMT+7",
        local_dt.strftime("%d %b %Y, %H:%M GMT+7"),
    )


def _relative_age(now_utc: datetime, dt_utc: datetime) -> tuple[int, str]:
    delta_sec = max(0, int((now_utc - dt_utc).total_seconds()))
    mins = delta_sec // 60
    if delta_sec < 60:
        return 0, "just now"
    if mins < 60:
        return mins, f"{mins} min ago"
    hours = mins // 60
    if hours < 24:
        return mins, f"{hours} h ago"
    return mins, f"{hours // 24} d ago"


def _infer_device_role(name: str, explicit_type: str | None = None) -> tuple[str, str]:
    if explicit_type:
        norm = explicit_type.strip().lower()
        mapping = {
            "router": ("Router", "fa-route"),
            "firewall": ("Firewall", "fa-shield-halved"),
            "switch": ("Switch", "fa-network-wired"),
            "server": ("Server", "fa-server"),
        }
        if norm in mapping:
            return mapping[norm]
    low = name.lower()
    if any(tok in low for tok in ("fw", "pfsense", "forti", "firewall")):
        return "Firewall", "fa-shield-halved"
    if any(tok in low for tok in ("sw", "switch", "iosvl2")):
        return "Switch", "fa-network-wired"
    if any(tok in low for tok in ("srv", "server", "dns", "web")):
        return "Server", "fa-server"
    if any(tok in low for tok in ("r1", "r2", "rtr", "router", "chr")):
        return "Router", "fa-route"
    return "Gateway", "fa-network-wired"


def _map_threat_and_copy(item: dict[str, Any]) -> tuple[str, str, dict[str, Any] | None, str]:
    rule_id = str(item.get("rule_id") or "")
    family = str(item.get("event_family") or "network_event")
    etypes = [str(t) for t in (item.get("event_types") or ())]
    asset = str(item.get("device_name") or "R1")
    iface = str(item.get("interface_name") or "eth0")

    if "ospf" in rule_id.lower() or "ospf" in family.lower() or any(
        t in {"routing_neighbor_down", "routing_neighbor_state_change"} for t in etypes
    ):
        threat = {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0040", "name": "Impact"},
            "technique": {"id": "T1498", "name": "Network DoS / Flapping"},
        }
        return (
            f"OSPFv2 Neighbor Adjacency Down ({asset})",
            "T1498 · Network DoS / Flapping",
            threat,
            f"1. Verify OSPF Area 0 neighbor state and hello/dead timers on {asset} ({iface}).\n"
            "2. Check transit link interface counters and optical/Ethernet carrier status.\n"
            "3. Confirm dual-end recovery to Full adjacency before closing incident.",
        )
    if "acl_deny" in etypes or "firewall" in family.lower():
        threat = {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0007", "name": "Discovery"},
            "technique": {"id": "T1046", "name": "Network Service Scanning"},
        }
        return (
            f"Unauthorized Scan / Firewall Block on {asset}",
            "T1046 · Network Service Scanning",
            threat,
            f"1. Inspect blocked source IP flow hits on {asset} interface {iface}.\n"
            "2. Verify perimeter ACL rules and block persistent scanning sources.\n"
            "3. Correlate scan ports against exposed DMZ/VLAN services.",
        )
    if "login_failure" in etypes or "auth" in family.lower():
        threat = {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0001", "name": "Initial Access"},
            "technique": {"id": "T1078", "name": "Valid Accounts"},
        }
        return (
            f"Authentication Brute-Force Attempt on {asset}",
            "T1078 · Valid Accounts",
            threat,
            f"1. Confirm management plane ACL / SSH allowlist on {asset}.\n"
            "2. Audit source IP login attempts and block offending host if unauthorized.\n"
            "3. Verify privileged credentials and Passkey/MFA enforcement.",
        )
    if "link_down" in etypes or "link_state" in family.lower():
        threat = {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0040", "name": "Impact"},
            "technique": {"id": "T1498", "name": "Network DoS / Flapping"},
        }
        return (
            f"Interface Link Down on {asset} ({iface})",
            "T1498 · Network DoS / Flapping",
            threat,
            f"1. Check physical/virtual link status on {asset} {iface}.\n"
            "2. Inspect spanning-tree or routing convergence impact across downstream VLANs.",
        )
    if "configuration_change" in etypes:
        threat = {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0002", "name": "Execution"},
            "technique": {"id": "T1059.008", "name": "Network Device CLI / IOS"},
        }
        return (
            f"Device Configuration Change on {asset}",
            "T1059.008 · Network Device CLI / IOS",
            threat,
            f"1. Compare running configuration diff on {asset} against approved change ticket.\n"
            "2. Confirm operator identity in TACACS+/syslog audit log.",
        )
    return (
        f"{family.replace('_', ' ').title()} ({asset})",
        "Non-ATT&CK · Network Telemetry",
        None,
        f"1. Review correlated telemetry events for {asset} ({iface}).\n"
        "2. Confirm service health and close incident with an audit disposition.",
    )


class UpstreamAdapter:
    """Thread-safe HTTP adapter with TTL cache and fail-safe fallback to local fixtures."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._cached_url = ""
        self._cached_at = 0.0
        self._cached_alerts: list[dict[str, Any]] = []
        self._cached_devices: list[dict[str, Any]] = []
        self._session_token: str = ""
        self._local_overlays: dict[str, dict[str, Any]] = {}

    def base_url(self) -> str:
        return os.getenv("UPSTREAM_API_URL", "").strip().rstrip("/")

    def is_enabled(self) -> bool:
        return bool(self.base_url())

    def invalidate_cache(self) -> None:
        with self._lock:
            self._cached_at = 0.0

    def _timeout(self) -> float:
        try:
            return max(0.3, float(os.getenv("UPSTREAM_TIMEOUT_SECONDS", "2.5")))
        except ValueError:
            return 2.5

    def _cache_ttl(self) -> float:
        try:
            return max(0.0, float(os.getenv("UPSTREAM_CACHE_TTL_SECONDS", "2.0")))
        except ValueError:
            return 2.0

    def _redact(self, message: str) -> str:
        return _TOKEN_REDACT_RE.sub(r"\1[REDACTED]", message)

    def _obtain_token(self, base: str, *, force_refresh: bool = False) -> str:
        static_tok = os.getenv("UPSTREAM_API_TOKEN", "").strip()
        if static_tok:
            return static_tok
        with self._lock:
            if self._session_token and not force_refresh:
                return self._session_token
        username = os.getenv("UPSTREAM_API_USERNAME", "").strip()
        password = os.getenv("UPSTREAM_API_PASSWORD", "")
        if not (username and password):
            return ""
        body = json.dumps({"username": username, "password": password}).encode("utf-8")
        req = urllib.request.Request(
            f"{base}/auth/login",
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=self._timeout()) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                tok = str(data.get("access_token") or "")
                with self._lock:
                    self._session_token = tok
                return tok
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.warning("Upstream auth login failed: %s", self._redact(str(exc)))
            return ""

    def _request_json(
        self,
        path: str,
        *,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
        timeout: float | None = None,
    ) -> Any:
        base = self.base_url()
        if not base:
            raise RuntimeError("UPSTREAM_API_URL is not configured")
        req_timeout = self._timeout() if timeout is None else timeout
        token = self._obtain_token(base)
        for attempt in range(2):
            headers = {"Accept": "application/json"}
            if token:
                headers["Authorization"] = f"Bearer {token}"
            data: bytes | None = None
            if payload is not None:
                headers["Content-Type"] = "application/json"
                data = json.dumps(payload).encode("utf-8")
            req = urllib.request.Request(f"{base}{path}", data=data, method=method, headers=headers)
            try:
                with urllib.request.urlopen(req, timeout=req_timeout) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and attempt == 0 and not os.getenv("UPSTREAM_API_TOKEN", "").strip():
                    token = self._obtain_token(base, force_refresh=True)
                    if token:
                        continue
                raise

    def _lab_seed_devices(self) -> list[tuple[str, str]]:
        raw = os.getenv("UPSTREAM_LAB_DEVICES", "R1:Router,R2:Router,FW1-pfSense:Firewall,SW1:Switch")
        items: list[tuple[str, str]] = []
        for entry in raw.split(","):
            part = entry.strip()
            if not part:
                continue
            if ":" in part:
                name, role = part.split(":", 1)
                items.append((name.strip(), role.strip()))
            else:
                items.append((part, ""))
        return items

    def _map_alerts_and_devices(
        self,
        raw_alerts: list[dict[str, Any]],
        raw_events: list[dict[str, Any]],
        raw_devices: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        now_utc = datetime.now(UTC)
        event_by_device: dict[str, dict[str, Any]] = {}
        for ev in raw_events:
            dname = str(ev.get("device_name") or "").strip()
            if dname and dname not in event_by_device:
                event_by_device[dname] = ev

        with self._lock:
            overlays = {k: dict(v) for k, v in self._local_overlays.items()}

        alerts_out: list[dict[str, Any]] = []
        device_alert_counts: dict[str, int] = {}
        device_last_seen: dict[str, datetime] = {}

        for item in raw_alerts:
            agg_id = str(item.get("aggregate_id") or "")
            asset = str(item.get("device_name") or "").strip() or "R1"
            role, _ = _infer_device_role(asset)
            iface = str(item.get("interface_name") or "eth0")
            last_dt = _parse_utc(item.get("last_seen"))
            first_dt = _parse_utc(item.get("first_seen"))
            obs_date, obs_time, _ = _format_gmt7(last_dt)
            _, first_hms, _ = _format_gmt7(first_dt)
            age_mins, obs_rel = _relative_age(now_utc, last_dt)
            sev = str(item.get("severity") or "medium").capitalize()
            if sev not in {"Critical", "High", "Medium", "Low"}:
                sev = "Medium"

            raw_status = str(item.get("status") or "new").lower()
            state = _STATE_FROM_UPSTREAM.get(raw_status, "New")
            overlay = overlays.get(agg_id, {})
            if overlay.get("state") and (raw_status != "new" or overlay.get("state") == "Investigating"):
                state = str(overlay["state"])

            ev = event_by_device.get(asset, {})
            src_ip = str(ev.get("source_ip") or "10.10.0.1")
            dst_ip = str(ev.get("destination_ip") or "10.10.99.10")
            hits = max(1, int(item.get("count") or 1))
            title, mitre_str, threat, playbook = _map_threat_and_copy(item)
            raw_syslog = str(
                ev.get("raw_message")
                or f"{obs_date} {obs_time} {asset} [{item.get('rule_id')}] "
                f"family={item.get('event_family')} interface={iface} count={hits}"
            )

            if state != "Resolved":
                device_alert_counts[asset] = device_alert_counts.get(asset, 0) + 1
            if asset not in device_last_seen or last_dt > device_last_seen[asset]:
                device_last_seen[asset] = last_dt

            alerts_out.append(
                {
                    "eventId": agg_id,
                    "ruleId": str(item.get("rule_id") or "networksec"),
                    "title": title,
                    "severity": sev,
                    "state": state,
                    "srcIp": src_ip,
                    "dstIp": dst_ip,
                    "asset": asset,
                    "assetType": role,
                    "interface": iface,
                    "observedRel": obs_rel,
                    "ageMinutes": age_mins,
                    "observedDate": obs_date,
                    "observedTime": obs_time,
                    "mitre": mitre_str,
                    "threat": threat,
                    "disposition": overlay.get("disposition"),
                    "resolvedBy": overlay.get("resolvedBy")
                    or (item.get("status_changed_by") if state == "Resolved" else None),
                    "resolvedAt": overlay.get("resolvedAt"),
                    "ackedBy": item.get("acknowledged_by"),
                    "notes": overlay.get("notes") or item.get("note"),
                    "hits": hits,
                    "aggregation": {
                        "count": hits,
                        "firstSeen": first_hms,
                        "lastSeen": obs_time,
                    },
                    "rawSyslog": raw_syslog,
                    "playbook": playbook,
                }
            )

        alerts_out.sort(key=lambda a: a.get("ageMinutes", 0))

        # Merge /api/v1/devices (if populated) + GNS3 lab seed + observed alert devices
        device_map: dict[str, dict[str, Any]] = {}
        for dev in raw_devices:
            name = str(dev.get("name") or "").strip()
            if not name:
                continue
            role, icon = _infer_device_role(name, dev.get("device_type"))
            last_dt = _parse_utc(dev.get("last_seen")) if dev.get("last_seen") else device_last_seen.get(name)
            status = "Reporting" if str(dev.get("status") or "").lower() == "active" else "Silent"
            if last_dt is not None:
                _, _, ts_str = _format_gmt7(last_dt)
                _, rel_str = _relative_age(now_utc, last_dt)
                if (now_utc - last_dt).total_seconds() <= 900:
                    status = "Reporting"
            else:
                ts_str = "Awaiting telemetry"
                rel_str = "No events received yet"
            count = max(int(dev.get("active_incident_count") or 0), device_alert_counts.get(name, 0))
            device_map[name] = {
                "name": name,
                "role": role,
                "icon": icon,
                "status": status,
                "lastEventRel": f"Last event received {rel_str}" if last_dt else rel_str,
                "lastEventTs": ts_str,
                "note": (
                    f"Live PostgreSQL/Loki telemetry ({dev.get('vendor') or 'network'})."
                    if status == "Reporting"
                    else "No alert in 15 min. This does not always mean the device is offline."
                ),
                "alertCount": count,
            }

        for name, explicit_role in self._lab_seed_devices() + [
            (a["asset"], a["assetType"]) for a in alerts_out
        ]:
            if name in device_map:
                continue
            role, icon = _infer_device_role(name, explicit_role)
            last_dt = device_last_seen.get(name)
            if name in event_by_device and not last_dt:
                last_dt = _parse_utc(event_by_device[name].get("timestamp"))
            if last_dt is not None:
                _, _, ts_str = _format_gmt7(last_dt)
                mins, rel_str = _relative_age(now_utc, last_dt)
                status = "Reporting" if mins <= 15 else "Silent"
                last_rel = f"Last event received {rel_str}"
                note = (
                    "Live GNS3/Loki syslog telemetry stream active."
                    if status == "Reporting"
                    else "No alert in 15 min. This does not always mean the device is offline."
                )
            else:
                ts_str = "Awaiting telemetry"
                last_rel = "No events received yet"
                status = "Silent"
                note = "No alert in 15 min. This does not always mean the device is offline."
            device_map[name] = {
                "name": name,
                "role": role,
                "icon": icon,
                "status": status,
                "lastEventRel": last_rel,
                "lastEventTs": ts_str,
                "note": note,
                "alertCount": device_alert_counts.get(name, 0),
            }

        return alerts_out, list(device_map.values())

    def fetch_snapshot(
        self,
        fallback_alerts: list[dict[str, Any]],
        fallback_devices: list[dict[str, Any]],
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]], bool]:
        """Return (alerts, devices, is_upstream_live), falling back cleanly on any upstream error."""
        base = self.base_url()
        if not base:
            return fallback_alerts, fallback_devices, False

        now = time.monotonic()
        ttl = self._cache_ttl()
        with self._lock:
            if (
                self._cached_url == base
                and ttl > 0
                and (now - self._cached_at) < ttl
                and (self._cached_alerts or self._cached_devices)
            ):
                return (
                    [dict(a) for a in self._cached_alerts],
                    [dict(d) for d in self._cached_devices],
                    True,
                )

        try:
            alerts_payload = self._request_json("/alerts?page_size=200")
            raw_alerts = list(alerts_payload.get("items") or [])
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.warning("Upstream /alerts unavailable (%s); using local fallback.", self._redact(str(exc)))
            return fallback_alerts, fallback_devices, False

        raw_events: list[dict[str, Any]] = []
        try:
            events_payload = self._request_json("/events?page_size=100&include_ospf=true")
            raw_events = list(events_payload.get("items") or [])
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            raw_events = []

        raw_devices: list[dict[str, Any]] = []
        try:
            devices_payload = self._request_json("/devices?page_size=100")
            raw_devices = list(devices_payload.get("items") or [])
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            raw_devices = []

        mapped_alerts, mapped_devices = self._map_alerts_and_devices(
            raw_alerts, raw_events, raw_devices
        )
        with self._lock:
            self._cached_url = base
            self._cached_at = now
            self._cached_alerts = mapped_alerts
            self._cached_devices = mapped_devices
        return [dict(a) for a in mapped_alerts], [dict(d) for d in mapped_devices], True

    def enrich_drawer_alert(
        self,
        event_id: str,
        alert: dict[str, Any],
        base_timeline: list[dict[str, Any]],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        """Enrich drawer syslog/timeline with /api/v1/alerts/{id}/evidence when upstream is active."""
        if not self.is_enabled() or not _HEX64_RE.fullmatch(event_id):
            return alert, base_timeline
        try:
            ev_data = self._request_json(f"/alerts/{event_id}/evidence")
        except (urllib.error.URLError, TimeoutError, ValueError, OSError):
            return alert, base_timeline

        enriched = dict(alert)
        refs = ev_data.get("event_refs") or []
        ospf = ev_data.get("ospf")
        if refs:
            src_ips = [str(r.get("source_ip")) for r in refs if r.get("source_ip")]
            if src_ips:
                enriched["srcIp"] = src_ips[0]
        if ospf and isinstance(ospf, dict):
            adj = ospf.get("adjacency") or {}
            reporters = ospf.get("reporters") or []
            rep_summary = ", ".join(
                f"{r.get('device_name', r.get('router_id'))}:{r.get('latest_state')}"
                for r in reporters
            )
            enriched["rawSyslog"] = (
                f"OSPFv2 Adjacency {adj.get('link_id', 'transit')} Area {adj.get('area', '0.0.0.0')} | "
                f"Reporters: {rep_summary} | Events: {len(refs)}"
            )

        history_entries: list[dict[str, Any]] = []
        for entry in ev_data.get("history") or []:
            changed_dt = _parse_utc(entry.get("changed_at"))
            _, time_disp, _ = _format_gmt7(changed_dt)
            status_val = str(entry.get("status") or "new")
            act_type = (
                "ALERT_RESOLVED"
                if status_val == "resolved"
                else ("ALERT_ACKNOWLEDGED" if status_val == "acknowledged" else "ALERT_TRIGGERED")
            )
            history_entries.append(
                {
                    "timestamp": changed_dt.isoformat(),
                    "targetEventId": event_id,
                    "activityType": act_type,
                    "actor": entry.get("actor") or entry.get("source") or "system",
                    "role": entry.get("source") or "system",
                    "summary": f"Lifecycle transition -> {status_val.upper()}",
                    "details": entry.get("note") or f"Updated via {entry.get('source', 'system')}.",
                    "timeDisplay": time_disp,
                }
            )
        merged = history_entries + [
            item
            for item in base_timeline
            if item.get("activityType") not in {"ALERT_TRIGGERED", "ALERT_ACKNOWLEDGED", "ALERT_RESOLVED"}
            or not history_entries
        ]
        merged.sort(key=lambda x: str(x.get("timestamp") or ""))
        return enriched, merged

    def push_acknowledge(self, event_id: str, *, actor: str, note: str = "") -> bool:
        """Forward alert acknowledge to NetworkSec PostgreSQL API when upstream is active."""
        if not self.is_enabled() or not _HEX64_RE.fullmatch(event_id):
            return False
        payload = {"note": (note or f"Acknowledged by {actor} via Network Event Management UI")[:1000]}
        try:
            self._request_json(f"/alerts/{event_id}/acknowledge", method="POST", payload=payload)
            with self._lock:
                self._local_overlays[event_id] = {**self._local_overlays.get(event_id, {}), "state": "Acknowledged"}
            self.invalidate_cache()
            return True
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.warning("Upstream acknowledge failed for %s: %s", event_id, self._redact(str(exc)))
            return False

    def push_state_change(
        self,
        event_id: str,
        *,
        state: str,
        actor: str,
        disposition: str | None = None,
        note: str = "",
    ) -> bool:
        """Forward alert lifecycle update to NetworkSec PostgreSQL API when upstream is active."""
        if not self.is_enabled() or not _HEX64_RE.fullmatch(event_id):
            return False
        with self._lock:
            overlay = {**self._local_overlays.get(event_id, {}), "state": state}
            if disposition:
                overlay["disposition"] = disposition
                overlay["resolvedBy"] = actor
                _, _, obs_full = _format_gmt7(datetime.now(UTC))
                overlay["resolvedAt"] = obs_full
            if note:
                overlay["notes"] = note
            self._local_overlays[event_id] = overlay

        target_status = _STATE_TO_UPSTREAM.get(state)
        if not target_status:
            return False
        note_parts = [p for p in (disposition, note) if p]
        payload: dict[str, Any] = {"status": target_status}
        if note_parts:
            payload["note"] = " | ".join(note_parts)[:1000]
        try:
            self._request_json(f"/alerts/{event_id}/status", method="PATCH", payload=payload)
            self.invalidate_cache()
            return True
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.warning("Upstream status update failed for %s: %s", event_id, self._redact(str(exc)))
            return False

    def push_telegram_notify(self, event_id: str) -> dict[str, Any] | None:
        """Forward manual Telegram alert notification to NetworkSec control plane when upstream is active."""
        if not self.is_enabled() or not _HEX64_RE.fullmatch(event_id):
            return None
        try:
            # Why >=8s timeout: NetworkSec calls api.telegram.org synchronously before returning 200.
            resp = self._request_json(
                f"/telegram/alerts/{event_id}/notify",
                method="POST",
                payload={},
                timeout=max(self._timeout(), 8.0),
            )
            raw_deliveries = resp.get("deliveries") if isinstance(resp, dict) else []
            deliveries = [d for d in (raw_deliveries or []) if isinstance(d, dict)]
            sent = any(d.get("status") == "sent" for d in deliveries)
            return {
                "alert_id": str(resp.get("alert_id") or event_id) if isinstance(resp, dict) else event_id,
                "sent": sent,
                "deliveries": deliveries,
            }
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            logger.warning("Upstream Telegram notify failed for %s: %s", event_id, self._redact(str(exc)))
            return {
                "alert_id": event_id,
                "sent": False,
                "deliveries": [],
            }


def build_gns3_fallback_fixtures() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return GNS3 lab-aligned fallback alerts and devices when FIXTURE_PROFILE=gns3."""
    now_utc = datetime.now(UTC)
    t_ospf = now_utc - timedelta(minutes=2)
    t_scan = now_utc - timedelta(minutes=14)
    ospf_date, ospf_hms, ospf_full = _format_gmt7(t_ospf)
    _, ospf_first_hms, _ = _format_gmt7(t_ospf - timedelta(seconds=8))
    scan_date, scan_hms, scan_full = _format_gmt7(t_scan)
    _, scan_first_hms, _ = _format_gmt7(t_scan - timedelta(minutes=2))

    alerts: list[dict[str, Any]] = [
        {
            "eventId": "GNS3-OSPF-001",
            "ruleId": "ospf-adjacency",
            "title": "OSPFv2 Neighbor Adjacency Down (R1)",
            "severity": "Critical",
            "state": "New",
            "srcIp": "198.51.100.1",
            "dstIp": "198.51.100.2",
            "asset": "R1",
            "assetType": "Router",
            "interface": "ether3",
            "observedRel": "2 min ago",
            "ageMinutes": 2,
            "observedDate": ospf_date,
            "observedTime": ospf_hms,
            "mitre": "T1498 · Network DoS / Flapping",
            "threat": {
                "framework": "MITRE ATT&CK for Network",
                "tactic": {"id": "TA0040", "name": "Impact"},
                "technique": {"id": "T1498", "name": "Network DoS / Flapping"},
            },
            "disposition": None,
            "resolvedBy": None,
            "resolvedAt": None,
            "hits": 2,
            "aggregation": {
                "count": 2,
                "firstSeen": ospf_first_hms,
                "lastSeen": ospf_hms,
            },
            "rawSyslog": (
                f"{ospf_date} {ospf_hms} R1 route,ospf,error OSPFv2 neighbor 192.0.2.2 "
                "state change Full -> Down on ether3 (transit R1-R2)"
            ),
            "playbook": (
                "1. Verify OSPF Area 0 neighbor state and hello/dead timers on R1 (ether3).\n"
                "2. Check transit link interface counters and Ethernet carrier status between R1 and R2.\n"
                "3. Confirm dual-end recovery to Full adjacency before closing incident."
            ),
        },
        {
            "eventId": "GNS3-SCAN-002",
            "ruleId": "repeated-firewall-denies",
            "title": "Unauthorized Scan / Firewall Block on FW1-pfSense",
            "severity": "High",
            "state": "Acknowledged",
            "srcIp": "203.0.113.45",
            "dstIp": "10.10.10.10",
            "asset": "FW1-pfSense",
            "assetType": "Firewall",
            "interface": "em0",
            "observedRel": "14 min ago",
            "ageMinutes": 14,
            "observedDate": scan_date,
            "observedTime": scan_hms,
            "mitre": "T1046 · Network Service Scanning",
            "threat": {
                "framework": "MITRE ATT&CK for Network",
                "tactic": {"id": "TA0007", "name": "Discovery"},
                "technique": {"id": "T1046", "name": "Network Service Scanning"},
            },
            "disposition": None,
            "resolvedBy": None,
            "resolvedAt": None,
            "ackedBy": "tier1",
            "hits": 12,
            "aggregation": {
                "count": 12,
                "firstSeen": scan_first_hms,
                "lastSeen": scan_hms,
            },
            "rawSyslog": (
                f"{scan_date} {scan_hms} FW1-pfSense filterlog[100]: block in em0 "
                "proto TCP 203.0.113.45 -> 10.10.10.10 (12 denied probes)"
            ),
            "playbook": (
                "1. Inspect blocked source IP flow hits on FW1-pfSense interface em0.\n"
                "2. Verify perimeter ACL rules and block persistent scanning sources.\n"
                "3. Correlate scan ports against exposed DMZ/VLAN services."
            ),
        },
    ]

    devices: list[dict[str, Any]] = [
        {
            "name": "R1",
            "role": "Router",
            "icon": "fa-route",
            "status": "Reporting",
            "lastEventRel": "Last event received 2 min ago",
            "lastEventTs": ospf_full,
            "note": "GNS3 MikroTik CHR core router R1 (OSPF Area 0).",
            "alertCount": 1,
        },
        {
            "name": "R2",
            "role": "Router",
            "icon": "fa-route",
            "status": "Reporting",
            "lastEventRel": "Last event received 2 min ago",
            "lastEventTs": ospf_full,
            "note": "GNS3 MikroTik CHR transit router R2 (OSPF Area 0).",
            "alertCount": 0,
        },
        {
            "name": "FW1-pfSense",
            "role": "Firewall",
            "icon": "fa-shield-halved",
            "status": "Reporting",
            "lastEventRel": "Last event received 14 min ago",
            "lastEventTs": scan_full,
            "note": "GNS3 perimeter firewall FW1-pfSense (filterlog).",
            "alertCount": 1,
        },
        {
            "name": "SW1",
            "role": "Switch",
            "icon": "fa-network-wired",
            "status": "Silent",
            "lastEventRel": "No events received yet",
            "lastEventTs": "Awaiting telemetry",
            "note": "No alert in 15 min. This does not always mean the device is offline.",
            "alertCount": 0,
        },
    ]
    return alerts, devices


upstream_adapter = UpstreamAdapter()
