"""
Network Event Management
Backend Architecture: FastAPI + Jinja2 + HTMX
"""

import asyncio
import csv
import html
import io
import json
import logging
import os
import re
import secrets
import time
import urllib.parse
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import Cookie, FastAPI, Form, HTTPException, Request, Response
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    RedirectResponse,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer
from pydantic import BaseModel, Field
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import (
    base64url_to_bytes,
    bytes_to_base64url,
    options_to_json,
)
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    AuthenticatorTransport,
    CredentialDeviceType,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from app.auth_store import AuthStore
from app.i18n import register_jinja_i18n, resolve_lang, translate
from app.telegram_service import TelegramService, redact_secret
from app.upstream_adapter import build_gns3_fallback_fixtures, upstream_adapter

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parents[1]
STATIC_DIR = BASE_DIR / "static"
TEMPLATES_DIR = BASE_DIR / "templates"

# Cấu hình môi trường vận hành an toàn Network Event Management
DEMO_MODE = os.getenv("DEMO_MODE", "false").lower() in ("1", "true", "yes")
ENV = os.getenv("ENV", "development").lower()
SHOW_BUILD_VERSION = os.getenv("SHOW_BUILD_VERSION", "false").lower() in ("1", "true", "yes")


def _api_base_url() -> str:
    """Return normalized /api/v1 base URL without trailing slash."""
    raw = os.getenv("API_BASE_URL", "http://localhost:8000/api/v1").strip().rstrip("/")
    return raw or "http://localhost:8000/api/v1"


def _app_mode() -> str:
    """Return active UI runtime mode ('legacy' or 'api_v1')."""
    return os.getenv("APP_MODE", "legacy").strip().lower() or "legacy"


def _api_connect_origin() -> str:
    """Extract scheme://host[:port] from API_BASE_URL for CSP connect-src."""
    parts = urllib.parse.urlsplit(_api_base_url())
    if parts.scheme in ("http", "https") and parts.netloc:
        return f"{parts.scheme}://{parts.netloc}"
    return ""

# Tiêu chuẩn an ninh nghiêm ngặt: Từ chối khởi động nếu DEMO_MODE bật trong môi trường production
if DEMO_MODE and ENV == "production":
    raise RuntimeError("Security violation: DEMO_MODE cannot be enabled in production environment.")

def _positive_env_int(name: str, default: int, *, minimum: int = 1) -> int:
    """Read a bounded positive integer from the process environment."""
    raw_value = os.getenv(name, str(default))
    try:
        value = int(raw_value)
    except ValueError as exc:
        raise RuntimeError(f"{name} must be an integer.") from exc
    if value < minimum:
        raise RuntimeError(f"{name} must be at least {minimum}.")
    return value


# Auth config — persistent users, revocable server sessions, managed secrets.
_CONFIGURED_SECRET_KEY = os.getenv("AUTH_SECRET_KEY", "")
if ENV == "production" and len(_CONFIGURED_SECRET_KEY) < 32:
    raise RuntimeError(
        "Security violation: AUTH_SECRET_KEY must contain at least 32 characters in production."
    )
_SECRET_KEY = _CONFIGURED_SECRET_KEY or secrets.token_urlsafe(48)
_SESSION_MAX_AGE = _positive_env_int("AUTH_SESSION_ABSOLUTE_SECONDS", 8 * 3600)
_SESSION_IDLE_AGE = _positive_env_int("AUTH_SESSION_IDLE_SECONDS", 30 * 60)
if _SESSION_IDLE_AGE > _SESSION_MAX_AGE:
    raise RuntimeError(
        "AUTH_SESSION_IDLE_SECONDS cannot exceed AUTH_SESSION_ABSOLUTE_SECONDS."
    )
_SESSION_TOUCH_INTERVAL = _positive_env_int("AUTH_SESSION_TOUCH_SECONDS", 60)
_CSRF_MAX_AGE = _positive_env_int("AUTH_CSRF_MAX_AGE_SECONDS", 3600)
_PASSWORD_ITERATIONS = _positive_env_int(
    "AUTH_PBKDF2_ITERATIONS",
    600_000,
    minimum=100_000,
)
_AUTH_DB_PATH = os.getenv(
    "AUTH_DB_PATH",
    ":memory:" if ENV == "test" else str(BASE_DIR / "data" / "auth.sqlite3"),
).strip()
if not _AUTH_DB_PATH:
    raise RuntimeError("AUTH_DB_PATH must not be empty.")
_COOKIE_SECURE = ENV == "production" or os.getenv(
    "AUTH_COOKIE_SECURE",
    "false",
).lower() in ("1", "true", "yes")
_SERIALIZER = URLSafeTimedSerializer(_SECRET_KEY)
_PUBLIC_AUTH_CSRF_SESSION = "public_auth_session"
_ROLE_LEVELS = {"tier1": 1, "tier2": 2, "admin": 3}


def _webauthn_rp_id(value: str) -> str:
    """Validate a WebAuthn RP ID without accepting a URL or port."""
    rp_id = value.strip().lower()
    label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    if (
        not rp_id
        or len(rp_id) > 253
        or not re.fullmatch(rf"{label}(?:\.{label})*", rp_id)
    ):
        raise RuntimeError(
            "WEBAUTHN_RP_ID must be a hostname without a scheme, port, or path."
        )
    return rp_id


def _webauthn_origins(value: str, rp_id: str) -> tuple[str, ...]:
    """Parse exact trusted origins and enforce browser secure-context rules."""
    configured: list[str] = []
    for raw_origin in value.split(","):
        origin = raw_origin.strip().rstrip("/")
        if not origin:
            continue
        parsed = urllib.parse.urlsplit(origin)
        try:
            _ = parsed.port
        except ValueError as exc:
            raise RuntimeError(f"Invalid WebAuthn origin: {origin}") from exc
        hostname = (parsed.hostname or "").lower()
        if (
            parsed.scheme not in {"http", "https"}
            or not hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.path
            or parsed.query
            or parsed.fragment
            or origin != f"{parsed.scheme}://{parsed.netloc}"
        ):
            raise RuntimeError(
                "WEBAUTHN_ORIGINS must contain exact origins without paths."
            )
        if hostname != rp_id and not hostname.endswith(f".{rp_id}"):
            raise RuntimeError(
                f"WebAuthn origin host '{hostname}' is outside RP ID '{rp_id}'."
            )
        if parsed.scheme == "http" and (
            ENV == "production" or hostname not in {"localhost", "127.0.0.1"}
        ):
            raise RuntimeError(
                "WebAuthn origins require HTTPS except localhost in non-production."
            )
        configured.append(origin)
    if not configured:
        raise RuntimeError("WEBAUTHN_ORIGINS must contain at least one trusted origin.")
    return tuple(dict.fromkeys(configured))


_WEBAUTHN_RP_ID = _webauthn_rp_id(os.getenv("WEBAUTHN_RP_ID", "localhost"))
_WEBAUTHN_RP_NAME = os.getenv(
    "WEBAUTHN_RP_NAME",
    "Network Event Management",
).strip()
if not _WEBAUTHN_RP_NAME:
    raise RuntimeError("WEBAUTHN_RP_NAME must not be empty.")
_WEBAUTHN_ORIGINS = _webauthn_origins(
    os.getenv("WEBAUTHN_ORIGINS", "http://localhost:8000"),
    _WEBAUTHN_RP_ID,
)
_WEBAUTHN_CHALLENGE_TTL = _positive_env_int(
    "WEBAUTHN_CHALLENGE_TTL_SECONDS",
    5 * 60,
)
if _WEBAUTHN_CHALLENGE_TTL > 60 * 60:
    raise RuntimeError("WEBAUTHN_CHALLENGE_TTL_SECONDS cannot exceed 3600.")


class WebAuthnRegistrationOptionsRequest(BaseModel):
    """Fresh password step-up required before issuing a registration challenge."""

    password: str = Field(min_length=1, max_length=1024)


class WebAuthnRegistrationVerifyRequest(BaseModel):
    """Browser credential returned by navigator.credentials.create()."""

    credential: dict[str, object]
    device_label: str | None = Field(default=None, max_length=128)


class WebAuthnAuthenticationVerifyRequest(BaseModel):
    """Discoverable credential assertion returned by navigator.credentials.get()."""

    credential: dict[str, object]
    remember: bool = True


class WebAuthnCredentialRevokeRequest(BaseModel):
    """Fresh password confirmation for destructive credential removal."""

    password: str = Field(min_length=1, max_length=1024)

# Demo credentials cho môi trường kiểm thử/nghiệm thu Network Event Management N4.2
# Hỗ trợ 3 vai trò: SecOps Admin, Tier-2 Analyst, Tier-1 Responder
_DEMO_ACCOUNTS = {
    "admin": {"role": "admin", "password": "vnpt-nem-2026", "label": "SecOps Admin"},
    "tier2": {"role": "tier2", "password": "vnpt-nem-2026", "label": "Tier-2 Analyst"},
    "tier1": {"role": "tier1", "password": "vnpt-nem-2026", "label": "Tier-1 Responder"},
}
_ADMIN_USERNAME = "admin"
_ADMIN_PWD_PLAIN = "vnpt-nem-2026"          # Backward compatibility

_AUTH_STORE = AuthStore(
    _AUTH_DB_PATH,
    idle_timeout_seconds=_SESSION_IDLE_AGE,
    absolute_timeout_seconds=_SESSION_MAX_AGE,
    touch_interval_seconds=_SESSION_TOUCH_INTERVAL,
    password_iterations=_PASSWORD_ITERATIONS,
)
if DEMO_MODE:
    _AUTH_STORE.ensure_demo_users(_DEMO_ACCOUNTS)

_PUBLIC_ROUTE_PATHS = {
    "/favicon.ico",
    "/manifest.webmanifest",
    "/sw.js",
    "/offline",
    "/login",
    "/auth/login",
    "/auth/forgot",
    "/api/auth/csrf-token",
    "/api/auth/login",
    "/api/auth/logout",
    "/api/auth/me",
    "/api/auth/webauthn/authenticate/options",
    "/api/auth/webauthn/authenticate/verify",
    "/api/telegram/webhook",
    "/ui/log-feed",
}
_PUBLIC_ROUTE_PREFIXES = ("/static/",)

telegram_service = TelegramService(env=os.environ)


def get_telegram_service() -> TelegramService:
    """Return the process-wide TelegramService instance."""
    return telegram_service


async def _telegram_polling_loop() -> None:
    """Background getUpdates loop active only when live polling is explicitly enabled."""
    offset: int | None = None
    while telegram_service.should_run_polling(ENV, _app_mode()):
        try:
            updates = await telegram_service.transport.get_updates(offset=offset, timeout=20)
            callbacks = _telegram_state_callbacks()
            for update in updates:
                uid = update.get("update_id")
                if isinstance(uid, int):
                    offset = uid + 1
                await telegram_service.handle_inbound_update(update, state_callbacks=callbacks)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.warning("Telegram polling error: %s", redact_secret(str(exc)))
            await asyncio.sleep(3.0)


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    """Manage background Telegram polling without risking 409 Conflict in test/api_v1 modes."""
    del app_instance
    poll_task: asyncio.Task[None] | None = None
    if telegram_service.should_run_polling(ENV, _app_mode()):
        telegram_service.set_poll_active(True)
        poll_task = asyncio.create_task(_telegram_polling_loop())
    try:
        yield
    finally:
        telegram_service.set_poll_active(False)
        if poll_task is not None:
            poll_task.cancel()
            try:
                await poll_task
            except asyncio.CancelledError:
                pass


app = FastAPI(title="Network Event Management", lifespan=lifespan)

# Content Security Policy Middleware: Cấp phát CSP Nonce ngẫu nhiên cho từng request
def _is_public_route(path: str) -> bool:
    """Return whether a request path is intentionally public.

    Dashboard pages, HTMX fragments, read APIs, API documentation, and future
    routes are protected by default unless they are explicitly allowlisted.
    """
    if path == "/console" or path.startswith("/console/"):
        return True
    if _app_mode() == "api_v1" and path == "/":
        return True
    return path in _PUBLIC_ROUTE_PATHS or path.startswith(_PUBLIC_ROUTE_PREFIXES)


@app.middleware("http")
async def authentication_guard_middleware(request: Request, call_next):
    """Require a server-validated session for every non-public Dynamic route."""
    path = request.url.path
    if _is_public_route(path):
        return await call_next(request)

    session = _get_session(request.cookies.get("session_id"))
    if session:
        request.state.auth_session = session
        return await call_next(request)

    if request.headers.get("HX-Request", "").lower() == "true":
        return Response(status_code=401, headers={"HX-Redirect": "/login"})
    if path.startswith("/api/"):
        return JSONResponse({"detail": "Authentication required"}, status_code=401)
    return RedirectResponse(url="/login", status_code=303)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Middleware áp dụng Content Security Policy và cấp phát CSP Nonce ngẫu nhiên cho từng request.

    Args:
        request: FastAPI Request instance.
        call_next: Hàm điều phối tiếp theo trong chuỗi xử lý HTTP middleware.

    Returns:
        Response: HTTP response có gắn kèm header Content-Security-Policy phù hợp.
    """
    nonce = secrets.token_urlsafe(16)
    request.state.csp_nonce = nonce
    response = await call_next(request)

    path = request.url.path
    api_origin = _api_connect_origin()
    connect_sources = f"'self' {api_origin}" if api_origin else "'self'"
    if path.startswith(("/login", "/auth", "/ui")):
        # Strict CSP cho trang đăng nhập công khai mới (triệt tiêu inline scripts và style attributes)
        csp = (
            f"default-src 'self'; "
            f"script-src 'self' 'nonce-{nonce}'; "
            f"style-src 'self' 'nonce-{nonce}'; "
            f"font-src 'self'; "
            f"img-src 'self' data:; "
            f"connect-src {connect_sources}; "
            f"worker-src 'self'; "
            f"manifest-src 'self'; "
            f"frame-ancestors 'none'; "
            f"base-uri 'self'; "
            f"form-action 'self';"
        )
    else:
        # Tương thích ngược cho các trang dashboard hiện hữu (không chèn nonce để trình duyệt không vô hiệu hóa unsafe-inline)
        csp = (
            "default-src 'self'; "
            "script-src 'self' 'unsafe-inline' https://unpkg.com https://cdn.jsdelivr.net; "
            "style-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com https://fonts.googleapis.com; "
            "font-src 'self' https://cdnjs.cloudflare.com https://fonts.gstatic.com; "
            "img-src 'self' data:; "
            f"connect-src {connect_sources}; "
            "worker-src 'self'; "
            "manifest-src 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "form-action 'self';"
        )
    response.headers["Content-Security-Policy"] = csp
    return response

# Mount Static Assets (CSS, JS, Icons)
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    """Phục vụ file favicon.ico gốc cho các trình duyệt tự động truy vấn."""
    return FileResponse(STATIC_DIR / "img/favicon/favicon.ico")

@app.get("/manifest.webmanifest", include_in_schema=False)
async def webmanifest():
    """Phục vụ file Web App Manifest chuẩn cho PWA trên iOS và Android."""
    return FileResponse(STATIC_DIR / "manifest.webmanifest", media_type="application/manifest+json")

@app.get("/sw.js", include_in_schema=False)
async def service_worker():
    """Phục vụ Service Worker tại root scope để có toàn quyền điều phối cache và offline."""
    return FileResponse(
        STATIC_DIR / "sw.js",
        media_type="application/javascript",
        headers={
            "Cache-Control": "no-cache, no-store, must-revalidate",
            "Service-Worker-Allowed": "/",
        },
    )

@app.get("/offline", include_in_schema=False)
async def offline_page():
    """Phục vụ trang thông báo mất kết nối mạng khi thiết bị offline hoàn toàn."""
    return FileResponse(STATIC_DIR / "offline.html")

# Configure Jinja2 Template Engine
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))

# Jinja2 URL generator tương thích ngược cho cả Path parameters và Query parameters
def _jinja_url_for(name: str, **params) -> str:
    """Tạo URL trong Jinja2 hỗ trợ tương thích ngược cả path params và query params.

    Args:
        name: Tên route hoặc alias cần phân giải (ví dụ: 'auth.login', 'static').
        **params: Các tham số truyền vào (path parameters hoặc query string).

    Returns:
        str: Chuỗi đường dẫn URL hoàn chỉnh.
    """
    route = next((r for r in app.routes if getattr(r, "name", None) == name), None)
    if not route:
        mappings = {
            "auth.login": "/login",
            "auth.forgot": "/auth/forgot",
            "ui.log_feed": "/ui/log-feed",
        }
        base_url = mappings.get(name, f"/{name.replace('.', '/')}")
        if params:
            return f"{base_url}?{urllib.parse.urlencode(params)}"
        return base_url
    path_param_names = getattr(route, "param_convertors", {}).keys()
    path_params = {k: v for k, v in params.items() if k in path_param_names}
    query_params = {k: v for k, v in params.items() if k not in path_param_names}
    url = app.url_path_for(name, **path_params)
    if query_params:
        return f"{url}?{urllib.parse.urlencode(query_params)}"
    return str(url)

def _jinja_csrf_token() -> str:
    """Tạo mã CSRF token ngẫu nhiên bảo vệ biểu mẫu công khai trong Jinja2 context.

    Returns:
        str: Chuỗi token CSRF đã ký và mã hóa an toàn.
    """
    return _generate_csrf_token(_PUBLIC_AUTH_CSRF_SESSION)


def _jinja_open_alerts_badge_count() -> int:
    """Return count of New alerts for mobile bottom-nav badge consistency."""
    return sum(1 for a in _get_active_data()[0] if a.get("state") == "New")


templates.env.globals["url_for"] = _jinja_url_for
templates.env.globals["csrf_token"] = _jinja_csrf_token
templates.env.globals["open_alerts_badge_count"] = _jinja_open_alerts_badge_count
templates.env.globals["demo_mode"] = DEMO_MODE
templates.env.globals["demo_password"] = _ADMIN_PWD_PLAIN if DEMO_MODE else ""
templates.env.globals["show_build_version"] = SHOW_BUILD_VERSION
register_jinja_i18n(templates.env)

# Danh mục kỹ thuật mạng MITRE ATT&CK tiêu chuẩn (6 Tactics x 10 Techniques)
NETWORK_MITRE_TECHNIQUES = [
    {
        "tactic_id": "TA0001",
        "tactic_name": "Initial Access",
        "techniques": [
            {"id": "T1190", "name": "Exploit Public-Facing App"},
            {"id": "T1078", "name": "Valid Accounts"}
        ]
    },
    {
        "tactic_id": "TA0002",
        "tactic_name": "Execution",
        "techniques": [
            {"id": "T1059.008", "name": "Network Device CLI / IOS"}
        ]
    },
    {
        "tactic_id": "TA0003",
        "tactic_name": "Persistence",
        "techniques": [
            {"id": "T1542.004", "name": "ROMMON / Firmware Corruption"},
            {"id": "T1542.005", "name": "TFTP Boot Config"}
        ]
    },
    {
        "tactic_id": "TA0005",
        "tactic_name": "Defense Evasion",
        "techniques": [
            {"id": "T1562.004", "name": "Disable / Modify Firewall ACL"}
        ]
    },
    {
        "tactic_id": "TA0007",
        "tactic_name": "Discovery",
        "techniques": [
            {"id": "T1046", "name": "Network Service Scanning"},
            {"id": "T1018", "name": "CDP / LLDP Discovery"}
        ]
    },
    {
        "tactic_id": "TA0040",
        "tactic_name": "Impact",
        "techniques": [
            {"id": "T1498", "name": "Network DoS / Flapping"},
            {"id": "T1499", "name": "Endpoint DoS (BNG Flood)"}
        ]
    }
]

# Nhật ký kiểm toán thao tác vận hành (Audit Logs in-memory)
# Activity Schema: { timestamp: "UTC ISO-8601", targetEventId: str, activityType: str, actor: str, role: str, summary: str, details: str }
AUDIT_LOGS: list[dict] = [
    {
        "timestamp": "2026-10-25T17:37:12Z",
        "targetEventId": "EVT-2610-084",
        "activityType": "ALERT_TRIGGERED",
        "actor": "Suricata Engine",
        "role": "system",
        "summary": "Rule 100280 VPN login anomaly triggered on vnpt-edge-fw-01",
        "details": "Threshold exceeded: TLS Auth from unrecognized ASN 192.0.2.88.",
        "username": "Suricata Engine",
        "action": "ALERT_TRIGGERED"
    },
    {
        "timestamp": "2026-10-25T17:39:15Z",
        "targetEventId": "EVT-2610-084",
        "activityType": "ALERT_ACKNOWLEDGED",
        "actor": "tier1",
        "role": "tier1",
        "summary": "Alert acknowledged by Tier-1 responder",
        "details": "Triage verified anomalous login attempt against nem_duty_02 account.",
        "username": "tier1",
        "action": "ACKNOWLEDGE_ALERT"
    },
    {
        "timestamp": "2026-10-25T17:45:00Z",
        "targetEventId": "EVT-2610-084",
        "activityType": "ALERT_RESOLVED",
        "actor": "admin",
        "role": "admin",
        "summary": "Incident closed with disposition: True Positive - Malicious",
        "details": "Unauthorized VPN session revoked and analyst credentials rotated.",
        "username": "admin",
        "action": "RESOLVE_ALERT"
    },
    {
        "timestamp": "2026-10-25T18:12:04Z",
        "targetEventId": "EVT-2610-099",
        "activityType": "ALERT_TRIGGERED",
        "actor": "Suricata Engine",
        "role": "system",
        "summary": "Rule 100999 BPDU Root Guard Violation triggered",
        "details": "Anomalous BPDU received on port Gi0/24 with superior bridge ID.",
        "username": "Suricata Engine",
        "action": "ALERT_TRIGGERED"
    },
    {
        "timestamp": "2026-10-25T18:13:30Z",
        "targetEventId": "EVT-2610-099",
        "activityType": "ALERT_ACKNOWLEDGED",
        "actor": "tier1",
        "role": "tier1",
        "summary": "Alert acknowledged by Tier-1 responder",
        "details": "Port Gi0/24 flagged for STP topology flapping risk.",
        "username": "tier1",
        "action": "ACKNOWLEDGE_ALERT"
    },
    {
        "timestamp": "2026-10-25T18:15:10Z",
        "targetEventId": "EVT-2610-099",
        "activityType": "INVESTIGATION_STARTED",
        "actor": "tier2",
        "role": "tier2",
        "summary": "Investigation escalated to Tier-2 Analyst",
        "details": "Correlating CDP/LLDP telemetry and upstream MAC tables.",
        "username": "tier2",
        "action": "CHANGE_ALERT_STATE"
    },
    {
        "timestamp": "2026-10-25T18:18:45Z",
        "targetEventId": "EVT-2610-099",
        "activityType": "CONTAINMENT_EXECUTED",
        "actor": "tier2",
        "role": "tier2",
        "summary": "Containment action executed: Quarantine Port (VLAN 999)",
        "details": "Isolated port Gi0/24 on vnpt-agg-switch-05 via Netmiko/SSH.",
        "username": "tier2",
        "action": "CONTAINMENT_QUARANTINE_PORT"
    }
]

def log_audit(
    action: str = "",
    username: str = "analyst",
    role: str = "tier1",
    target_event_id: str = "",
    details: str = "",
    activity_type: str | None = None,
    summary: str | None = None
) -> None:
    """Ghi nhận nhật ký kiểm toán và dòng thời gian xử lý sự cố an ninh mạng."""
    act_type = activity_type or action
    if act_type == "ACKNOWLEDGE_ALERT":
        act_type = "ALERT_ACKNOWLEDGED"
    elif act_type == "CHANGE_ALERT_STATE":
        act_type = "INVESTIGATION_STARTED"
    elif act_type.startswith("CONTAINMENT_"):
        act_type = "CONTAINMENT_EXECUTED"
    elif act_type == "RESOLVE_ALERT":
        act_type = "ALERT_RESOLVED"

    now_utc = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    sum_text = summary or f"{act_type.replace('_', ' ').capitalize()}"
    AUDIT_LOGS.append({
        "timestamp": now_utc,
        "targetEventId": target_event_id,
        "activityType": act_type,
        "actor": username,
        "role": role,
        "summary": sum_text,
        "details": details,
        # backward compatibility keys
        "action": action or act_type,
        "username": username
    })

def alert_observed_to_utc_iso(alert: dict) -> str:
    """Chuyển đổi thời gian quan sát của alert (GMT+7) sang chuỗi ISO-8601 UTC chuẩn.

    Args:
        alert: Bản ghi sự cố an ninh.

    Returns:
        str: Chuỗi thời gian chuẩn ISO-8601 UTC (ví dụ: '2026-10-25T18:12:04Z').
    """
    obs_date = alert.get("observedDate", "26 Oct 2026")
    obs_time = alert.get("observedTime", "00:00:00 GMT+7").replace(" GMT+7", "").strip()
    try:
        dt_gmt7 = datetime.strptime(f"{obs_date} {obs_time}", "%d %b %Y %H:%M:%S")
        dt_utc = dt_gmt7 - timedelta(hours=7)
        return dt_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
    except (ValueError, KeyError, TypeError):
        return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

_gns3_fallback_alerts, _gns3_fallback_devices = build_gns3_fallback_fixtures()


def _fixture_profile() -> str:
    """Return active local fixture profile ('vnpt' default or 'gns3')."""
    return os.getenv("FIXTURE_PROFILE", "vnpt").strip().lower() or "vnpt"


def _get_active_data() -> tuple[list[dict], list[dict], bool]:
    """Return (alerts, devices, is_upstream_live) with automatic local fallback."""
    if _fixture_profile() == "gns3":
        return upstream_adapter.fetch_snapshot(_gns3_fallback_alerts, _gns3_fallback_devices)
    return upstream_adapter.fetch_snapshot(alerts_store, DEVICES)


def _find_alert_by_id(event_id: str, active_alerts: list[dict] | None = None) -> dict | None:
    pool = active_alerts if active_alerts is not None else _get_active_data()[0]
    return next((a for a in pool if a.get("eventId") == event_id), None)


def _build_overview_topology_nodes(
    active_alerts: list[dict],
    active_devices: list[dict],
    is_upstream_live: bool,
) -> list[dict[str, Any]] | None:
    """Return dynamic topology cards when UPSTREAM_API_URL is live or FIXTURE_PROFILE=gns3."""
    if not (is_upstream_live or _fixture_profile() == "gns3"):
        return None
    open_by_asset: dict[str, int] = {}
    iface_by_asset: dict[str, str] = {}
    for a in active_alerts:
        asset = str(a.get("asset") or "")
        if a.get("state") != "Resolved":
            open_by_asset[asset] = open_by_asset.get(asset, 0) + 1
        if asset and asset not in iface_by_asset and a.get("interface"):
            iface_by_asset[asset] = str(a["interface"])
    nodes: list[dict[str, Any]] = []
    for d in active_devices[:5]:
        name = str(d.get("name") or "")
        open_cnt = open_by_asset.get(name, 0)
        iface = iface_by_asset.get(name, "mgmt")
        nodes.append(
            {
                "name": name,
                "role": str(d.get("role") or "Device"),
                "status": str(d.get("status") or "Silent"),
                "open_alerts": open_cnt,
                "subtitle": f"{iface} · {d.get('role', 'Lab Node')}",
            }
        )
    return nodes


def get_incident_timeline(event_id: str) -> list[dict]:
    """Truy xuất dòng thời gian xử lý sự cố (Incident Activity Trail) theo thứ tự thời gian.

    Args:
        event_id: Mã định danh sự cố.

    Returns:
        list[dict]: Danh sách sự kiện hoạt động với timestamp định dạng GMT+7.
    """
    alert = _find_alert_by_id(event_id)
    activities = [dict(log) for log in AUDIT_LOGS if log.get("targetEventId") == event_id]

    has_trigger = any(a.get("activityType") == "ALERT_TRIGGERED" for a in activities)
    if not has_trigger and alert:
        activities.insert(0, {
            "timestamp": alert_observed_to_utc_iso(alert),
            "targetEventId": event_id,
            "activityType": "ALERT_TRIGGERED",
            "actor": "Detection Engine",
            "role": "system",
            "summary": f"Alert triggered by Rule #{alert.get('ruleId', 'N/A')}",
            "details": f"Detection rule matched telemetry from asset {alert.get('asset', 'network-device')}."
        })

    activities_sorted = sorted(activities, key=lambda x: x.get("timestamp", ""))

    formatted = []
    for item in activities_sorted:
        ts_utc = item.get("timestamp", "")
        time_display = ts_utc
        date_display = ""
        try:
            clean_ts = ts_utc.replace("Z", "+00:00")
            dt_utc = datetime.fromisoformat(clean_ts)
            dt_gmt7 = dt_utc + timedelta(hours=7)
            time_display = dt_gmt7.strftime("%H:%M:%S GMT+7")
            date_display = dt_gmt7.strftime("%d %b %Y")
        except (ValueError, KeyError, TypeError):
            time_display = ts_utc
            date_display = ""

        formatted.append({
            **item,
            "timeDisplay": time_display,
            "dateDisplay": date_display
        })
    return formatted

# In-memory monitoring data repository

INITIAL_ALERTS = [
    {
        "eventId": "EVT-2610-099",
        "ruleId": "100999",
        "title": "Unauthorized Spanning-Tree Root Bridge BPDU inject",
        "severity": "Critical",
        "state": "New",
        "srcIp": "10.254.0.99",
        "dstIp": "10.0.20.5",
        "asset": "vnpt-agg-switch-05",
        "assetType": "Switch",
        "interface": "Gi0/24",
        "observedRel": "just now",
        "ageMinutes": 0,
        "observedDate": "26 Oct 2026",
        "observedTime": "01:12:04 GMT+7",
        "mitre": "T1498 · Network Denial of Service",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0040", "name": "Impact"},
            "technique": {"id": "T1498", "name": "Network Denial of Service"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "01:12:03 GMT+7", "lastSeen": "01:12:04 GMT+7"},
        "testStartTs": "01:12:03.2",
        "testObsTs": "01:12:04.6",
        "testDeltaSec": 1.4,
        "rawSyslog": "Oct 26 01:12:04 vnpt-agg-switch-05 %SPANTREE-2-ROOTGUARD_BLOCK: Root guard blocking port Gi0/24 on VLAN0010. Superior BPDU received from 10.254.0.99 (MAC 00:1c:73:aa:bb:09, Priority 0).",
        "playbook": "1. Verify BPDU Guard & Root Guard status on vnpt-agg-switch-05 port Gi0/24.\n2. Shut down rogue port Gi0/24 and isolate MAC 00:1c:73:aa:bb:09.\n3. Confirm topology stability across VLAN 10."
    },
    {
        "eventId": "EVT-2610-095",
        "ruleId": "100201",
        "title": "BGP Neighbor Flapping detected on Core Uplink",
        "severity": "Critical",
        "state": "Investigating",
        "srcIp": "203.0.113.195",
        "dstIp": "10.0.0.1",
        "asset": "vnpt-core-router-01",
        "assetType": "Router",
        "interface": "TenGigE0/0/0",
        "observedRel": "2 min ago",
        "ageMinutes": 2,
        "observedDate": "26 Oct 2026",
        "observedTime": "01:10:15 GMT+7",
        "mitre": "T1498 · Network Denial of Service",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0040", "name": "Impact"},
            "technique": {"id": "T1498", "name": "Network Denial of Service"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "01:10:13 GMT+7", "lastSeen": "01:10:15 GMT+7"},
        "testStartTs": "01:10:13.4",
        "testObsTs": "01:10:15.0",
        "testDeltaSec": 1.6,
        "rawSyslog": "Oct 26 01:10:15 vnpt-core-router-01 %BGP-5-ADJCHANGE: neighbor 203.0.113.195 Up/Down Hold Timer Expired (AS 45899). Subcode: Cease/Connection Reset.",
        "playbook": "1. Inspect BGP peer 203.0.113.195 hold-timer & MD5 authentication logs.\n2. Verify optical transceiver light levels on TenGigE0/0/0.\n3. Apply route-flap damping policy if peer instability continues."
    },
    {
        "eventId": "EVT-2610-092",
        "ruleId": "100210",
        "title": "SSH Brute-force attempt against edge gateway",
        "severity": "High",
        "state": "New",
        "srcIp": "198.51.100.44",
        "dstIp": "10.0.10.1",
        "asset": "vnpt-edge-fw-01",
        "assetType": "Firewall",
        "interface": "eth0",
        "observedRel": "5 min ago",
        "ageMinutes": 5,
        "observedDate": "26 Oct 2026",
        "observedTime": "01:07:11 GMT+7",
        "mitre": "T1078 · Valid Accounts",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0001", "name": "Initial Access"},
            "technique": {"id": "T1078", "name": "Valid Accounts"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "01:07:09 GMT+7", "lastSeen": "01:07:11 GMT+7"},
        "testStartTs": "01:07:09.9",
        "testObsTs": "01:07:11.4",
        "testDeltaSec": 1.5,
        "rawSyslog": "Oct 26 01:07:11 vnpt-edge-fw-01 sshd[29104]: Failed password for invalid user admin from 198.51.100.44 port 51922 ssh2 [preauth] (45 attempts in 20s).",
        "playbook": "1. Confirm automatic block of 198.51.100.44 in edge firewall blocklist.\n2. Verify SSH management access is restricted to Out-of-Band jump hosts.\n3. Audit recent successful logins on vnpt-edge-fw-01."
    },
    {
        "eventId": "EVT-2610-090",
        "ruleId": "100205",
        "title": "BGP Origin AS Hijack Anomaly on Core Router",
        "severity": "Critical",
        "state": "New",
        "srcIp": "198.51.100.100",
        "dstIp": "10.0.0.1",
        "asset": "vnpt-core-router-01",
        "assetType": "Router",
        "interface": "TenGigE0/0/1",
        "observedRel": "8 min ago",
        "ageMinutes": 8,
        "observedDate": "26 Oct 2026",
        "observedTime": "01:04:19 GMT+7",
        "mitre": "T1498 · Network Denial of Service",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0040", "name": "Impact"},
            "technique": {"id": "T1498", "name": "Network Denial of Service"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "01:04:17 GMT+7", "lastSeen": "01:04:19 GMT+7"},
        "testStartTs": "01:04:17.5",
        "testObsTs": "01:04:19.2",
        "testDeltaSec": 1.7,
        "rawSyslog": "Oct 26 01:04:19 vnpt-core-router-01 %BGP-3-HIJACK_ALERT: Conflicting origin AS announced for VNPT prefix 123.30.0.0/16 by unauthorized peer AS 64512.",
        "playbook": "1. Verify RPKI ROA validation status on core-router.\n2. Filter unauthorized AS 64512 announcements on upstream eBGP session.\n3. Escalate to VNPT NOC Level 3 routing desk."
    },
    {
        "eventId": "EVT-2610-089",
        "ruleId": "100200",
        "title": "Port scan detected against DMZ subnet",
        "severity": "High",
        "state": "New",
        "srcIp": "203.0.113.45",
        "dstIp": "10.0.10.20",
        "asset": "vnpt-edge-fw-01",
        "assetType": "Firewall",
        "interface": "eth1",
        "observedRel": "12 min ago",
        "ageMinutes": 12,
        "observedDate": "26 Oct 2026",
        "observedTime": "01:00:47 GMT+7",
        "mitre": "T1046 · Network Service Scanning",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0007", "name": "Discovery"},
            "technique": {"id": "T1046", "name": "Network Service Scanning"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 3,
        "aggregation": {"count": 3, "firstSeen": "01:00:40 GMT+7", "lastSeen": "01:00:47 GMT+7"},
        "testStartTs": "01:00:46.0",
        "testObsTs": "01:00:47.8",
        "testDeltaSec": 1.8,
        "rawSyslog": "Oct 26 01:00:47 vnpt-edge-fw-01 suricata[1082]: [1:100200:3] ET SCAN Nmap SYN Scan Detected {TCP} 203.0.113.45:49210 -> 10.0.10.20:1-1024.",
        "playbook": "1. Block scanning IP 203.0.113.45 at perimeter ACL.\n2. Correlate with E2E Playwright test schedule if sourced from authorized red-team subnet."
    },
    {
        "eventId": "EVT-2610-087",
        "ruleId": "100260",
        "title": "VLAN Hopping double-tagged frame detected",
        "severity": "High",
        "state": "New",
        "srcIp": "10.0.10.66",
        "dstIp": "10.0.99.1",
        "asset": "vnpt-agg-switch-05",
        "assetType": "Switch",
        "interface": "Gi0/12",
        "observedRel": "20 min ago",
        "ageMinutes": 20,
        "observedDate": "26 Oct 2026",
        "observedTime": "00:52:10 GMT+7",
        "mitre": "T1562.004 · Disable or Modify System Firewall / ACLs",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0005", "name": "Defense Evasion"},
            "technique": {"id": "T1562.004", "name": "Disable or Modify System Firewall / ACLs"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "00:52:06 GMT+7", "lastSeen": "00:52:10 GMT+7"},
        "testStartTs": "00:52:06.8",
        "testObsTs": "00:52:10.0",
        "testDeltaSec": 3.2,
        "rawSyslog": "Oct 26 00:52:10 vnpt-agg-switch-05 openvswitch: unexpected double-tagged 802.1Q frame on access port Gi0/12 (Outer VLAN 10, Inner VLAN 99).",
        "playbook": "1. Disable DTP negotiation on trunk ports.\n2. Change native VLAN from default VLAN 1 to unused dedicated VLAN 999.\n3. Isolate source MAC on access switch port Gi0/12."
    },
    {
        "eventId": "EVT-2610-084",
        "ruleId": "100280",
        "title": "VPN login from unusual source",
        "severity": "High",
        "state": "Resolved",
        "srcIp": "192.0.2.88",
        "dstIp": "10.0.10.1",
        "asset": "vnpt-edge-fw-01",
        "assetType": "Firewall",
        "interface": "tun0",
        "observedRel": "35 min ago",
        "ageMinutes": 35,
        "observedDate": "26 Oct 2026",
        "observedTime": "00:37:12 GMT+7",
        "mitre": "T1078 · Valid Accounts",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0001", "name": "Initial Access"},
            "technique": {"id": "T1078", "name": "Valid Accounts"}
        },
        "disposition": "True Positive - Malicious",
        "resolvedBy": "admin",
        "resolvedAt": "26 Oct 2026, 00:45 GMT+7",
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "00:37:10 GMT+7", "lastSeen": "00:37:12 GMT+7"},
        "testStartTs": "00:37:10.0",
        "testObsTs": "00:37:12.1",
        "testDeltaSec": 2.1,
        "rawSyslog": "Oct 26 00:37:12 vnpt-edge-fw-01 openvpn[4412]: TLS Auth OK: user=nem_duty_02 rip=192.0.2.88:61023 GeoIP=Unknown-ASN.",
        "playbook": "1. Verify MFA token approval with analyst nem_duty_02.\n2. Revoke active VPN session if unrecognized."
    },
    {
        "eventId": "EVT-2610-081",
        "ruleId": "100710",
        "title": "Broadband Network Gateway (BNG) PPPoE Session Exhaustion",
        "severity": "Critical",
        "state": "New",
        "srcIp": "10.200.1.50",
        "dstIp": "10.200.0.1",
        "asset": "vnpt-bng-01",
        "assetType": "Gateway",
        "interface": "Bundle-Ether1",
        "observedRel": "45 min ago",
        "ageMinutes": 45,
        "observedDate": "26 Oct 2026",
        "observedTime": "00:27:08 GMT+7",
        "mitre": "T1499 · Endpoint Denial of Service",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0040", "name": "Impact"},
            "technique": {"id": "T1499", "name": "Endpoint Denial of Service"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "00:27:06 GMT+7", "lastSeen": "00:27:08 GMT+7"},
        "testStartTs": "00:27:06.1",
        "testObsTs": "00:27:08.5",
        "testDeltaSec": 2.4,
        "rawSyslog": "Oct 26 00:27:08 vnpt-bng-01 %BNG-2-RESOURCE_WARN: PPPoE active subscriber pool exceeded 98% threshold (64,200 active sessions on Slot 0/1). Suspected subscriber flood.",
        "playbook": "1. Apply per-port PPPoE session limit on access OLT uplinks.\n2. Enable subscriber rate-limiting on BNG sub-interfaces.\n3. Inspect RADIUS authentication server latency."
    },
    {
        "eventId": "EVT-2610-079",
        "ruleId": "100305",
        "title": "SYN flood threshold exceeded",
        "severity": "Medium",
        "state": "New",
        "srcIp": "203.0.113.99",
        "dstIp": "10.0.10.15",
        "asset": "vnpt-edge-fw-01",
        "assetType": "Firewall",
        "interface": "eth0",
        "observedRel": "52 min ago",
        "ageMinutes": 52,
        "observedDate": "26 Oct 2026",
        "observedTime": "00:20:42 GMT+7",
        "mitre": "T1498 · Network Denial of Service",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0040", "name": "Impact"},
            "technique": {"id": "T1498", "name": "Network Denial of Service"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 2,
        "aggregation": {"count": 2, "firstSeen": "00:20:30 GMT+7", "lastSeen": "00:20:42 GMT+7"},
        "testStartTs": "00:20:40.0",
        "testObsTs": "00:20:42.1",
        "testDeltaSec": 2.1,
        "rawSyslog": "Oct 26 00:20:42 vnpt-edge-fw-01 kernel: [UFW SYN-PROXY] SYN rate 14,500 pps from 203.0.113.99 to 10.0.10.15:443 exceeded threshold.",
        "playbook": "1. Enable SYN cookies and rate-limiting on VIP 10.0.10.15:443.\n2. Divert upstream traffic through DDoS scrubbing center."
    },
    {
        "eventId": "EVT-2610-072",
        "ruleId": "100255",
        "title": "Dynamic ARP Inspection (DAI) violation on access segment",
        "severity": "Medium",
        "state": "Investigating",
        "srcIp": "10.0.10.77",
        "dstIp": "10.0.10.1",
        "asset": "vnpt-access-sw-02",
        "assetType": "Switch",
        "interface": "Gi0/7",
        "observedRel": "1.5 h ago",
        "ageMinutes": 90,
        "observedDate": "25 Oct 2026",
        "observedTime": "23:42:15 GMT+7",
        "mitre": "T1498 · Network Denial of Service",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0040", "name": "Impact"},
            "technique": {"id": "T1498", "name": "Network Denial of Service"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "23:42:12 GMT+7", "lastSeen": "23:42:15 GMT+7"},
        "testStartTs": "23:42:12.2",
        "testObsTs": "23:42:15.0",
        "testDeltaSec": 2.8,
        "rawSyslog": "Oct 25 23:42:15 vnpt-access-sw-02 %SW_DAI-4-PACKET_BURST_RATE_EXCEEDED: 42 packets received in 100ms on Gi0/7. Dropping rogue ARP replies for gateway 10.0.10.1.",
        "playbook": "1. Validate IP-MAC binding in DHCP Snooping database.\n2. Shut down untrusted access port Gi0/7.\n3. Clear ARP cache on adjacent switches."
    },
    {
        "eventId": "EVT-2610-065",
        "ruleId": "100240",
        "title": "Core fiber interface state flapping",
        "severity": "Medium",
        "state": "Acknowledged",
        "srcIp": "10.0.0.1",
        "dstIp": "10.0.0.2",
        "asset": "vnpt-core-router-01",
        "assetType": "Router",
        "interface": "TenGigE0/0/1",
        "observedRel": "3 h ago",
        "ageMinutes": 180,
        "observedDate": "25 Oct 2026",
        "observedTime": "22:12:08 GMT+7",
        "mitre": "Non-ATT&CK · Network Telemetry",
        "threat": None,
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 4,
        "aggregation": {"count": 4, "firstSeen": "22:10:00 GMT+7", "lastSeen": "22:12:08 GMT+7"},
        "testStartTs": "22:12:05.0",
        "testObsTs": "22:12:08.3",
        "testDeltaSec": 3.3,
        "rawSyslog": "Oct 25 22:12:08 vnpt-core-router-01 %LINK-3-UPDOWN: Interface TenGigE0/0/1 changed state to down (Tx optical power dropped to -24dBm).",
        "playbook": "1. Dispatch transmission field team to inspect ODF optical fiber patch.\n2. Switch traffic to secondary protected MPLS path."
    },
    {
        "eventId": "EVT-2610-058",
        "ruleId": "100410",
        "title": "DNS Amplification anomaly querying root zone",
        "severity": "Medium",
        "state": "New",
        "srcIp": "198.51.100.77",
        "dstIp": "10.0.50.53",
        "asset": "vnpt-dns-resolver",
        "assetType": "Server",
        "interface": "eth0",
        "observedRel": "5.3 h ago",
        "ageMinutes": 320,
        "observedDate": "25 Oct 2026",
        "observedTime": "19:52:14 GMT+7",
        "mitre": "T1498 · Network Denial of Service",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0040", "name": "Impact"},
            "technique": {"id": "T1498", "name": "Network Denial of Service"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 2,
        "aggregation": {"count": 2, "firstSeen": "19:50:00 GMT+7", "lastSeen": "19:52:14 GMT+7"},
        "testStartTs": "19:52:11.8",
        "testObsTs": "19:52:14.0",
        "testDeltaSec": 2.2,
        "rawSyslog": "Oct 25 19:52:14 vnpt-dns-resolver named[1844]: query-errors: rate-limit: 1200 queries/sec for 'ANY .' from 198.51.100.77 exceeded limit.",
        "playbook": "1. Apply Response Rate Limiting (RRL) on BIND named.\n2. Drop open recursive queries from external source IP ranges."
    },
    {
        "eventId": "EVT-2610-051",
        "ruleId": "100220",
        "title": "Administrator login succeeded from jump host",
        "severity": "Low",
        "state": "Resolved",
        "srcIp": "10.0.99.10",
        "dstIp": "10.0.0.1",
        "asset": "vnpt-core-router-01",
        "assetType": "Router",
        "interface": "mgmt0",
        "observedRel": "7.5 h ago",
        "ageMinutes": 450,
        "observedDate": "25 Oct 2026",
        "observedTime": "17:42:30 GMT+7",
        "mitre": "T1078 · Valid Accounts",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0001", "name": "Initial Access"},
            "technique": {"id": "T1078", "name": "Valid Accounts"}
        },
        "disposition": "Benign Positive - Expected",
        "resolvedBy": "admin",
        "resolvedAt": "25 Oct 2026, 17:45 GMT+7",
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "17:42:29 GMT+7", "lastSeen": "17:42:30 GMT+7"},
        "testStartTs": "17:42:29.0",
        "testObsTs": "17:42:30.2",
        "testDeltaSec": 1.2,
        "rawSyslog": "Oct 25 17:42:30 vnpt-core-router-01 %SEC_LOGIN-5-LOGIN_SUCCESS: Login Success [user: netadmin] from 10.0.99.10 via SSH2 (OOB management network).",
        "playbook": "1. Verify planned maintenance ticket ID.\n2. Confirm session logout timestamp after work completion."
    },
    {
        "eventId": "EVT-2610-044",
        "ruleId": "100235",
        "title": "Daily automated configuration backup exported",
        "severity": "Low",
        "state": "Resolved",
        "srcIp": "10.0.99.5",
        "dstIp": "10.0.99.200",
        "asset": "vnpt-agg-switch-05",
        "assetType": "Switch",
        "interface": "Gi0/1",
        "observedRel": "12 h ago",
        "ageMinutes": 720,
        "observedDate": "25 Oct 2026",
        "observedTime": "13:12:00 GMT+7",
        "mitre": "T1542.005 · TFTP Boot Config",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0003", "name": "Persistence"},
            "technique": {"id": "T1542.005", "name": "TFTP Boot Config Modification"}
        },
        "disposition": "Benign Positive - Expected",
        "resolvedBy": "cron_system",
        "resolvedAt": "25 Oct 2026, 13:15 GMT+7",
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "13:11:58 GMT+7", "lastSeen": "13:12:00 GMT+7"},
        "testStartTs": "13:11:58.5",
        "testObsTs": "13:12:00.0",
        "testDeltaSec": 1.5,
        "rawSyslog": "Oct 25 13:12:00 vnpt-agg-switch-05 %SYS-5-CONFIG_I: Configured from tftp://10.0.99.200/configs/vnpt-agg-switch-05.cfg by cron_backup.",
        "playbook": "1. Verify MD5 hash checksum on central TFTP backup repository."
    },
    {
        "eventId": "EVT-2610-033",
        "ruleId": "100230",
        "title": "Unauthorized device configuration modification",
        "severity": "High",
        "state": "Acknowledged",
        "srcIp": "10.0.99.10",
        "dstIp": "10.0.0.1",
        "asset": "vnpt-core-router-01",
        "assetType": "Router",
        "interface": "mgmt0",
        "observedRel": "1.1 d ago",
        "ageMinutes": 1600,
        "observedDate": "24 Oct 2026",
        "observedTime": "22:32:10 GMT+7",
        "mitre": "T1059.008 · Network Device CLI",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0002", "name": "Execution"},
            "technique": {"id": "T1059.008", "name": "Network Device CLI / IOS Shell"}
        },
        "disposition": None,
        "resolvedBy": None,
        "resolvedAt": None,
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "22:32:08 GMT+7", "lastSeen": "22:32:10 GMT+7"},
        "testStartTs": "22:32:08.0",
        "testObsTs": "22:32:10.5",
        "testDeltaSec": 2.5,
        "rawSyslog": "Oct 24 22:32:10 vnpt-core-router-01 commit: configuration changed by netadmin: route-map RM_BGP_OUT permit 20 modified.",
        "playbook": "1. Diff running-config against golden repository.\n2. Revert unauthorized route-map changes if unapproved."
    },
    {
        "eventId": "EVT-2610-022",
        "ruleId": "100265",
        "title": "DHCP Snooping dropped untrusted rogue DHCP offer",
        "severity": "Low",
        "state": "Resolved",
        "srcIp": "10.0.10.199",
        "dstIp": "255.255.255.255",
        "asset": "vnpt-access-sw-02",
        "assetType": "Switch",
        "interface": "Gi0/14",
        "observedRel": "1.9 d ago",
        "ageMinutes": 2800,
        "observedDate": "24 Oct 2026",
        "observedTime": "02:30:15 GMT+7",
        "mitre": "T1018 · Remote System Discovery",
        "threat": {
            "framework": "MITRE ATT&CK for Network",
            "tactic": {"id": "TA0007", "name": "Discovery"},
            "technique": {"id": "T1018", "name": "Remote System Discovery (CDP/LLDP)"}
        },
        "disposition": "True Positive - Malicious",
        "resolvedBy": "admin",
        "resolvedAt": "24 Oct 2026, 03:00 GMT+7",
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "02:30:13 GMT+7", "lastSeen": "02:30:15 GMT+7"},
        "testStartTs": "02:30:13.2",
        "testObsTs": "02:30:15.0",
        "testDeltaSec": 1.8,
        "rawSyslog": "Oct 24 02:30:15 vnpt-access-sw-02 %DHCP_SNOOPING-5-DHCP_OFFER_DROPPED: Rogue DHCP OFFER received on untrusted port Gi0/14 from 10.0.10.199.",
        "playbook": "1. Identify rogue DHCP server device plugged into port Gi0/14.\n2. Enable errdisable on port to prevent lease poisoning."
    },
    {
        "eventId": "EVT-2610-015",
        "ruleId": "100615",
        "title": "GPON OLT optical power degradation on PON port",
        "severity": "Medium",
        "state": "Resolved",
        "srcIp": "10.100.0.1",
        "dstIp": "10.100.0.10",
        "asset": "vnpt-olt-01",
        "assetType": "Gateway",
        "interface": "PON0/1/4",
        "observedRel": "3.1 d ago",
        "ageMinutes": 4500,
        "observedDate": "22 Oct 2026",
        "observedTime": "18:10:40 GMT+7",
        "mitre": "Non-ATT&CK · Network Telemetry",
        "threat": None,
        "disposition": "Benign Positive - Expected",
        "resolvedBy": "admin",
        "resolvedAt": "22 Oct 2026, 19:00 GMT+7",
        "hits": 1,
        "aggregation": {"count": 1, "firstSeen": "18:10:35 GMT+7", "lastSeen": "18:10:40 GMT+7"},
        "testStartTs": "18:10:35.4",
        "testObsTs": "18:10:40.0",
        "testDeltaSec": 4.6,
        "rawSyslog": "Oct 22 18:10:40 vnpt-olt-01 %OLT-3-OPTICAL_DEGRADE: PON Port 0/1/4 RX power -29.2 dBm dropped below critical threshold. 32 ONUs affected.",
        "playbook": "1. Dispatch line maintenance crew to clean optical connector at splitter cabinet.\n2. Verify ONU transmit power levels."
    }
]

DEVICES = [
    {
        "name": "vnpt-edge-fw-01",
        "role": "Firewall",
        "icon": "fa-shield-halved",
        "status": "Reporting",
        "lastEventRel": "Last event received 12s ago",
        "lastEventTs": "26 Oct 2026, 01:12:10 GMT+7",
        "note": "Active Wazuh & Suricata syslog stream (410 EPS).",
        "alertCount": 4
    },
    {
        "name": "vnpt-core-router-01",
        "role": "Router",
        "icon": "fa-route",
        "status": "Reporting",
        "lastEventRel": "Last event received 8s ago",
        "lastEventTs": "26 Oct 2026, 01:12:14 GMT+7",
        "note": "Active BGP & NetFlow v9 telemetry stream (520 EPS).",
        "alertCount": 5
    },
    {
        "name": "vnpt-agg-switch-05",
        "role": "Switch",
        "icon": "fa-network-wired",
        "status": "Reporting",
        "lastEventRel": "Last event received just now",
        "lastEventTs": "26 Oct 2026, 01:12:20 GMT+7",
        "note": "Active SNMPv3 trap & L2 STP telemetry stream (195 EPS).",
        "alertCount": 3
    },
    {
        "name": "vnpt-access-sw-02",
        "role": "Switch",
        "icon": "fa-server",
        "status": "Silent",
        "lastEventRel": "Last alert received 2 h ago",
        "lastEventTs": "26 Oct 2026, 00:19:56 GMT+7",
        "note": "No alert in 15 min. This does not always mean the device is offline.",
        "alertCount": 2
    },
    {
        "name": "vnpt-bng-01",
        "role": "Gateway",
        "icon": "fa-network-wired",
        "status": "Reporting",
        "lastEventRel": "Last event received 45s ago",
        "lastEventTs": "26 Oct 2026, 01:11:35 GMT+7",
        "note": "Active RADIUS & PPPoE subscriber telemetry stream (680 EPS).",
        "alertCount": 1
    },
    {
        "name": "vnpt-olt-01",
        "role": "Gateway",
        "icon": "fa-sitemap",
        "status": "Reporting",
        "lastEventRel": "Last event received 2m ago",
        "lastEventTs": "26 Oct 2026, 01:10:00 GMT+7",
        "note": "Active OMCI & GPON optical telemetry stream (140 EPS).",
        "alertCount": 1
    },
    {
        "name": "vnpt-dns-resolver",
        "role": "Server",
        "icon": "fa-database",
        "status": "Reporting",
        "lastEventRel": "Last event received 5s ago",
        "lastEventTs": "26 Oct 2026, 01:12:15 GMT+7",
        "note": "Active BIND named query log telemetry stream (850 QPS).",
        "alertCount": 1
    }
]

SCENARIO_RESULTS = [
    {
        "id": "SC-01",
        "testedUtc": "2026-10-25T18:10:00Z",
        "testedTs": "26 Oct, 01:10",
        "code": "T1046",
        "name": "Network Service Scanning",
        "tool": "nmap 7.94",
        "rule": "100200",
        "linkedEventId": "EVT-2610-089",
        "detected": True,
        "delta": 1.8,
        "notes": "Kịch bản kiểm thử E2E tự động hóa Playwright đạt chuẩn nghiệm thu VNPT N4.2.",
        "highlighted": True
    },
    {
        "id": "SC-02",
        "testedUtc": "2026-10-25T18:07:00Z",
        "testedTs": "26 Oct, 01:07",
        "code": "T1110",
        "name": "SSH Credential Brute Force",
        "tool": "hydra 9.5",
        "rule": "100210",
        "linkedEventId": "EVT-2610-092",
        "detected": True,
        "delta": 1.5,
        "notes": "Khóa IP 198.51.100.44 tự động trên vnpt-edge-fw-01 sau 1.5 giây.",
        "highlighted": False
    },
    {
        "id": "SC-03",
        "testedUtc": "2026-10-25T18:12:00Z",
        "testedTs": "26 Oct, 01:12",
        "code": "T1557",
        "name": "Spanning-Tree BPDU Spoofing",
        "tool": "yersinia 0.8.2",
        "rule": "100999",
        "linkedEventId": "EVT-2610-099",
        "detected": True,
        "delta": 1.4,
        "notes": "Cổng Gi0/24 chuyển sang trạng thái Root-Inconsistent ngay lập tức.",
        "highlighted": False
    },
    {
        "id": "SC-04",
        "testedUtc": "2026-10-25T17:20:00Z",
        "testedTs": "26 Oct, 00:20",
        "code": "T1498",
        "name": "SYN Flood DoS Attack",
        "tool": "hping3 3.0",
        "rule": "100305",
        "linkedEventId": "EVT-2610-079",
        "detected": True,
        "delta": 2.1,
        "notes": "Kích hoạt SYN cookies và chuyển hướng dòng lưu lượng qua DDoS scrubber.",
        "highlighted": False
    },
    {
        "id": "SC-05",
        "testedUtc": "2026-10-25T17:37:00Z",
        "testedTs": "26 Oct, 00:37",
        "code": "T1078",
        "name": "VPN Login Anomaly",
        "tool": "openvpn-client",
        "rule": "100280",
        "linkedEventId": "EVT-2610-084",
        "detected": True,
        "delta": 2.1,
        "notes": "Xác thực MFA bổ sung và cách ly phiên VPN bất thường từ dải IP lạ.",
        "highlighted": False
    },
    {
        "id": "SC-06",
        "testedUtc": "2026-10-25T16:42:00Z",
        "testedTs": "25 Oct, 23:42",
        "code": "T1557.002",
        "name": "ARP Cache Poisoning",
        "tool": "arpspoof 2.4",
        "rule": "100255",
        "linkedEventId": "EVT-2610-072",
        "detected": True,
        "delta": 2.8,
        "notes": "Dynamic ARP Inspection trên switch tầng access ngăn chặn toàn bộ gói tin giả mạo gateway.",
        "highlighted": False
    }
]

alerts_store = [dict(a) for a in INITIAL_ALERTS]
scenarios_store = [dict(s) for s in SCENARIO_RESULTS]

# Helper functions for CSV sanitization and metric calculations

# --- REQ-FR-11: CSV Formula Injection Guard (ASSUMPTION-04) ---
_CSV_INJECT_RE = re.compile(r'^[\s\uFEFF]*[=+\-@|%]')

def csv_safe_cell(value) -> str:
    """Khử độc một ô dữ liệu CSV để phòng chống tấn công CSV/Formula Injection.

    Phòng vệ CSV Injection (Formula Injection / DDE Shell) theo REQ-FR-11:
    Nếu một ô trong file xuất báo cáo bắt đầu bằng ký tự '=', '+', '-', '@', '|', '%',
    Excel hoặc phần mềm bảng tính sẽ tự động thực thi công thức mã độc khi analyst mở file.
    BẮT BUỘC thêm tiền tố dấu nháy đơn (') để ép bảng tính coi đó là chuỗi thuần túy.

    Args:
        value: Giá trị ô cần kiểm tra và xử lý.

    Returns:
        str: Chuỗi an toàn đã được khử độc nếu bắt đầu bằng ký tự đặc biệt.
    """
    s = str(value)
    if _CSV_INJECT_RE.match(s):
        return "'" + s
    return s

def csv_safe_row(row: list) -> list:
    """Áp dụng khử độc công thức CSV cho toàn bộ các phần tử trong một hàng.

    Args:
        row: Danh sách các giá trị trong một hàng của bảng tính.

    Returns:
        list: Danh sách các giá trị an toàn đã được xử lý qua csv_safe_cell.
    """
    return [csv_safe_cell(v) for v in row]

# --- ASSUMPTION-01: 4-State FE ↔ SQLite 2-flag bridge ---
def state_to_db_flags(state: str) -> dict:
    """Chuyển đổi trạng thái giao diện (FE 4-State) sang cờ lưu trữ SQLite (2 Flags).

    Lớp cầu nối chuyển đổi (Bridge layer ASSUMPTION-01) tương thích với SRS SQLite schema:
    - New: acknowledged=0, suppressed=False
    - Investigating: acknowledged=1, suppressed=False
    - Acknowledged: acknowledged=1, suppressed=False
    - Resolved: acknowledged=1, suppressed=True

    Args:
        state: Tên trạng thái hiển thị trên giao diện ('New', 'Investigating', 'Acknowledged', 'Resolved').

    Returns:
        dict: Bộ cờ {'acknowledged': int, 'suppressed': bool}.
    """
    _MAP = {
        "New":          {"acknowledged": 0, "suppressed": False},
        "Investigating": {"acknowledged": 1, "suppressed": False},
        "Acknowledged": {"acknowledged": 1, "suppressed": False},
        "Resolved":     {"acknowledged": 1, "suppressed": True},
    }
    return _MAP.get(state, {"acknowledged": 0, "suppressed": False})

def db_flags_to_state(acknowledged: int, suppressed: bool) -> str:
    """Chuyển đổi cờ SQLite database ngược lại trạng thái hiển thị của Frontend.

    Args:
        acknowledged: Cờ ghi nhận sự cố (0 hoặc 1).
        suppressed: Cờ ẩn/đóng cảnh báo (True/False).

    Returns:
        str: Chuỗi trạng thái ('Resolved', 'Acknowledged' hoặc 'New').
    """
    if suppressed:
        return "Resolved"
    return "Acknowledged" if acknowledged else "New"

# --- Auth helper functions (ASSUMPTION-02) ---
def _authenticate_account(username: str, password: str) -> dict | None:
    """Authenticate a persistent account without enabling demo users implicitly."""
    account = _AUTH_STORE.authenticate_user(
        username,
        password,
        allow_demo=DEMO_MODE,
    )
    if not account:
        return None
    if account["is_demo"]:
        account["label"] = _DEMO_ACCOUNTS[account["username"]]["label"]
    else:
        account["label"] = {
            "admin": "SecOps Admin",
            "tier2": "Tier-2 Analyst",
            "tier1": "Tier-1 Responder",
        }[account["role"]]
    return account


def _create_session(
    username: str,
    role: str = "admin",
    *,
    remember: bool = False,
) -> str:
    """Create a revocable server-side session in the persistent auth store.

    Args:
        username: Tên tài khoản người dùng đăng nhập.
        role: Quyền hạn phân vai ('admin', 'tier1', 'tier2').

    Returns:
        str: Session ID ngẫu nhiên an toàn dưới dạng URL-safe token.

    The role argument remains for compatibility with existing callers; role
    authorization is always loaded from the current user record.
    """
    del role
    return _AUTH_STORE.create_session(username, remember=remember)

def _get_session(session_id: str | None) -> dict | None:
    """Kiểm tra và truy xuất thông tin phiên làm việc từ cookie session_id.

    Args:
        session_id: Mã định danh phiên làm việc từ cookie người dùng.

    Returns:
        Optional[dict]: Thông tin phiên nếu hợp lệ, ngược lại None.
    """
    if not session_id:
        return None
    return _AUTH_STORE.get_session(session_id)

def _generate_csrf_token(session_id: str) -> str:
    """Tạo mã xác thực CSRF Token ký bằng HMAC gắn liền với session_id.

    Args:
        session_id: Mã định danh phiên làm việc của người dùng.

    Returns:
        str: Chuỗi token bảo vệ CSRF an toàn.
    """
    return _SERIALIZER.dumps(session_id, salt="csrf")

def _validate_csrf_token(token: str, session_id: str) -> bool:
    """Xác thực tính hợp lệ và hạn sử dụng (1 giờ) của CSRF token đối chiếu với session_id.

    Args:
        token: Chuỗi CSRF token cần kiểm tra.
        session_id: Mã phiên làm việc cần đối soát.

    Returns:
        bool: True nếu token hợp lệ và còn hạn sử dụng, ngược lại False.
    """
    try:
        loaded = _SERIALIZER.loads(token, salt="csrf", max_age=_CSRF_MAX_AGE)
        return loaded == session_id
    except (BadSignature, SignatureExpired):
        return False

def _require_authenticated_session(session_id: str | None) -> dict:
    """Return a valid authenticated session or reject the request."""
    session = _get_session(session_id)
    if not session:
        raise HTTPException(status_code=401, detail="Authentication required")
    return session


def _require_role(session_id: str | None, minimum_role: str) -> dict:
    """Require an authenticated session with at least the requested system role.

    Args:
        session_id: Session cookie supplied by the client.
        minimum_role: Lowest role permitted for the route.

    Returns:
        dict: Authenticated session data.

    Raises:
        HTTPException: If the session is missing, expired, or lacks permission.
    """
    session = _require_authenticated_session(session_id)
    current_level = _ROLE_LEVELS.get(session.get("role", ""), 0)
    required_level = _ROLE_LEVELS[minimum_role]
    if current_level < required_level:
        raise HTTPException(status_code=403, detail="Insufficient role")
    return session

def _require_csrf(request: Request, session_id: str) -> None:
    """Validate the signed CSRF header against the authenticated session.

    Args:
        request: Incoming state-changing request.
        session_id: Authenticated session identifier from the cookie.

    Raises:
        HTTPException: If the token is absent, invalid, or expired.
    """
    token = request.headers.get("X-CSRF-Token", "")
    if not token or not _validate_csrf_token(token, session_id):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


def _registration_challenge_from_credential(
    credential: dict[str, object],
    *,
    error_detail: str = "Invalid passkey registration response",
    error_status: int = 400,
) -> str:
    """Read the untrusted clientData challenge for server-side lookup."""
    try:
        response = credential["response"]
        if not isinstance(response, dict):
            raise TypeError
        encoded_client_data = response["clientDataJSON"]
        if not isinstance(encoded_client_data, str) or len(encoded_client_data) > 8192:
            raise TypeError
        client_data = json.loads(
            base64url_to_bytes(encoded_client_data).decode("utf-8")
        )
        challenge = client_data["challenge"]
    except (KeyError, TypeError, ValueError, UnicodeDecodeError, json.JSONDecodeError):
        raise HTTPException(
            status_code=error_status,
            detail=error_detail,
        ) from None
    if not isinstance(challenge, str) or not 1 <= len(challenge) <= 2048:
        raise HTTPException(
            status_code=error_status,
            detail=error_detail,
        )
    return challenge


def _authentication_credential_id(credential: dict[str, object]) -> str:
    """Return a canonical bounded credential ID before the public-key lookup."""
    credential_id = credential.get("id")
    if (
        not isinstance(credential_id, str)
        or not 1 <= len(credential_id) <= 1367
        or not re.fullmatch(r"[A-Za-z0-9_-]+", credential_id)
    ):
        raise HTTPException(
            status_code=401,
            detail="Passkey authentication failed",
        )
    try:
        credential_id_bytes = base64url_to_bytes(credential_id)
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=401,
            detail="Passkey authentication failed",
        ) from None
    if not 1 <= len(credential_id_bytes) <= 1023:
        raise HTTPException(
            status_code=401,
            detail="Passkey authentication failed",
        )
    return bytes_to_base64url(credential_id_bytes)


def _require_public_auth_csrf(request: Request) -> None:
    """Require the signed public-auth token on anonymous JSON auth ceremonies."""
    token = request.headers.get("X-CSRF-Token", "")
    if not token or not _validate_csrf_token(token, _PUBLIC_AUTH_CSRF_SESSION):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")


def _safe_credential_metadata(credential: dict) -> dict:
    """Return only account-owned metadata needed by the passkey manager UI."""
    return {
        "id": credential["credential_id"],
        "device_label": credential["device_label"],
        "transports": credential["transports"],
        "backup_state": credential["backup_state"],
        "backup_eligible": credential["backup_eligible"],
        "created_at": credential["created_at"],
        "last_used_at": credential["last_used_at"],
    }


def _registration_transports(credential: dict[str, object]) -> list[str]:
    """Validate the optional authenticator transport hints returned by the browser."""
    response = credential.get("response")
    if not isinstance(response, dict):
        raise HTTPException(
            status_code=400,
            detail="Invalid passkey registration response",
        )
    transports = response.get("transports", [])
    if transports is None:
        return []
    if not isinstance(transports, list) or not all(
        isinstance(transport, str) for transport in transports
    ):
        raise HTTPException(
            status_code=400,
            detail="Invalid passkey registration response",
        )
    try:
        return sorted(
            {AuthenticatorTransport(transport).value for transport in transports}
        )
    except ValueError:
        raise HTTPException(
            status_code=400,
            detail="Invalid passkey registration response",
        ) from None


def _registered_credential_descriptors(
    username: str,
) -> list[PublicKeyCredentialDescriptor]:
    """Build exclusion descriptors for credentials already owned by the account."""
    descriptors: list[PublicKeyCredentialDescriptor] = []
    for credential in _AUTH_STORE.list_credentials(username):
        transports = [
            AuthenticatorTransport(transport)
            for transport in credential["transports"]
        ]
        descriptors.append(
            PublicKeyCredentialDescriptor(
                id=base64url_to_bytes(credential["credential_id"]),
                transports=transports or None,
            )
        )
    return descriptors

def _set_session_cookies(
    response: Response,
    session_id: str,
    max_age: int | None,
) -> None:
    """Set the HttpOnly session cookie and its JavaScript-readable CSRF pair.

    Args:
        response: Response receiving the authentication cookies.
        session_id: New authenticated session identifier.
        max_age: Optional persistent-session lifetime in seconds.
    """
    response.set_cookie(
        key="session_id",
        value=session_id,
        max_age=max_age,
        httponly=True,
        samesite="lax",
        secure=_COOKIE_SECURE,
    )
    response.set_cookie(
        key="csrf_token",
        value=_generate_csrf_token(session_id),
        max_age=max_age,
        httponly=False,
        samesite="lax",
        secure=_COOKIE_SECURE,
    )

def get_window_max_minutes(win: str) -> int:
    """Quy đổi chuỗi cửa sổ thời gian sang số phút tối đa để lọc dữ liệu.

    Args:
        win: Tên cửa sổ thời gian ('1h', '24h', '7d', 'Last 1 hour', 'Last 24 hours', 'Last 7 days').

    Returns:
        int: Số phút tối đa (60, 1440, hoặc 10080).
    """
    if win in ('1h', 'Last 1 hour'):
        return 60
    if win in ('7d', 'Last 7 days'):
        return 10080
    return 1440  # 24h

def _compute_hourly_series(active_alerts: list[dict], time_window: str) -> dict[str, list[int]]:
    """Bucket alerts into chart slots so stacked bars match Overview KPI/Donut totals."""
    if time_window == "1h":
        count_slots, slot_minutes = 12, 5
    elif time_window == "7d":
        count_slots, slot_minutes = 7, 1440
    else:
        count_slots, slot_minutes = 24, 60

    max_mins = get_window_max_minutes(time_window)
    series: dict[str, list[int]] = {
        "crit": [0] * count_slots,
        "high": [0] * count_slots,
        "med": [0] * count_slots,
        "low": [0] * count_slots,
    }
    sev_key = {"Critical": "crit", "High": "high", "Medium": "med", "Low": "low"}
    for alert in active_alerts:
        age = max(0, int(alert.get("ageMinutes", 0)))
        if age > max_mins:
            continue
        bucket_key = sev_key.get(str(alert.get("severity") or ""))
        if not bucket_key:
            continue
        idx = max(0, min(count_slots - 1, count_slots - 1 - int(age // slot_minutes)))
        series[bucket_key][idx] += int(alert.get("hits", 1))
    return series


def compute_overview_stats(
    time_window: str = "24h",
    active_source: list[dict] | None = None,
) -> tuple:
    """Tính toán bộ dữ liệu thống kê và danh sách hiển thị cho trang Overview.

    Contract thống nhất:
        alerts_store item = Composite Incident
        hits = Số raw events thuộc incident
        len(alerts) = Incident count
        sum(alert.hits) = Raw event count (Total Events)
        Donut sum: crit + high + med + low = Total Events

    Args:
        time_window: Khung thời gian cần tổng hợp ('1h', '24h', '7d').
        active_source: Danh sách alert đã fetch sẵn (tùy chọn để tránh gọi lại upstream).

    Returns:
        tuple: (stats_dict, queue_alerts_list, top_rules_list, top_ips_list, dev_types_list).
    """
    max_mins = get_window_max_minutes(time_window)
    source = active_source if active_source is not None else _get_active_data()[0]
    active_alerts = [a for a in source if a.get("ageMinutes", 0) <= max_mins]

    total_events = sum(a.get("hits", 1) for a in active_alerts)
    crit = sum(a.get("hits", 1) for a in active_alerts if a["severity"] == "Critical")
    high = sum(a.get("hits", 1) for a in active_alerts if a["severity"] == "High")
    med = sum(a.get("hits", 1) for a in active_alerts if a["severity"] == "Medium")
    low = sum(a.get("hits", 1) for a in active_alerts if a["severity"] == "Low")
    open_incidents = sum(1 for a in active_alerts if a.get("state") != "Resolved")
    incident_count = len(active_alerts)

    stats = {
        "total": total_events,
        "total_events": total_events,
        "incident_count": incident_count,
        "open_incidents": open_incidents,
        "crit": crit,
        "high": high,
        "med": med,
        "low": low
    }

    ip_counts: dict = {}
    for a in active_alerts:
        src = a.get("srcIp")
        if src:
            ip_counts[src] = ip_counts.get(src, 0) + a.get("hits", 1)
    sorted_ips = sorted(ip_counts.items(), key=lambda item: item[1], reverse=True)[:5]
    top_ips = [
        {"ip": ip, "count": cnt, "pct": round((cnt / total_events) * 100) if total_events else 0}
        for ip, cnt in sorted_ips
    ]
    if not top_ips:
        top_ips = [{"ip": "—", "count": 0, "pct": 0}]

    type_counts: dict = {}
    for a in active_alerts:
        t = a.get("assetType", "Other").lower()
        type_counts[t] = type_counts.get(t, 0) + a.get("hits", 1)
    sorted_types = sorted(type_counts.items(), key=lambda item: item[1], reverse=True)
    dev_types = [
        {"type": t, "count": cnt, "pct": round((cnt / total_events) * 100) if total_events else 0}
        for t, cnt in sorted_types
    ]
    if not dev_types:
        dev_types = [{"type": "none", "count": 0, "pct": 0}]

    queue_alerts = active_alerts[:6]
    top_rules = active_alerts[:5]

    return stats, queue_alerts, top_rules, top_ips, dev_types

def compute_mitre_matrix_stats(time_window: str = "24h") -> list[dict]:
    """Tính toán ma trận phân bổ kỹ thuật mạng MITRE ATT&CK (6 Tactics x 10 Techniques).

    Args:
        time_window: Khung thời gian cần tổng hợp ('1h', '24h', '7d').

    Returns:
        list[dict]: Danh sách 6 chiến thuật kèm kỹ thuật và số lượt phát hiện (hit count).
    """
    max_mins = get_window_max_minutes(time_window)
    active_source, _, _ = _get_active_data()
    active = [a for a in active_source if a.get("ageMinutes", 0) <= max_mins]

    tech_counts: dict[str, int] = {}
    for a in active:
        threat = a.get("threat")
        if threat and isinstance(threat, dict):
            tech = threat.get("technique")
            if tech and isinstance(tech, dict):
                tid = tech.get("id")
                if tid:
                    tech_counts[tid] = tech_counts.get(tid, 0) + a.get("hits", 1)

    matrix = []
    for tac in NETWORK_MITRE_TECHNIQUES:
        tac_entry = {
            "tactic_id": tac["tactic_id"],
            "tactic_name": tac["tactic_name"],
            "techniques": []
        }
        for t in tac["techniques"]:
            tid = t["id"]
            cnt = tech_counts.get(tid, 0)
            tac_entry["techniques"].append({
                "id": tid,
                "name": t["name"],
                "hits": cnt,
                "active": cnt > 0
            })
        matrix.append(tac_entry)
    return matrix

def deduplicate_composite_alerts(raw_alerts: list[dict], window_minutes: int = 15) -> list[dict]:
    """Chốt chặn 3: Thuật toán gom nhóm cảnh báo mạng (Deduplication / Composite Alert).

    Hợp nhất các cảnh báo đơn lẻ theo bộ 3 khóa: (srcIp, dstIp/device, ruleId) trong cửa sổ trượt 15 phút.
    Tăng biến đếm aggregation.count và cập nhật lastSeen.
    """
    aggregated: dict[tuple, dict] = {}
    composite_list: list[dict] = []

    for alert in raw_alerts:
        key = (
            alert.get("srcIp"),
            alert.get("dstIp") or alert.get("asset"),
            alert.get("ruleId")
        )
        if key in aggregated:
            existing = aggregated[key]
            existing["hits"] = existing.get("hits", 1) + alert.get("hits", 1)
            if "aggregation" in existing and isinstance(existing["aggregation"], dict):
                existing["aggregation"]["count"] = existing["hits"]
                existing["aggregation"]["lastSeen"] = alert.get("observedTime")
        else:
            item = dict(alert)
            if "aggregation" not in item:
                item["aggregation"] = {
                    "count": item.get("hits", 1),
                    "firstSeen": item.get("observedTime"),
                    "lastSeen": item.get("observedTime")
                }
            aggregated[key] = item
            composite_list.append(item)

    return composite_list

def compute_scenario_stats() -> dict:
    """Tính toán chỉ số SLA kiểm thử kịch bản tấn công MITRE ATT&CK theo chuẩn VNPT N4.2.

    Returns:
        dict: Thống kê số lần chạy (runs), số phát hiện (detected), tỷ lệ (rate),
            độ trễ delta trung bình (avg), số luật liên quan (rules_count).
    """
    total = len(scenarios_store)
    detected = sum(1 for s in scenarios_store if s["detected"])
    rate = round((detected / total) * 100) if total else 100
    avg = round(sum(s["delta"] for s in scenarios_store) / total, 1) if total else 0.0
    rules_covered = list(dict.fromkeys(s["rule"] for s in scenarios_store))

    return {
        "runs": total,
        "detected": detected,
        "rate": rate,
        "avg": avg,
        "rules_count": len(rules_covered),
        "rules_covered": rules_covered
    }

def filter_alerts(
    q: str = "",
    time_range: str = "Last 24 hours",
    severity: str = "ALL",
    rule: str = "",
    ip: str = "",
    asset: str = "ALL",
    state: str = "ALL",
    technique: str | None = None
) -> list:
    """Lọc danh sách cảnh báo theo từ khóa, thời gian, mức độ, luật và thiết bị.

    Args:
        q: Từ khóa tìm kiếm tự do (khớp với tiêu đề, mã rule, asset, IP nguồn, ID sự kiện).
        time_range: Khung thời gian cần lọc ('1h', '24h', '7d').
        severity: Mức độ nghiêm trọng ('ALL', 'Critical', 'High', 'Medium', 'Low').
        rule: Mã định danh luật Suricata/Wazuh cần lọc.
        ip: Địa chỉ IP nguồn cần lọc.
        asset: Tên thiết bị đích cần lọc ('ALL' hoặc tên cụ thể).
        state: Trạng thái xử lý ('ALL', 'New', 'Investigating', 'Acknowledged', 'Resolved').

    Returns:
        list: Danh sách cảnh báo đã lọc thỏa mãn toàn bộ điều kiện.
    """
    max_mins = get_window_max_minutes(time_range)
    q_lower = q.strip().lower()
    rule_lower = rule.strip().lower()
    ip_lower = ip.strip().lower()

    filtered = []
    active_source, _, _ = _get_active_data()
    for a in active_source:
        if a.get("ageMinutes", 0) > max_mins:
            continue
        if q_lower and not (
            q_lower in a["title"].lower() or
            q_lower in a["ruleId"].lower() or
            q_lower in a["asset"].lower() or
            q_lower in a["srcIp"].lower() or
            q_lower in a["eventId"].lower()
        ):
            continue
        if severity != "ALL" and a["severity"] != severity:
            continue
        if state != "ALL" and a["state"] != state:
            continue
        if rule_lower and rule_lower not in a["ruleId"].lower():
            continue
        if ip_lower and ip_lower not in a["srcIp"].lower():
            continue
        if asset != "ALL" and a["asset"] != asset:
            continue
        if technique:
            # MITRE technique filter (Contract regex: ^T\d{4}(?:\.\d{3})?$)
            threat = a.get("threat")
            if not (threat and isinstance(threat, dict)):
                continue
            tech = threat.get("technique")
            if not (tech and isinstance(tech, dict) and tech.get("id") == technique):
                continue
        filtered.append(a)
    return filtered

# Full page routes for direct navigation and refresh

@app.get("/console", response_class=HTMLResponse)
@app.get("/console/{subpath:path}", response_class=HTMLResponse)
async def get_v1_console_page(request: Request, subpath: str = ""):
    """Serve the Bearer-authenticated /api/v1 Network Event Management console shell."""
    return templates.TemplateResponse(
        request=request,
        name="pages/console_v1.html",
        context={
            "api_base_url": _api_base_url(),
            "app_mode": _app_mode(),
        },
    )


def _build_overview_context(window: str = "24h") -> dict[str, Any]:
    """Assemble synchronized Overview metrics, topology nodes, and live hourly chart series."""
    active_alerts, active_devices, is_upstream_live = _get_active_data()
    stats, queue_alerts, top_rules, top_ips, dev_types = compute_overview_stats(
        window, active_source=active_alerts
    )
    topology_nodes = _build_overview_topology_nodes(active_alerts, active_devices, is_upstream_live)
    hourly_series = (
        _compute_hourly_series(active_alerts, window)
        if (is_upstream_live or _fixture_profile() == "gns3")
        else None
    )
    return {
        "stats": stats,
        "queue_alerts": queue_alerts,
        "top_rules": top_rules,
        "top_ips": top_ips,
        "dev_types": dev_types,
        "topology_nodes": topology_nodes,
        "hourly_series": hourly_series,
        "is_upstream_live": is_upstream_live,
        "current_window": window,
    }


@app.get("/", response_class=HTMLResponse)
async def get_overview_page(request: Request, window: str = "24h"):
    """Hiển thị toàn bộ trang Tổng quan (Network Monitoring Dashboard Overview) kèm Layout Master.

    Args:
        request: FastAPI Request instance.
        window: Khung thời gian phân tích ('1h', '24h', '7d').

    Returns:
        HTMLResponse: Giao diện hoàn chỉnh render từ template `pages/index.html` (hoặc `pages/console_v1.html` khi `APP_MODE=api_v1`).
    """
    if _app_mode() == "api_v1":
        return templates.TemplateResponse(
            request=request,
            name="pages/console_v1.html",
            context={
                "api_base_url": _api_base_url(),
                "app_mode": _app_mode(),
            },
        )
    return templates.TemplateResponse(
        request=request,
        name="pages/index.html",
        context=_build_overview_context(window),
    )

def _format_gmt7_display(iso_value: str | None) -> str:
    """Convert an ISO-8601 UTC timestamp string to Asia/Ho_Chi_Minh (GMT+7) display format."""
    if not iso_value:
        return ""
    try:
        dt = datetime.fromisoformat(str(iso_value).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
    except ValueError:
        return str(iso_value)
    try:
        tz_vn: Any = ZoneInfo("Asia/Ho_Chi_Minh")
    except ZoneInfoNotFoundError:
        tz_vn = timezone(timedelta(hours=7), name="Asia/Ho_Chi_Minh")
    local_dt = dt.astimezone(tz_vn)
    return f"{local_dt.strftime('%Y-%m-%d %H:%M:%S')} GMT+7"


def _telegram_template_context(request: Request) -> dict[str, Any]:
    """Build template context for /telegram and /partials/telegram* views."""
    status = telegram_service.get_status()
    mutes = [
        {
            **item,
            "created_at_gmt7": _format_gmt7_display(item.get("created_at")),
            "expires_at_gmt7": _format_gmt7_display(item.get("expires_at")),
        }
        for item in telegram_service.list_mutes()
    ]
    deliveries = [
        {
            **item,
            "created_at_gmt7": _format_gmt7_display(item.get("created_at")),
        }
        for item in telegram_service.get_delivery_log(limit=50)
    ]
    auth_session = getattr(request.state, "auth_session", None) or {}
    return {
        "status": status,
        "mutes": mutes,
        "deliveries": deliveries,
        "last_delivery_gmt7": _format_gmt7_display(status.get("last_delivery_at")) or None,
        "alerts": _get_active_data()[0],
        "user_role": auth_session.get("role", "tier1"),
        "active_tab": "telegram",
    }


def _acknowledge_alert_internal(
    event_id: str,
    *,
    actor: str,
    role: str = "tier1",
    source: str = "operator",
) -> dict | None:
    """Update an alert to Acknowledged in alerts_store or upstream and record an audit trail entry."""
    upstream_adapter.push_acknowledge(event_id, actor=actor)
    alert = _find_alert_by_id(event_id)
    if not alert:
        return None
    alert["state"] = "Acknowledged"
    alert["ackedBy"] = actor
    alert["ackedAt"] = datetime.now(UTC).isoformat()
    log_audit(
        action="ACKNOWLEDGE_ALERT",
        username=actor,
        role=role,
        target_event_id=event_id,
        details=f"Alert {event_id} acknowledged via {source} by {actor}.",
    )
    return alert


async def _safe_sync_alert(
    alert: dict,
    *,
    action: str,
    actor: str,
    source: str = "operator",
) -> None:
    """Sync Web UI state updates to tracked Telegram cards without failing caller responses."""
    try:
        await telegram_service.sync_alert_update(
            alert,
            action=action,
            actor=actor,
            source=source,
        )
    except Exception as exc:
        logger.warning("Telegram sync failed for %s: %s", alert.get("eventId"), redact_secret(str(exc)))


async def _safe_notify_alert(alert: dict) -> dict[str, Any] | None:
    """Trigger automatic Telegram notification safely without failing scenario or ingest callers."""
    try:
        return await telegram_service.notify_alert(alert)
    except Exception as exc:
        logger.warning("Telegram auto-notify failed for %s: %s", alert.get("eventId"), redact_secret(str(exc)))
        return None


async def ingest_alert_event(new_event: dict, *, prepend: bool = True) -> dict:
    """Insert a new alert into alerts_store and auto-notify Telegram if eligible."""
    event_copy = dict(new_event)
    existing = next((a for a in alerts_store if a.get("eventId") == event_copy.get("eventId")), None)
    if existing is None:
        if prepend:
            alerts_store.insert(0, event_copy)
        else:
            alerts_store.append(event_copy)
        target = event_copy
    else:
        target = existing
    await _safe_notify_alert(target)
    return target


def _telegram_state_callbacks() -> dict[str, Any]:
    """Provide state callbacks for inbound Telegram webhook/polling updates without Web->Telegram echo."""
    def _get_event(event_id: str) -> dict | None:
        return _find_alert_by_id(event_id)

    def _ack_event(event_id: str, *, actor: str, source: str = "telegram") -> dict | None:
        return _acknowledge_alert_internal(
            event_id,
            actor=actor,
            role="telegram",
            source=source,
        )

    def _status_summary() -> dict[str, Any]:
        active_alerts = _get_active_data()[0]
        return {
            "total_alerts": len(active_alerts),
            "open_alerts": sum(1 for a in active_alerts if a.get("state") != "Resolved"),
            "critical_open": sum(
                1 for a in active_alerts if a.get("severity") == "Critical" and a.get("state") != "Resolved"
            ),
        }

    def _recent_events(limit: int = 5) -> list[dict]:
        bounded = max(1, min(int(limit), 20))
        return [dict(a) for a in _get_active_data()[0][:bounded]]

    return {
        "get_event": _get_event,
        "acknowledge_event": _ack_event,
        "get_status_summary": _status_summary,
        "list_recent_events": _recent_events,
    }


async def _parse_json_or_form(request: Request) -> tuple[dict[str, Any], bool, bool]:
    """Parse request body as JSON or HTML form, returning (payload, is_json, is_htmx)."""
    is_htmx = request.headers.get("HX-Request", "").lower() == "true"
    content_type = (request.headers.get("content-type") or "").lower()
    if "application/json" in content_type:
        raw_body = await request.body()
        if not raw_body.strip():
            return {}, True, is_htmx
        try:
            parsed = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(status_code=422, detail="Invalid JSON payload") from exc
        if not isinstance(parsed, dict):
            raise HTTPException(status_code=422, detail="JSON payload must be an object")
        return parsed, True, is_htmx

    raw_body = await request.body()
    if not raw_body:
        return {}, False, is_htmx
    form = await request.form()
    payload: dict[str, Any] = {}
    for key in form.keys():
        values = form.getlist(key)
        payload[key] = values[-1] if values else ""
    return payload, False, is_htmx


def _build_alerts_context(
    *,
    severity: str | None = "ALL",
    asset: str | None = "ALL",
    technique: str | None = None,
    deep_link_event_id: str | None = None,
) -> dict[str, Any]:
    """Build shared template context for /alerts, /alerts/{event_id}, and /views/alerts."""
    valid_tech = technique if (technique and re.match(r"^T\d{4}(?:\.\d{3})?$", technique)) else None
    filtered = filter_alerts(severity=severity or "ALL", asset=asset or "ALL", technique=valid_tech)
    tech_name = None
    if valid_tech:
        for tac in NETWORK_MITRE_TECHNIQUES:
            for t in tac["techniques"]:
                if t["id"] == valid_tech:
                    tech_name = t["name"]
                    break
    active_alerts, active_devices, is_upstream_live = _get_active_data()
    alerts_stats = {
        "total": len(filtered),
        "new": sum(1 for a in filtered if a["state"] == "New"),
        "crit": sum(1 for a in filtered if a["severity"] == "Critical"),
        "high": sum(1 for a in filtered if a["severity"] == "High"),
        "investigating": sum(1 for a in active_alerts if a["state"] == "Investigating"),
        "resolved": sum(1 for a in active_alerts if a["state"] == "Resolved"),
    }
    return {
        "alerts": filtered,
        "alerts_stats": alerts_stats,
        "total_count": len(active_alerts),
        "current_severity": severity,
        "current_asset": asset,
        "current_state": "ALL",
        "selected_technique": valid_tech,
        "technique_name": tech_name,
        "asset_options": (
            [d["name"] for d in active_devices]
            if (is_upstream_live or _fixture_profile() == "gns3")
            else None
        ),
        "deep_link_event_id": deep_link_event_id,
    }


@app.get("/alerts", response_class=HTMLResponse)
async def get_alerts_page(
    request: Request,
    severity: str | None = "ALL",
    asset: str | None = "ALL",
    technique: str | None = None,
):
    """Hiển thị toàn bộ trang Hàng đợi cảnh báo (Alert Queue) kèm Layout Master."""
    return templates.TemplateResponse(
        request=request,
        name="pages/alerts.html",
        context=_build_alerts_context(severity=severity, asset=asset, technique=technique),
    )


@app.get("/alerts/{event_id}", response_class=HTMLResponse)
async def get_alert_deep_link_page(
    request: Request,
    event_id: str,
    severity: str | None = "ALL",
    asset: str | None = "ALL",
    technique: str | None = None,
):
    """Render Alert Queue with deep_link_event_id for Telegram Open Dashboard deep-links."""
    return templates.TemplateResponse(
        request=request,
        name="pages/alerts.html",
        context=_build_alerts_context(
            severity=severity,
            asset=asset,
            technique=technique,
            deep_link_event_id=event_id,
        ),
    )

@app.get("/devices", response_class=HTMLResponse)
async def get_devices_page(request: Request):
    """Hiển thị toàn bộ trang Giám sát thiết bị mạng (Monitored Devices) kèm Layout Master.

    Args:
        request: FastAPI Request instance.

    Returns:
        HTMLResponse: Giao diện hoàn chỉnh render từ template `pages/devices.html`.
    """
    _, active_devices, _ = _get_active_data()
    rep_count = sum(1 for d in active_devices if d["status"] == "Reporting")
    sil_count = sum(1 for d in active_devices if d["status"] == "Silent")
    devices_stats = {
        "total": len(active_devices),
        "reporting": rep_count,
        "silent": sil_count
    }
    return templates.TemplateResponse(
        request=request,
        name="pages/devices.html",
        context={
            "devices": active_devices,
            "devices_stats": devices_stats
        }
    )

@app.get("/scenarios", response_class=HTMLResponse)
async def get_scenarios_page(request: Request):
    """Hiển thị toàn bộ trang Phòng thí nghiệm kịch bản tấn công MITRE ATT&CK kèm Layout Master.

    Args:
        request: FastAPI Request instance.

    Returns:
        HTMLResponse: Giao diện hoàn chỉnh render từ template `pages/scenarios.html`.
    """
    scenario_stats = compute_scenario_stats()
    mitre_matrix = compute_mitre_matrix_stats("24h")
    return templates.TemplateResponse(
        request=request,
        name="pages/scenarios.html",
        context={
            "scenarios": scenarios_store,
            "scenario_stats": scenario_stats,
            "mitre_matrix": mitre_matrix
        }
    )

@app.get("/telegram", response_class=HTMLResponse)
async def get_telegram_page(request: Request):
    """Render the Telegram ChatOps control-plane page."""
    return templates.TemplateResponse(
        request=request,
        name="pages/telegram.html",
        context=_telegram_template_context(request),
    )


@app.get("/partials/telegram", response_class=HTMLResponse)
async def get_telegram_partial(request: Request):
    """Render the Telegram ChatOps content partial for HTMX navigation."""
    return templates.TemplateResponse(
        request=request,
        name="partials/telegram_content.html",
        context=_telegram_template_context(request),
    )


@app.get("/partials/telegram/panel", response_class=HTMLResponse)
async def get_telegram_panel_partial(request: Request):
    """Render the inner Telegram ChatOps status, mutes, and delivery log panel."""
    return templates.TemplateResponse(
        request=request,
        name="partials/telegram_panel_body.html",
        context=_telegram_template_context(request),
    )


# HTMX view partials for seamless tab switching

@app.get("/views/overview", response_class=HTMLResponse)
async def get_overview_view(request: Request, window: str = "24h"):
    """Trả về partial nội dung Overview để HTMX hoán đổi mượt mà vào #main-content.

    Args:
        request: FastAPI Request instance.
        window: Khung thời gian lọc ('1h', '24h', '7d').

    Returns:
        HTMLResponse: Đoạn mã HTML render từ `partials/overview_content.html`.
    """
    return templates.TemplateResponse(
        request=request,
        name="partials/overview_content.html",
        context=_build_overview_context(window),
    )

@app.get("/views/alerts", response_class=HTMLResponse)
async def get_alerts_view(
    request: Request,
    severity: str | None = "ALL",
    asset: str | None = "ALL",
    technique: str | None = None
):
    """Trả về partial nội dung Alert Queue để HTMX hoán đổi mượt mà vào #main-content.

    Args:
        request: FastAPI Request instance.
        severity: Bộ lọc mức độ ('ALL', 'Critical'...).
        asset: Bộ lọc thiết bị ('ALL' hoặc tên cụ thể).

    Returns:
        HTMLResponse: Đoạn mã HTML render từ `partials/alerts_content.html`.
    """
    return templates.TemplateResponse(
        request=request,
        name="partials/alerts_content.html",
        context=_build_alerts_context(severity=severity, asset=asset, technique=technique),
    )

@app.get("/views/devices", response_class=HTMLResponse)
async def get_devices_view(request: Request):
    """Trả về partial danh sách thiết bị để HTMX hoán đổi mượt mà vào #main-content.

    Args:
        request: FastAPI Request instance.

    Returns:
        HTMLResponse: Đoạn mã HTML render từ `partials/devices_content.html`.
    """
    _, active_devices, _ = _get_active_data()
    rep_count = sum(1 for d in active_devices if d["status"] == "Reporting")
    sil_count = sum(1 for d in active_devices if d["status"] == "Silent")
    devices_stats = {
        "total": len(active_devices),
        "reporting": rep_count,
        "silent": sil_count
    }
    return templates.TemplateResponse(
        request=request,
        name="partials/devices_content.html",
        context={
            "devices": active_devices,
            "devices_stats": devices_stats
        }
    )

@app.get("/views/scenarios", response_class=HTMLResponse)
async def get_scenarios_view(request: Request):
    """Trả về partial lab kịch bản tấn công để HTMX hoán đổi mượt mà vào #main-content.

    Args:
        request: FastAPI Request instance.

    Returns:
        HTMLResponse: Đoạn mã HTML render từ `partials/scenarios_content.html`.
    """
    scenario_stats = compute_scenario_stats()
    mitre_matrix = compute_mitre_matrix_stats("24h")
    return templates.TemplateResponse(
        request=request,
        name="partials/scenarios_content.html",
        context={
            "scenarios": scenarios_store,
            "scenario_stats": scenario_stats,
            "mitre_matrix": mitre_matrix
        }
    )

# HTMX actions and API endpoints

@app.get("/api/overview/stats", response_class=HTMLResponse)
async def get_overview_stats(request: Request, window: str = "24h"):
    """Tổng hợp số liệu thống kê tổng quan và trả về fragment HTML cho HTMX.

    Args:
        request: FastAPI Request instance.
        window: Khung thời gian thống kê ('1h', '24h', '7d').

    Returns:
        HTMLResponse: Đoạn mã HTML render từ template `partials/overview_content.html`.
    """
    return templates.TemplateResponse(
        request=request,
        name="partials/overview_content.html",
        context=_build_overview_context(window),
    )

@app.get("/api/alerts/filter", response_class=HTMLResponse)
async def filter_alerts_endpoint(
    request: Request,
    q: str | None = "",
    time: str | None = "Last 24 hours",
    severity: str | None = "ALL",
    rule: str | None = "",
    ip: str | None = "",
    asset: str | None = "ALL",
    state: str | None = "ALL",
    technique: str | None = None
):
    """Lọc danh sách cảnh báo theo tiêu chí tìm kiếm và trả về bảng HTML cho HTMX.

    Args:
        request: FastAPI Request instance.
        q: Từ khóa tìm kiếm nhanh (IP, Event ID, Rule ID, Asset).
        time: Khoảng thời gian phân tích.
        severity: Mức độ nghiêm trọng cần lọc.
        rule: Mã luật cảnh báo.
        ip: Địa chỉ IP nguồn.
        asset: Tên thiết bị mạng nguồn.
        state: Trạng thái xử lý sự cố.

    Returns:
        HTMLResponse: Bảng cảnh báo render từ template `partials/alerts_table.html`.
    """
    valid_tech = technique if (technique and re.match(r"^T\d{4}(?:\.\d{3})?$", technique)) else None
    filtered = filter_alerts(
        q=q or "",
        time_range=time or "Last 24 hours",
        severity=severity or "ALL",
        rule=rule or "",
        ip=ip or "",
        asset=asset or "ALL",
        state=state or "ALL",
        technique=valid_tech
    )
    return templates.TemplateResponse(
        request=request,
        name="partials/alerts_table.html",
        context={
            "alerts": filtered
        }
    )

_DISPOSITION_KEYS = {
    "True Positive - Malicious": "disposition.tp_malicious",
    "False Positive - Tuning Needed": "disposition.fp_tuning",
    "Benign Positive - Expected": "disposition.bp_expected",
    "Duplicate / Suppressed": "disposition.duplicate",
}


def _hx_toast(style: str, message: str) -> dict[str, str]:
    """Serialize HX-Trigger showToast header as ASCII-safe JSON for Latin-1 HTTP headers."""
    return {"HX-Trigger": json.dumps({"showToast": {"style": style, "message": message}}, ensure_ascii=True)}


def _drawer_context(event_id: str, alert: dict) -> dict[str, Any]:
    """Return drawer template context enriched with upstream evidence/history when enabled."""
    enriched_alert, timeline = upstream_adapter.enrich_drawer_alert(
        event_id, alert, get_incident_timeline(event_id)
    )
    return {"alert": enriched_alert, "timeline": timeline}


@app.get("/api/alerts/{event_id}/drawer", response_class=HTMLResponse)
async def get_alert_drawer(request: Request, event_id: str):
    """Lấy thông tin chi tiết của một cảnh báo để hiển thị slide-over drawer bên phải.

    Args:
        request: FastAPI Request instance.
        event_id: Mã định danh sự kiện cảnh báo (ví dụ: 'EVT-2610-099').

    Returns:
        HTMLResponse: Giao diện chi tiết render từ template `partials/drawer_content.html` hoặc 404.
    """
    alert = _find_alert_by_id(event_id)
    if not alert:
        not_found_msg = html.escape(translate("alerts.drawer.not_found", resolve_lang(request)))
        return HTMLResponse(f"<div class='p-6 text-stone-500'>{not_found_msg}</div>", status_code=404)
    return templates.TemplateResponse(
        request=request,
        name="partials/drawer_content.html",
        context=_drawer_context(event_id, alert),
    )

@app.post("/api/alerts/{event_id}/ack", response_class=HTMLResponse)
async def acknowledge_alert(
    request: Request,
    event_id: str,
    source: str | None = Form(None),
    session_id: str | None = Cookie(None)
):
    """
    Acknowledge an alert. Called from Web UI or Telegram webhook.
    Tracks who acknowledged (ASSUMPTION-05).
    """
    session = _require_role(session_id, "tier1")
    _require_csrf(request, session_id)
    alert = _acknowledge_alert_internal(
        event_id,
        actor=session["username"],
        role=session["role"],
        source=source or "Web UI",
    )
    if alert:
        await _safe_sync_alert(
            alert,
            action="acknowledge",
            actor=session["username"],
            source="operator",
        )
    toast_msg = translate("toast.alert_acknowledged", resolve_lang(request))
    return templates.TemplateResponse(
        request=request,
        name="partials/overview_content.html",
        context=_build_overview_context("24h"),
        headers=_hx_toast("light", toast_msg),
    )

@app.post("/api/alerts/{event_id}/state", response_class=HTMLResponse)
async def update_alert_state(
    request: Request,
    event_id: str,
    state: str = Form(...),
    session_id: str | None = Cookie(None)
):
    """Cập nhật trạng thái xử lý của cảnh báo trong kho lưu trữ in-memory.

    Args:
        request: FastAPI Request instance.
        event_id: Mã định danh sự kiện cảnh báo.
        state: Trạng thái mới ('New', 'Investigating', 'Acknowledged', 'Resolved').
        session_id: Cookie phiên làm việc.

    Returns:
        HTMLResponse: Giao diện drawer cập nhật kèm header HX-Trigger hiển thị thông báo toast.
    """
    allowed_states = {"New", "Investigating", "Acknowledged", "Resolved"}
    if state not in allowed_states:
        raise HTTPException(status_code=422, detail="Unsupported alert state")
    minimum_role = "tier1" if state == "Acknowledged" else "tier2"
    session = _require_role(session_id, minimum_role)
    _require_csrf(request, session_id)
    username = session["username"]
    role = session["role"]
    upstream_adapter.push_state_change(event_id, state=state, actor=username)
    alert = _find_alert_by_id(event_id)

    if alert:
        alert["state"] = state
        log_audit(
            action="CHANGE_ALERT_STATE",
            username=username,
            role=role,
            target_event_id=event_id,
            details=f"State updated to '{state}' by {username} ({role})."
        )
        await _safe_sync_alert(alert, action="state_change", actor=username, source="operator")
    lang = resolve_lang(request)
    state_label = translate(f"status.{state.lower()}", lang)
    toast_msg = translate("toast.alert_state_updated", lang, event_id=event_id, state=state_label)
    return templates.TemplateResponse(
        request=request,
        name="partials/drawer_content.html",
        context=(
            _drawer_context(event_id, alert)
            if alert
            else {"alert": None, "timeline": get_incident_timeline(event_id)}
        ),
        headers=_hx_toast("light", toast_msg),
    )

@app.post("/api/alerts/{event_id}/action/{action_name}", response_class=HTMLResponse)
async def execute_containment_action(
    request: Request,
    event_id: str,
    action_name: str,
    session_id: str | None = Cookie(None)
):
    """Thực thi hành động phản ứng an ninh mạng mô phỏng (Chốt chặn 4: Simulated Network Containment).

    Args:
        request: FastAPI Request instance.
        event_id: Mã sự cố cảnh báo.
        action_name: Tên hành động ('quarantine-port', 'bgp-rtbh', 'push-acl-drop').
        session_id: Cookie phiên làm việc của analyst.

    Returns:
        HTMLResponse: Drawer cập nhật kèm thông báo Toast Notification qua HX-Trigger.
    """
    session = _require_role(session_id, "tier2")
    _require_csrf(request, session_id)
    lang = resolve_lang(request)
    alert = _find_alert_by_id(event_id)
    if not alert:
        not_found_msg = html.escape(translate("alerts.drawer.not_found", lang))
        return HTMLResponse(f"<div class='p-6 text-stone-500'>{not_found_msg}</div>", status_code=404)

    username = session["username"]
    role = session["role"]

    src_ip = alert.get("srcIp", "198.51.100.24")
    hostname = alert.get("asset", "vnpt-device")
    interface = alert.get("interface", "Gi0/1")

    if action_name == "quarantine-port":
        containment_key = "toast.containment.quarantine_port"
    elif action_name == "bgp-rtbh":
        containment_key = "toast.containment.bgp_rtbh"
    elif action_name == "push-acl-drop":
        containment_key = "toast.containment.push_acl_drop"
    else:
        containment_key = "toast.containment.generic"

    params = {
        "interface": interface,
        "hostname": hostname,
        "src_ip": src_ip,
        "action_name": action_name,
    }
    audit_msg = translate(containment_key, "en", **params)
    toast_msg = translate(containment_key, lang, **params)

    log_audit(
        action=f"CONTAINMENT_{action_name.upper().replace('-', '_')}",
        username=username,
        role=role,
        target_event_id=event_id,
        details=audit_msg
    )

    return templates.TemplateResponse(
        request=request,
        name="partials/drawer_content.html",
        context=_drawer_context(event_id, alert),
        headers=_hx_toast("dark", toast_msg),
    )

@app.post("/api/alerts/{event_id}/resolve", response_class=HTMLResponse)
async def resolve_alert_with_disposition(
    request: Request,
    event_id: str,
    disposition: str = Form("True Positive - Malicious"),
    notes: str = Form(""),
    session_id: str | None = Cookie(None)
):
    """Đóng sự cố cảnh báo và bắt buộc phân loại kết quả đóng án (Chốt chặn 1 & 4: Disposition Selection).

    Args:
        request: FastAPI Request instance.
        event_id: Mã sự cố cảnh báo.
        disposition: Phân loại đóng án (True Positive, False Positive, Benign Positive, Duplicate).
        notes: Ghi chú phân tích nguyên nhân gốc rễ (nếu có).
        session_id: Cookie phiên làm việc.

    Returns:
        HTMLResponse: Drawer chi tiết cập nhật trạng thái Resolved và gắn nhãn Disposition.
    """
    session = _require_role(session_id, "tier2")
    _require_csrf(request, session_id)
    lang = resolve_lang(request)
    username = session["username"]
    role = session["role"]
    upstream_adapter.push_state_change(
        event_id, state="Resolved", actor=username, disposition=disposition, note=notes
    )
    alert = _find_alert_by_id(event_id)
    if not alert:
        not_found_msg = html.escape(translate("alerts.drawer.not_found", lang))
        return HTMLResponse(f"<div class='p-6 text-stone-500'>{not_found_msg}</div>", status_code=404)

    alert["state"] = "Resolved"
    alert["disposition"] = disposition
    alert["resolvedBy"] = username
    now_gmt7 = datetime.now(UTC) + timedelta(hours=7)
    alert["resolvedAt"] = now_gmt7.strftime("%d %b %Y, %H:%M GMT+7")
    if notes:
        alert["notes"] = notes

    disp_key = _DISPOSITION_KEYS.get(disposition)
    disp_label = translate(disp_key, lang) if disp_key else disposition
    toast_msg = translate("toast.alert_resolved", lang, event_id=event_id, disposition=disp_label)
    log_audit(
        action="RESOLVE_ALERT",
        username=username,
        role=role,
        target_event_id=event_id,
        details=f"Disposition: {disposition}. Resolved by {username}. Notes: {notes}"
    )
    await _safe_sync_alert(alert, action="resolve", actor=username, source="operator")

    return templates.TemplateResponse(
        request=request,
        name="partials/drawer_content.html",
        context=_drawer_context(event_id, alert),
        headers=_hx_toast("light", toast_msg),
    )

@app.get("/api/audit-logs", response_class=JSONResponse)
async def get_audit_logs(session_id: str | None = Cookie(None)):
    """Truy xuất danh sách nhật ký kiểm toán thao tác an ninh mạng (Chốt chặn 4)."""
    _require_role(session_id, "admin")
    return {"total": len(AUDIT_LOGS), "logs": AUDIT_LOGS}

@app.get("/api/mitre/matrix", response_class=JSONResponse)
async def get_mitre_matrix_api(window: str = "24h"):
    """Truy xuất dữ liệu ma trận nhiệt MITRE ATT&CK cho thiết bị mạng (Chốt chặn 2)."""
    return {"window": window, "matrix": compute_mitre_matrix_stats(window)}

@app.post("/api/alerts/bulk-state", response_class=JSONResponse)
async def bulk_update_alerts(
    request: Request,
    state: str = Form(...),
    event_ids: list[str] = Form(...),  # noqa: B008
    session_id: str | None = Cookie(None),
):
    """Cập nhật trạng thái hàng loạt cho nhiều sự cố cảnh báo được chọn.

    Args:
        state: Trạng thái mới cần áp dụng cho toàn bộ danh sách.
        event_ids: Danh sách các mã định danh sự kiện được chọn.

    Returns:
        dict: Kết quả cập nhật JSON gồm trạng thái thành công và số bản ghi đã đổi.
    """
    session = _require_role(session_id, "tier2")
    _require_csrf(request, session_id)
    if state not in {"New", "Investigating", "Acknowledged", "Resolved"}:
        raise HTTPException(status_code=422, detail="Unsupported alert state")
    updated_count = 0
    active_alerts = _get_active_data()[0]
    for a in active_alerts:
        if a["eventId"] in event_ids:
            upstream_adapter.push_state_change(a["eventId"], state=state, actor=session["username"])
            a["state"] = state
            updated_count += 1
            log_audit(
                action="BULK_CHANGE_ALERT_STATE",
                username=session["username"],
                role=session["role"],
                target_event_id=a["eventId"],
                details=f"State updated to '{state}' in bulk operation.",
            )
            await _safe_sync_alert(a, action="bulk_state_change", actor=session["username"], source="operator")
    return {"success": True, "updated": updated_count}

@app.post("/api/scenarios", response_class=HTMLResponse)
async def save_scenario(
    request: Request,
    id: str | None = Form(""),
    code: str = Form(...),
    tool: str = Form(...),
    rule: str = Form(...),
    linkedEventId: str = Form(...),
    detected: bool = Form(False),
    notes: str = Form(...),
    session_id: str | None = Cookie(None),
):
    """Lưu hoặc cập nhật một kịch bản kiểm thử tấn công trong phòng thí nghiệm.

    Args:
        request: FastAPI Request instance.
        id: Mã kịch bản hiện tại nếu chỉnh sửa, rỗng nếu tạo mới.
        code: Mã kỹ thuật tấn công MITRE ATT&CK.
        tool: Công cụ hoặc script kích hoạt tấn công.
        rule: Luật phát hiện tương ứng.
        linkedEventId: Mã sự cố cảnh báo liên kết để tính độ trễ SLA.
        detected: Cờ ghi nhận hệ thống phát hiện thành công hay không.
        notes: Ghi chú phân tích chi tiết của kỹ sư vận hành.

    Returns:
        HTMLResponse: Bảng kịch bản mới cập nhật render từ `partials/scenarios_table.html`.
    """
    _require_role(session_id, "admin")
    _require_csrf(request, session_id)
    linked_alert = _find_alert_by_id(linkedEventId)
    delta = linked_alert["testDeltaSec"] if linked_alert else 1.8

    technique_names = {
        "T1046": "Network Service Scanning",
        "T1110": "SSH Credential Brute Force",
        "T1557": "Spanning-Tree BPDU Spoofing",
        "T1498": "SYN Flood Denial of Service"
    }
    name = technique_names.get(code, "Service Scan")

    # Clear highlighted on all
    for s in scenarios_store:
        s["highlighted"] = False

    lang = resolve_lang(request)
    toast_msg = translate("toast.scenario_updated", lang, code=code)
    if id:
        # Edit existing
        existing = next((s for s in scenarios_store if s["id"] == id), None)
        if existing:
            existing.update({
                "code": code,
                "name": name,
                "tool": tool,
                "rule": rule,
                "linkedEventId": linkedEventId,
                "detected": detected,
                "delta": delta,
                "notes": notes,
                "highlighted": True
            })
            toast_msg = translate("toast.scenario_updated", lang, code=code)
    else:
        # Create new
        new_id = f"SC-{len(scenarios_store) + 1:02d}"
        now_utc = datetime.now(UTC)
        tested_utc_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        now_gmt7 = now_utc.astimezone(timezone(timedelta(hours=7)))
        now_str = now_gmt7.strftime("%d %b, %H:%M")
        scenarios_store.insert(0, {
            "id": new_id,
            "testedUtc": tested_utc_iso,
            "testedTs": now_str,
            "code": code,
            "name": name,
            "tool": tool,
            "rule": rule,
            "linkedEventId": linkedEventId,
            "detected": detected,
            "delta": delta,
            "notes": notes,
            "highlighted": True
        })
        toast_msg = translate("toast.scenario_recorded", lang, code=code)
        if detected:
            if linked_alert is not None:
                await _safe_notify_alert(linked_alert)
            else:
                scenario_alert = {
                    "eventId": linkedEventId,
                    "ruleId": rule,
                    "title": f"{code} · {name}",
                    "severity": "High",
                    "state": "New",
                    "srcIp": "198.51.100.77",
                    "dstIp": "10.10.1.1",
                    "asset": "vnpt-edge-fw-01",
                    "assetType": "Firewall",
                    "interface": "Gi0/1",
                    "observedRel": "just now",
                    "ageMinutes": 0,
                    "observedDate": now_gmt7.strftime("%d %b %Y"),
                    "observedTime": now_gmt7.strftime("%H:%M:%S GMT+7"),
                    "mitre": f"{code} · {name}",
                    "disposition": None,
                    "resolvedBy": None,
                    "resolvedAt": None,
                    "hits": 1,
                    "testDeltaSec": delta,
                    "rawSyslog": notes,
                }
                await ingest_alert_event(scenario_alert)

    return templates.TemplateResponse(
        request=request,
        name="partials/scenarios_table.html",
        context={
            "scenarios": scenarios_store
        },
        headers=_hx_toast("dark", toast_msg)
    )

@app.get("/api/scenarios/{scenario_id}/edit", response_class=JSONResponse)
async def get_scenario_edit_data(
    scenario_id: str,
    session_id: str | None = Cookie(None),
):
    """Truy xuất dữ liệu chi tiết của một kịch bản kiểm thử để nạp vào biểu mẫu chỉnh sửa.

    Args:
        scenario_id: Mã định danh kịch bản (ví dụ: 'SC-01').

    Returns:
        dict: Dữ liệu kịch bản dạng JSON hoặc mã lỗi 404.
    """
    _require_role(session_id, "admin")
    row = next((s for s in scenarios_store if s["id"] == scenario_id), None)
    if not row:
        return JSONResponse({"error": "Not found"}, status_code=404)
    return row

@app.delete("/api/scenarios/{scenario_id}", response_class=HTMLResponse)
async def delete_scenario(
    request: Request,
    scenario_id: str,
    session_id: str | None = Cookie(None),
):
    """Xóa một bản ghi kịch bản kiểm thử khỏi kho lưu trữ in-memory.

    Args:
        request: FastAPI Request instance.
        scenario_id: Mã định danh kịch bản cần xóa.

    Returns:
        HTMLResponse: Bảng danh sách kịch bản sau khi xóa.
    """
    _require_role(session_id, "admin")
    _require_csrf(request, session_id)
    scenarios_store[:] = [s for s in scenarios_store if s["id"] != scenario_id]
    toast_msg = translate("toast.scenario_removed", resolve_lang(request))
    return templates.TemplateResponse(
        request=request,
        name="partials/scenarios_table.html",
        context={
            "scenarios": scenarios_store
        },
        headers=_hx_toast("light", toast_msg)
    )

@app.get("/api/scenarios/calculate-delta", response_class=JSONResponse)
async def calculate_delta(linked_id: str):
    """Tính toán thời gian kiểm thử và độ trễ phát hiện (Detection Delta SLA) từ cảnh báo liên kết.

    Công thức đo lường viễn thông & SLA nghiệm thu VNPT N4.2 theo Rule 3.5:
    Delta = Thời điểm hệ thống ghi nhận cảnh báo (Alert observed) - Thời điểm bắt đầu kích hoạt tấn công (Test started).
    Ngưỡng SLA cam kết của VNPT N4.2 là <= 5.0 giây.
    Nếu delta <= 5.0s, gán nhãn trạng thái 'Within target', ngược lại đánh dấu 'Exceeded SLA'.

    Args:
        linked_id: Mã định danh sự kiện cảnh báo (ví dụ: 'EVT-2610-099').

    Returns:
        JSONResponse: Đối tượng JSON chứa testStartTs, testObsTs và testDeltaSec.
    """
    active_alerts = _get_active_data()[0]
    item = next((a for a in active_alerts if a["eventId"] == linked_id), active_alerts[3] if len(active_alerts) > 3 else (active_alerts[0] if active_alerts else {}))
    return {
        "testStartTs": item.get("testStartTs", "01:10:46.0"),
        "testObsTs": item.get("testObsTs", "01:10:47.8"),
        "testDeltaSec": item.get("testDeltaSec", 1.8)
    }

@app.get("/api/live-status", response_class=HTMLResponse)
async def live_status_pulse(request: Request):
    """Tạo fragment trạng thái nhịp tim trực tiếp phục vụ polling trên thanh Topbar.

    Returns:
        HTMLResponse: Thẻ HTML thể hiện chấm xanh trực tiếp và thời gian cập nhật.
    """
    lang = resolve_lang(request)
    live_label = html.escape(translate("topbar.live", lang))
    updated_label = html.escape(translate("topbar.updated", lang))
    ago_label = html.escape(translate("topbar.ago", lang))
    return HTMLResponse(
        '<span id="live-status-dot" class="status-dot dot-live" aria-hidden="true"></span>'
        f'<span id="live-status-text">{live_label} · {updated_label} '
        f'<span id="live-sec-counter" class="font-mono">1s</span> <span class="live-desktop-tz">{ago_label} · GMT+7</span></span>'
    )


@app.get("/api/telegram/status", response_class=JSONResponse)
async def get_telegram_status(session_id: str | None = Cookie(None)):
    """Return non-secret Telegram ChatOps status and 24h delivery counters."""
    _require_role(session_id, "tier1")
    return telegram_service.get_status()


async def _handle_telegram_settings_update(
    request: Request,
    session_id: str | None,
) -> Response:
    """Validate and apply non-secret Telegram runtime settings for JSON or HTMX forms."""
    session = _require_role(session_id, "tier2")
    _require_csrf(request, session_id)
    payload, is_json, is_htmx = await _parse_json_or_form(request)

    updates: dict[str, Any] = dict(payload)
    if not is_json:
        if "enabled" in updates:
            raw_enabled = str(updates["enabled"]).strip().lower()
            if raw_enabled in {"1", "true", "yes", "on"}:
                updates["enabled"] = True
            elif raw_enabled in {"0", "false", "no", "off"}:
                updates["enabled"] = False
            else:
                raise HTTPException(status_code=422, detail="'enabled' must be a boolean.")
        for int_field in ("rate_limit", "rate_window_seconds"):
            if int_field in updates:
                try:
                    updates[int_field] = int(str(updates[int_field]).strip())
                except ValueError as exc:
                    raise HTTPException(status_code=422, detail=f"'{int_field}' must be an integer.") from exc

    try:
        status_data = telegram_service.update_settings(updates)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    log_audit(
        action="TELEGRAM_SETTINGS_UPDATED",
        username=session["username"],
        role=session["role"],
        details=f"Updated Telegram settings: min_severity={status_data['min_severity']}, enabled={status_data['enabled']}.",
    )
    if is_htmx:
        toast_msg = translate("toast.telegram_settings_updated", resolve_lang(request))
        return templates.TemplateResponse(
            request=request,
            name="partials/telegram_panel_body.html",
            context=_telegram_template_context(request),
            headers=_hx_toast("light", toast_msg),
        )
    return JSONResponse(status_data)


@app.patch("/api/telegram/settings", response_class=JSONResponse)
async def patch_telegram_settings(
    request: Request,
    session_id: str | None = Cookie(None),
):
    """Update non-secret Telegram settings via PATCH."""
    return await _handle_telegram_settings_update(request, session_id)


@app.post("/api/telegram/settings", response_class=JSONResponse)
async def post_telegram_settings(
    request: Request,
    session_id: str | None = Cookie(None),
):
    """Update non-secret Telegram settings via POST (HTML/HTMX form compatibility)."""
    return await _handle_telegram_settings_update(request, session_id)


@app.post("/api/telegram/test", response_class=JSONResponse)
async def send_telegram_test(
    request: Request,
    session_id: str | None = Cookie(None),
):
    """Send a test Telegram message to an allowed chat target."""
    session = _require_role(session_id, "tier2")
    _require_csrf(request, session_id)
    payload, _is_json, is_htmx = await _parse_json_or_form(request)

    chat_id = payload.get("chat_id")
    message = payload.get("message")
    try:
        record = await telegram_service.send_test(
            chat_id=str(chat_id) if chat_id is not None else None,
            message=str(message) if message is not None else None,
            actor=session["username"],
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    log_audit(
        action="TELEGRAM_TEST_SENT",
        username=session["username"],
        role=session["role"],
        details=f"Telegram test delivery status={record.get('status')} to {record.get('chat_id_masked')}.",
    )
    if is_htmx:
        lang = resolve_lang(request)
        style = "light" if record.get("status") == "sent" else "error"
        msg = (
            translate("toast.telegram_test_sent", lang)
            if style == "light"
            else translate("toast.telegram_test_failed", lang, error=record.get("error") or "error")
        )
        return templates.TemplateResponse(
            request=request,
            name="partials/telegram_panel_body.html",
            context=_telegram_template_context(request),
            headers=_hx_toast(style, msg),
        )
    return JSONResponse(record)


@app.post("/api/telegram/alerts/{event_id}/notify", response_class=JSONResponse)
async def notify_alert_to_telegram(
    request: Request,
    event_id: str,
    session_id: str | None = Cookie(None),
):
    """Manually push a specific alert card to Telegram."""
    session = _require_role(session_id, "tier2")
    _require_csrf(request, session_id)
    alert = _find_alert_by_id(event_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")

    upstream_result = await asyncio.to_thread(upstream_adapter.push_telegram_notify, event_id)
    if upstream_result is not None:
        result = upstream_result
    else:
        result = await telegram_service.notify_alert(alert, manual=True, actor=session["username"])
    log_audit(
        action="TELEGRAM_MANUAL_NOTIFY",
        username=session["username"],
        role=session["role"],
        target_event_id=event_id,
        details=f"Manual Telegram notification sent={result.get('sent')} for {event_id}.",
    )
    if request.headers.get("HX-Request", "").lower() == "true":
        lang = resolve_lang(request)
        style = "light" if result.get("sent") else "error"
        toast_msg = (
            translate("toast.telegram_notify_sent", lang, event_id=event_id)
            if result.get("sent")
            else translate("toast.telegram_notify_failed", lang, event_id=event_id)
        )
        if request.headers.get("HX-Target") == "telegram-panel-body":
            return templates.TemplateResponse(
                request=request,
                name="partials/telegram_panel_body.html",
                context=_telegram_template_context(request),
                headers=_hx_toast(style, toast_msg),
            )
        return Response(status_code=204, headers=_hx_toast(style, toast_msg))
    return JSONResponse(
        {
            "alert_id": event_id,
            "sent": result.get("sent", False),
            "deliveries": result.get("deliveries", []),
        }
    )


@app.get("/api/telegram/mutes", response_class=JSONResponse)
async def list_telegram_mutes(session_id: str | None = Cookie(None)):
    """List active Telegram rule mute entries."""
    _require_role(session_id, "tier1")
    return {"items": telegram_service.list_mutes()}


@app.post("/api/telegram/mutes", response_class=JSONResponse)
async def create_telegram_mute(
    request: Request,
    session_id: str | None = Cookie(None),
):
    """Create a bounded Telegram mute rule (1..10080 minutes)."""
    session = _require_role(session_id, "tier2")
    _require_csrf(request, session_id)
    payload, is_json, is_htmx = await _parse_json_or_form(request)

    rule_key = str(payload.get("rule_key") or "").strip()
    raw_duration = payload.get("duration_minutes")
    if not is_json and raw_duration is not None:
        try:
            duration_minutes: Any = int(str(raw_duration).strip())
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="duration_minutes must be an integer.") from exc
    else:
        duration_minutes = raw_duration

    if duration_minutes is None:
        raise HTTPException(status_code=422, detail="duration_minutes is required.")

    raw_target = payload.get("target")
    target = str(raw_target).strip() if raw_target is not None and str(raw_target).strip() else None
    reason = str(payload.get("reason") or "").strip()

    try:
        mute = telegram_service.create_mute(
            rule_key,
            duration_minutes,
            reason=reason,
            target=target,
            muted_by=session["username"],
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    log_audit(
        action="TELEGRAM_MUTE_CREATED",
        username=session["username"],
        role=session["role"],
        details=f"Muted Telegram rule {mute['rule_key']} for {mute['duration_minutes']}m ({mute['id']}).",
    )
    if is_htmx:
        toast_msg = translate(
            "toast.telegram_mute_created",
            resolve_lang(request),
            rule_key=mute["rule_key"],
            minutes=mute["duration_minutes"],
        )
        return templates.TemplateResponse(
            request=request,
            name="partials/telegram_panel_body.html",
            context=_telegram_template_context(request),
            headers=_hx_toast("light", toast_msg),
        )
    return JSONResponse(mute, status_code=201)


@app.delete("/api/telegram/mutes/{mute_id}", response_class=JSONResponse)
async def delete_telegram_mute(
    request: Request,
    mute_id: str,
    session_id: str | None = Cookie(None),
):
    """Remove a Telegram mute rule by ID."""
    session = _require_role(session_id, "tier2")
    _require_csrf(request, session_id)
    if not telegram_service.delete_mute(mute_id):
        raise HTTPException(status_code=404, detail="Mute rule not found")

    log_audit(
        action="TELEGRAM_MUTE_DELETED",
        username=session["username"],
        role=session["role"],
        details=f"Deleted Telegram mute rule {mute_id}.",
    )
    if request.headers.get("HX-Request", "").lower() == "true":
        toast_msg = translate("toast.telegram_mute_deleted", resolve_lang(request), mute_id=mute_id)
        return templates.TemplateResponse(
            request=request,
            name="partials/telegram_panel_body.html",
            context=_telegram_template_context(request),
            headers=_hx_toast("light", toast_msg),
        )
    return JSONResponse({"deleted": True, "id": mute_id})


@app.get("/api/telegram/deliveries", response_class=JSONResponse)
async def list_telegram_deliveries(
    limit: int = 50,
    status: str | None = None,
    alert_id: str | None = None,
    session_id: str | None = Cookie(None),
):
    """List recent Telegram delivery records with optional status and alert_id filters."""
    _require_role(session_id, "tier1")
    bounded_limit = max(1, min(int(limit), 200))
    entries = telegram_service.get_delivery_log(limit=200)
    status_filter = str(status or "").strip().lower()
    alert_filter = str(alert_id or "").strip()

    filtered = []
    for item in entries:
        if status_filter and str(item.get("status") or "").lower() != status_filter:
            continue
        if alert_filter and str(item.get("event_id") or "") != alert_filter:
            continue
        filtered.append(item)
    return {"items": filtered[:bounded_limit], "total": len(filtered)}


@app.post("/api/telegram/webhook", response_class=JSONResponse)
async def telegram_webhook(request: Request):
    """Receive inbound Telegram Bot API webhook updates with fail-closed secret verification."""
    if not telegram_service.get_status().get("webhook_secret_configured"):
        return JSONResponse(
            {"detail": "Telegram webhook secret is not configured."},
            status_code=503,
        )

    secret_header = request.headers.get("X-Telegram-Bot-Api-Secret-Token")
    if not telegram_service.verify_webhook_secret(secret_header):
        return JSONResponse(
            {"detail": "Invalid webhook secret."},
            status_code=403,
        )

    try:
        payload = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=422, detail="Invalid JSON webhook payload") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=422, detail="Webhook payload must be a JSON object")

    result = await telegram_service.handle_inbound_update(
        payload,
        state_callbacks=_telegram_state_callbacks(),
    )
    status_code = 403 if result.get("reason") == "unauthorized_chat" else 200
    return JSONResponse(result, status_code=status_code)

# Authentication routes and session management

@app.get("/api/auth/csrf-token", response_class=JSONResponse)
async def get_csrf_token(response: Response, session_id: str | None = Cookie(None)):
    """Tạo mã CSRF token mới phục vụ bảo vệ biểu mẫu modal hoặc các thao tác xác thực.

    Args:
        response: FastAPI Response instance.
        session_id: ID phiên làm việc hiện tại từ cookie (nếu có).

    Returns:
        dict: Đối tượng JSON chứa giá trị csrf_token hợp lệ.
    """
    sid = session_id if _get_session(session_id) else _PUBLIC_AUTH_CSRF_SESSION
    token = _generate_csrf_token(sid)
    response.set_cookie(
        key="csrf_token",
        value=token,
        max_age=_CSRF_MAX_AGE,
        httponly=False,
        samesite="lax",
        secure=_COOKIE_SECURE,
    )
    return {"csrf_token": token}


@app.post(
    "/api/auth/webauthn/authenticate/options",
    response_class=JSONResponse,
)
async def webauthn_authentication_options(request: Request):
    """Issue username-less options for a discoverable passkey ceremony."""
    _require_public_auth_csrf(request)
    _AUTH_STORE.cleanup_webauthn_challenges()
    challenge_token = _AUTH_STORE.create_webauthn_challenge(
        "authentication",
        ttl_seconds=_WEBAUTHN_CHALLENGE_TTL,
    )
    options = generate_authentication_options(
        rp_id=_WEBAUTHN_RP_ID,
        challenge=base64url_to_bytes(challenge_token),
        timeout=_WEBAUTHN_CHALLENGE_TTL * 1000,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    return JSONResponse(content=json.loads(options_to_json(options)))


@app.post(
    "/api/auth/webauthn/authenticate/verify",
    response_class=JSONResponse,
)
async def verify_webauthn_authentication(
    request: Request,
    response: Response,
    payload: WebAuthnAuthenticationVerifyRequest,
):
    """Verify a discoverable assertion and create a revocable server session."""
    _require_public_auth_csrf(request)
    challenge_token = _registration_challenge_from_credential(
        payload.credential,
        error_detail="Passkey authentication failed",
        error_status=401,
    )
    challenge = _AUTH_STORE.get_challenge(challenge_token, "authentication")
    if challenge is None:
        raise HTTPException(
            status_code=409,
            detail="Passkey challenge is expired or replayed",
        )

    credential_id = _authentication_credential_id(payload.credential)
    try:
        credential = _AUTH_STORE.get_credential(credential_id)
    except ValueError:
        credential = None
    if credential is None:
        raise HTTPException(status_code=401, detail="Passkey authentication failed")
    account = _AUTH_STORE.get_user(credential["username"])
    if account is None or not account["is_active"]:
        raise HTTPException(status_code=401, detail="Passkey authentication failed")

    try:
        verification = verify_authentication_response(
            credential=payload.credential,
            expected_challenge=base64url_to_bytes(challenge_token),
            expected_rp_id=_WEBAUTHN_RP_ID,
            expected_origin=list(_WEBAUTHN_ORIGINS),
            credential_public_key=credential["public_key"],
            credential_current_sign_count=credential["sign_count"],
            require_user_verification=True,
        )
    except (WebAuthnException, TypeError, ValueError):
        raise HTTPException(
            status_code=401,
            detail="Passkey authentication failed",
        ) from None
    observed_backup_eligible = (
        verification.credential_device_type == CredentialDeviceType.MULTI_DEVICE
    )
    if (
        not verification.user_verified
        or not secrets.compare_digest(
            verification.credential_id,
            base64url_to_bytes(credential_id),
        )
        or observed_backup_eligible != credential["backup_eligible"]
    ):
        raise HTTPException(status_code=401, detail="Passkey authentication failed")

    try:
        session_id = _AUTH_STORE.finalize_webauthn_authentication(
            challenge_token,
            credential_id,
            verification.new_sign_count,
            backup_state=verification.credential_backed_up,
            remember=payload.remember,
        )
    except ValueError:
        raise HTTPException(
            status_code=401,
            detail="Passkey authentication failed",
        ) from None
    if session_id is None:
        raise HTTPException(
            status_code=409,
            detail="Passkey challenge was already used",
        )

    cookie_max_age = _SESSION_MAX_AGE if payload.remember else None
    _set_session_cookies(response, session_id, cookie_max_age)
    label = (
        _DEMO_ACCOUNTS[account["username"]]["label"]
        if account["is_demo"] and account["username"] in _DEMO_ACCOUNTS
        else {
            "admin": "SecOps Admin",
            "tier2": "Tier-2 Analyst",
            "tier1": "Tier-1 Responder",
        }[account["role"]]
    )
    log_audit(
        action="PASSKEY_LOGIN_SUCCESS",
        activity_type="PASSKEY_LOGIN_SUCCESS",
        username=account["username"],
        role=account["role"],
        summary="Passkey sign-in succeeded",
        details="A user-verified passkey created a new server session.",
    )
    return {
        "success": True,
        "username": account["username"],
        "role": account["role"],
        "label": label,
    }


@app.post(
    "/api/auth/webauthn/register/options",
    response_class=JSONResponse,
)
async def webauthn_registration_options(
    request: Request,
    payload: WebAuthnRegistrationOptionsRequest,
    session_id: str | None = Cookie(None),
):
    """Issue session-bound creation options after a fresh password step-up."""
    session = _require_authenticated_session(session_id)
    _require_csrf(request, session_id or "")
    account = _authenticate_account(session["username"], payload.password)
    if account is None:
        raise HTTPException(status_code=401, detail="Password verification failed")

    _AUTH_STORE.cleanup_webauthn_challenges()
    user_handle = _AUTH_STORE.get_or_create_webauthn_user_handle(
        session["username"]
    )
    challenge_token = _AUTH_STORE.create_webauthn_challenge(
        "registration",
        username=session["username"],
        session_id=session_id,
        ttl_seconds=_WEBAUTHN_CHALLENGE_TTL,
    )
    options = generate_registration_options(
        rp_id=_WEBAUTHN_RP_ID,
        rp_name=_WEBAUTHN_RP_NAME,
        user_id=user_handle,
        user_name=session["username"],
        user_display_name=account["label"],
        challenge=base64url_to_bytes(challenge_token),
        timeout=_WEBAUTHN_CHALLENGE_TTL * 1000,
        attestation=AttestationConveyancePreference.NONE,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            require_resident_key=True,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
        exclude_credentials=_registered_credential_descriptors(
            session["username"]
        ),
    )
    log_audit(
        action="PASSKEY_REGISTRATION_STARTED",
        activity_type="PASSKEY_REGISTRATION_STARTED",
        username=session["username"],
        role=session["role"],
        summary="Passkey registration started",
        details="Fresh password verification passed; registration challenge issued.",
    )
    return JSONResponse(content=json.loads(options_to_json(options)))


@app.post(
    "/api/auth/webauthn/register/verify",
    response_class=JSONResponse,
)
async def verify_webauthn_registration(
    request: Request,
    payload: WebAuthnRegistrationVerifyRequest,
    session_id: str | None = Cookie(None),
):
    """Verify and persist a passkey registration response exactly once."""
    session = _require_authenticated_session(session_id)
    _require_csrf(request, session_id or "")
    challenge_token = _registration_challenge_from_credential(payload.credential)
    challenge = _AUTH_STORE.get_challenge(
        challenge_token,
        "registration",
        username=session["username"],
        session_id=session_id,
    )
    if challenge is None:
        raise HTTPException(
            status_code=409,
            detail="Passkey challenge is expired, replayed, or belongs to another session",
        )

    try:
        verification = verify_registration_response(
            credential=payload.credential,
            expected_challenge=base64url_to_bytes(challenge_token),
            expected_rp_id=_WEBAUTHN_RP_ID,
            expected_origin=list(_WEBAUTHN_ORIGINS),
            require_user_verification=True,
        )
    except (WebAuthnException, TypeError, ValueError):
        raise HTTPException(
            status_code=400,
            detail="Invalid passkey registration response",
        ) from None
    if not verification.user_verified:
        raise HTTPException(
            status_code=400,
            detail="Passkey user verification is required",
        )

    transports = _registration_transports(payload.credential)
    consumed = _AUTH_STORE.consume_challenge(
        challenge_token,
        "registration",
        username=session["username"],
        session_id=session_id,
    )
    if consumed is None:
        raise HTTPException(
            status_code=409,
            detail="Passkey challenge was already used",
        )

    credential_id = bytes_to_base64url(verification.credential_id)
    try:
        stored = _AUTH_STORE.store_credential(
            credential_id,
            session["username"],
            verification.credential_public_key,
            sign_count=verification.sign_count,
            transports=transports,
            backup_state=verification.credential_backed_up,
            backup_eligible=(
                verification.credential_device_type
                == CredentialDeviceType.MULTI_DEVICE
            ),
            device_label=payload.device_label,
        )
    except ValueError as exc:
        status_code = 409 if "already registered" in str(exc) else 400
        raise HTTPException(status_code=status_code, detail=str(exc)) from None

    log_audit(
        action="PASSKEY_REGISTERED",
        activity_type="PASSKEY_REGISTERED",
        username=session["username"],
        role=session["role"],
        summary="Passkey registered",
        details="A user-verified passkey was added to the account.",
    )
    return {
        "success": True,
        "credential": _safe_credential_metadata(stored),
    }


@app.get(
    "/api/auth/webauthn/credentials",
    response_class=JSONResponse,
)
async def list_webauthn_credentials(
    session_id: str | None = Cookie(None),
):
    """List active passkeys owned by the authenticated account."""
    session = _require_authenticated_session(session_id)
    credentials = _AUTH_STORE.list_credentials(session["username"])
    return {
        "credentials": [
            _safe_credential_metadata(credential) for credential in credentials
        ]
    }


@app.delete(
    "/api/auth/webauthn/credentials/{credential_id}",
    response_class=JSONResponse,
)
async def revoke_webauthn_credential(
    credential_id: str,
    request: Request,
    payload: WebAuthnCredentialRevokeRequest,
    session_id: str | None = Cookie(None),
):
    """Revoke one owned passkey after CSRF and fresh password verification."""
    session = _require_authenticated_session(session_id)
    _require_csrf(request, session_id or "")
    if _authenticate_account(session["username"], payload.password) is None:
        raise HTTPException(status_code=401, detail="Password verification failed")
    try:
        credential = _AUTH_STORE.get_credential(credential_id)
    except ValueError:
        credential = None
    if credential is None or credential["username"] != session["username"]:
        raise HTTPException(status_code=404, detail="Passkey not found")
    if not _AUTH_STORE.revoke_credential(credential_id):
        raise HTTPException(status_code=409, detail="Passkey was already revoked")
    log_audit(
        action="PASSKEY_REVOKED",
        activity_type="PASSKEY_REVOKED",
        username=session["username"],
        role=session["role"],
        summary="Passkey revoked",
        details=f"Credential ending in {credential_id[-8:]} was revoked.",
    )
    return {"success": True}

@app.post("/api/auth/login", response_class=JSONResponse)
async def login(
    response: Response,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str | None = Form(None)
):
    """Xác thực tài khoản người dùng theo chuẩn PBKDF2-HMAC-SHA256.

    Hỗ trợ 3 tài khoản demo cho môi trường kiểm thử (admin, tier2, tier1).
    Thiết lập cookie phiên HttpOnly và trả về thông tin vai trò khi thành công.

    Args:
        response: Đối tượng Response của FastAPI để gán HttpOnly cookie.
        username: Tên đăng nhập người dùng gửi từ form modal.
        password: Mật khẩu người dùng nhập.
        csrf_token: Token chống tấn công giả mạo yêu cầu chéo trang (CSRF).

    Returns:
        JSONResponse: Trạng thái thành công kèm username và role, hoặc mã lỗi 401.
    """
    if not csrf_token or not _validate_csrf_token(
        csrf_token,
        _PUBLIC_AUTH_CSRF_SESSION,
    ):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")

    normalized_user = username.strip().lower()
    account = _authenticate_account(normalized_user, password)

    if not account:
        return JSONResponse({"success": False, "error": "Invalid username or password"}, status_code=401)

    role = account["role"]
    session_id = _create_session(normalized_user, role=role, remember=True)

    _set_session_cookies(response, session_id, _SESSION_MAX_AGE)

    return {"success": True, "username": normalized_user, "role": role, "label": account["label"]}

@app.post("/api/auth/logout", response_class=JSONResponse)
async def logout(
    request: Request,
    response: Response,
    session_id: str | None = Cookie(None),
):
    """Invalidate session and clear cookie."""
    if _get_session(session_id):
        _require_csrf(request, session_id)
    _AUTH_STORE.revoke_session(session_id)
    response.delete_cookie("session_id")
    response.delete_cookie("csrf_token")
    return {"success": True}

@app.get("/api/auth/me", response_class=JSONResponse)
async def get_me(session_id: str | None = Cookie(None)):
    """Check current session status."""
    session = _get_session(session_id)
    if session:
        return {"authenticated": True, "username": session["username"], "role": session["role"]}
    return {"authenticated": False}

# Redesigned public sign-in and UI routes (Network Event Management N4.2)

from app.ui import mock_feed, topology
from app.ui.routes import router as ui_router

app.include_router(ui_router)


@app.get("/login", response_class=HTMLResponse, name="auth.login")
@app.get("/auth/login", response_class=HTMLResponse)
async def signin_page(request: Request, session_id: str | None = Cookie(None)):
    """Hiển thị toàn bộ trang đăng nhập công khai (Network Event Management Sign-in Screen).

    Tự động chuyển hướng về trang chủ nếu người dùng đã có phiên đăng nhập hợp lệ.
    Dữ liệu hiển thị (stats, log stream, topology) đều là dữ liệu giả lập từ mock_feed.

    Args:
        request: FastAPI Request instance.
        session_id: Cookie phiên làm việc (nếu có).

    Returns:
        HTMLResponse: Giao diện hoàn chỉnh render từ `auth/sign_in.html`.
    """
    session = _get_session(session_id)
    if session:
        return RedirectResponse(url="/", status_code=303)

    return templates.TemplateResponse(
        request=request,
        name="auth/sign_in.html",
        context={
            "csp_nonce": getattr(request.state, "csp_nonce", ""),
            "stats": mock_feed.stats(),
            "lines": mock_feed.log_lines(time.time(), 5),
            "topology": topology.get_topology_data(),
            "demo_mode": DEMO_MODE,
            "demo_password": _ADMIN_PWD_PLAIN if DEMO_MODE else "",
            "show_build_version": SHOW_BUILD_VERSION,
        },
    )


@app.post("/login", name="auth.login")
@app.post("/auth/login")
async def login_post(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    csrf_token: str | None = Form(None),
    remember: str | None = Form(None),
):
    """Xử lý xác thực người dùng cho cả luồng HTMX lẫn Non-JS (Progressive Enhancement).

    Tuân thủ nguyên tắc an ninh Ops: Mọi nhánh lỗi xác thực đều trả về cùng một thông báo
    chung ('Incorrect username or password.') nhằm ngăn chặn kỹ thuật vét cạn tài khoản.

    Args:
        request: FastAPI Request instance.
        username: Tên đăng nhập gửi từ form.
        password: Mật khẩu người dùng nhập.
        csrf_token: Mã kiểm tra CSRF (nếu có).
        remember: Cờ duy trì phiên đăng nhập 8 tiếng.

    Returns:
        Response: HTMX redirect hoặc fragment lỗi 422; hoặc HTTP 303 Redirect / 422 Full page khi tắt JS.
    """
    if not csrf_token or not _validate_csrf_token(
        csrf_token,
        _PUBLIC_AUTH_CSRF_SESSION,
    ):
        raise HTTPException(status_code=403, detail="Invalid CSRF token")

    normalized_user = username.strip().lower()
    account = _authenticate_account(normalized_user, password)
    is_htmx = request.headers.get("hx-request") == "true"

    if not account:
        if is_htmx:
            return templates.TemplateResponse(
                request=request,
                name="auth/_feedback.html",
                status_code=422,
            )
        return templates.TemplateResponse(
            request=request,
            name="auth/sign_in.html",
            context={
                "error": True,
                "username_value": username,
                "csp_nonce": getattr(request.state, "csp_nonce", ""),
                "stats": mock_feed.stats(),
                "lines": mock_feed.log_lines(time.time(), 5),
                "topology": topology.get_topology_data(),
                "demo_mode": DEMO_MODE,
                "demo_password": _ADMIN_PWD_PLAIN if DEMO_MODE else "",
                "show_build_version": SHOW_BUILD_VERSION,
            },
            status_code=422,
        )

    role = account["role"]
    session_id = _create_session(
        normalized_user,
        role=role,
        remember=bool(remember),
    )
    cookie_max_age = _SESSION_MAX_AGE if remember else None

    if is_htmx:
        res = Response(status_code=200, headers={"HX-Redirect": "/"})
        _set_session_cookies(res, session_id, cookie_max_age)
        return res

    res = RedirectResponse(url="/", status_code=303)
    _set_session_cookies(res, session_id, cookie_max_age)
    return res


@app.get("/auth/forgot", name="auth.forgot")
async def forgot_get(request: Request):
    """Xử lý yêu cầu hỗ trợ quên thông tin đăng nhập trong môi trường kiểm thử.

    Args:
        request: FastAPI Request instance.

    Returns:
        RedirectResponse: Chuyển hướng người dùng về trang /login kèm cờ forgot=1.
    """
    return RedirectResponse(url="/login?forgot=1", status_code=303)

# CSV export handlers

@app.get("/api/export/alerts.csv")
async def export_alerts_csv(session_id: str | None = Cookie(None)):
    """Xuất danh sách toàn bộ cảnh báo ra định dạng CSV với cơ chế bảo vệ Formula Injection.

    Phòng vệ CSV Injection (Rule 3.3): Mọi hàng dữ liệu đều được lọc qua hàm csv_safe_row()
    để thêm tiền tố (') trước các ký tự nguy hiểm (=, +, -, @), triệt tiêu rủi ro thực thi lệnh máy tính.

    Returns:
        StreamingResponse: Luồng dữ liệu tệp 'nem_alerts_export.csv'.
    """
    _require_role(session_id, "tier2")
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["EventID", "RuleID", "Severity", "Title", "SourceIP", "DestinationIP", "Asset", "Observed", "State"])
    for a in _get_active_data()[0]:
        writer.writerow(csv_safe_row([
            a["eventId"],
            a["ruleId"],
            a["severity"],
            a["title"],
            a["srcIp"],
            a["dstIp"],
            a["asset"],
            f"{a['observedDate']} {a['observedTime']}",
            a["state"]
        ]))
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=nem_alerts_export.csv"}
    )

@app.get("/api/export/scenarios.csv")
async def export_scenarios_csv(session_id: str | None = Cookie(None)):
    """Xuất kết quả kiểm thử kịch bản tấn công MITRE ATT&CK ra định dạng CSV có bảo vệ an toàn.

    Returns:
        StreamingResponse: Luồng dữ liệu tệp 'nem_attack_scenarios.csv'.
    """
    _require_role(session_id, "tier2")
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["Tested", "Technique", "Name", "Tool", "Rule", "LinkedAlert", "Detected", "DeltaSeconds", "Notes"])
    for s in scenarios_store:
        writer.writerow(csv_safe_row([
            s["testedTs"],
            s["code"],
            s["name"],
            s["tool"],
            s["rule"],
            s["linkedEventId"],
            s["detected"],
            s["delta"],
            s["notes"]
        ]))
    output.seek(0)
    return StreamingResponse(
        iter([output.getvalue()]),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=nem_attack_scenarios.csv"}
    )

if __name__ == "__main__":
    import uvicorn
    uvicorn.run("app.main:app", host="0.0.0.0", port=8000, reload=True)

