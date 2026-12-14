"""Telegram ChatOps service, transports, rate limiter, mute rules, and 2-way sync."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import html
import json
import logging
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections import deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone, tzinfo
from typing import Any, Protocol, runtime_checkable
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

logger = logging.getLogger(__name__)

SEVERITY_LEVELS: dict[str, int] = {
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
VALID_SEVERITIES = frozenset(SEVERITY_LEVELS)
MIN_RATE_LIMIT = 1
MAX_RATE_LIMIT = 1000
MIN_RATE_WINDOW = 1
MAX_RATE_WINDOW = 3600
MIN_MUTE_MINUTES = 1
MAX_MUTE_MINUTES = 10080
DELIVERY_LOG_MAXLEN = 200
DEDUP_COOLDOWN_SECONDS = 900
SIMULATED_CHAT_ID = "simulated-nem"
MAX_CALLBACK_DATA_BYTES = 64

_BOT_TOKEN_PATTERN = re.compile(r"bot\d+:[^\s/\"'?]+", re.IGNORECASE)
_BOT_URL_SEGMENT_PATTERN = re.compile(r"/bot[^/\s?\"']+/", re.IGNORECASE)
_RAW_TOKEN_PATTERN = re.compile(r"\b\d{6,}:[A-Za-z0-9_-]{20,}\b")


class TelegramTransportError(RuntimeError):
    """Raised when the Telegram transport fails, with secrets redacted."""


def redact_secret(text: str, token: str | None = None) -> str:
    """Scrub bot tokens from URLs, exceptions, and log strings."""
    cleaned = str(text)
    if token:
        cleaned = cleaned.replace(f"bot{token}", "bot[REDACTED]")
        cleaned = cleaned.replace(token, "[REDACTED]")
    cleaned = _BOT_TOKEN_PATTERN.sub("bot[REDACTED]", cleaned)
    cleaned = _BOT_URL_SEGMENT_PATTERN.sub("/bot[REDACTED]/", cleaned)
    cleaned = _RAW_TOKEN_PATTERN.sub("[REDACTED]", cleaned)
    return cleaned


def mask_chat_id(chat_id: str | int) -> str:
    """Mask Telegram chat IDs for status snapshots and delivery logs."""
    raw = str(chat_id).strip()
    if not raw:
        return ""
    if raw.startswith("-100") and len(raw) > 8:
        return f"-100***{raw[-4:]}"
    if raw.startswith("-") and len(raw) > 5:
        return f"-***{raw[-4:]}"
    if len(raw) > 4:
        return f"***{raw[-4:]}"
    return "***"


def _resolve_timezone(tz_name: str) -> tzinfo:
    """Resolve an IANA timezone with a Windows tzdata-safe Asia/Ho_Chi_Minh fallback."""
    name = str(tz_name).strip()
    if not name:
        raise ValueError("Timezone must not be empty.")
    if name.upper() == "UTC":
        return UTC
    try:
        return ZoneInfo(name)
    except ZoneInfoNotFoundError as exc:
        if name == "Asia/Ho_Chi_Minh":
            return timezone(timedelta(hours=7), name="Asia/Ho_Chi_Minh")
        raise ValueError(f"Unsupported timezone: {name}") from exc


def _normalize_severity(value: str | None, default: str | None = None) -> str:
    """Normalize severity strings ('Critical' -> 'critical') and validate membership."""
    candidate = str(value or "").strip().lower()
    if candidate in VALID_SEVERITIES:
        return candidate
    if default is not None:
        return default
    raise ValueError(f"Unsupported severity: {value!r}")


def _parse_bool_env(raw: str | None, default: bool = False) -> bool:
    """Parse boolean environment flags consistently."""
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@runtime_checkable
class TelegramTransport(Protocol):
    """Transport abstraction for sending and receiving Telegram Bot API payloads."""

    async def send_message(
        self,
        chat_id: str,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> dict[str, Any]: ...

    async def edit_message_text(
        self,
        chat_id: str,
        message_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> dict[str, Any]: ...

    async def answer_callback_query(
        self,
        callback_query_id: str,
        text: str | None = None,
        *,
        show_alert: bool = False,
    ) -> dict[str, Any]: ...

    async def get_updates(
        self,
        *,
        offset: int | None = None,
        timeout: int = 20,
    ) -> list[dict[str, Any]]: ...


class UrllibTelegramTransport:
    """Standard-library HTTPS transport for Telegram Bot API with secret redaction."""

    def __init__(
        self,
        bot_token: str,
        *,
        timeout: float = 10.0,
        api_base: str = "https://api.telegram.org",
    ) -> None:
        self._bot_token = bot_token.strip()
        self._timeout = float(timeout)
        self._api_base = api_base.rstrip("/")

    def _call_sync(self, method: str, payload: dict[str, Any]) -> Any:
        if not self._bot_token:
            raise TelegramTransportError("Telegram bot token is not configured.")
        url = f"{self._api_base}/bot{self._bot_token}/{method}"
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                raw_body = response.read().decode("utf-8", errors="replace")
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read().decode("utf-8", errors="replace")
            except Exception:
                err_body = ""
            detail = redact_secret(f"HTTP {exc.code}: {exc.reason} {err_body}".strip(), self._bot_token)
            logger.warning("Telegram API HTTP error on %s: %s", method, detail)
            # Drop original exception context so URLs containing bot<token> never leak in tracebacks.
            raise TelegramTransportError(detail) from None
        except urllib.error.URLError as exc:
            detail = redact_secret(f"Network error calling {method}: {exc.reason}", self._bot_token)
            logger.warning("Telegram API network error on %s: %s", method, detail)
            raise TelegramTransportError(detail) from None
        except (TimeoutError, OSError) as exc:
            detail = redact_secret(f"Transport failure calling {method}: {exc}", self._bot_token)
            logger.warning("Telegram API failure on %s: %s", method, detail)
            raise TelegramTransportError(detail) from None

        try:
            parsed = json.loads(raw_body)
        except json.JSONDecodeError:
            raise TelegramTransportError(f"Invalid JSON response from Telegram {method}.") from None

        if not isinstance(parsed, dict) or not parsed.get("ok"):
            desc = redact_secret(str(parsed.get("description", "Telegram API returned ok=false")), self._bot_token)
            raise TelegramTransportError(desc) from None
        return parsed.get("result")

    async def send_message(
        self,
        chat_id: str,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text,
            "parse_mode": parse_mode,
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        result = await asyncio.to_thread(self._call_sync, "sendMessage", payload)
        return result if isinstance(result, dict) else {"result": result}

    async def edit_message_text(
        self,
        chat_id: str,
        message_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "message_id": int(message_id),
            "text": text,
            "parse_mode": parse_mode,
        }
        if reply_markup is not None:
            payload["reply_markup"] = reply_markup
        result = await asyncio.to_thread(self._call_sync, "editMessageText", payload)
        return result if isinstance(result, dict) else {"result": result}

    async def answer_callback_query(
        self,
        callback_query_id: str,
        text: str | None = None,
        *,
        show_alert: bool = False,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "callback_query_id": callback_query_id,
            "show_alert": bool(show_alert),
        }
        if text is not None:
            payload["text"] = text
        result = await asyncio.to_thread(self._call_sync, "answerCallbackQuery", payload)
        return {"ok": bool(result)}

    async def get_updates(
        self,
        *,
        offset: int | None = None,
        timeout: int = 20,
    ) -> list[dict[str, Any]]:
        payload: dict[str, Any] = {"timeout": int(timeout)}
        if offset is not None:
            payload["offset"] = int(offset)
        result = await asyncio.to_thread(self._call_sync, "getUpdates", payload)
        return result if isinstance(result, list) else []


class SimulatedTelegramTransport:
    """Zero-network deterministic transport for offline VNPT demos and tests."""

    def __init__(self) -> None:
        self._next_message_id = 1
        self.messages: dict[tuple[str, int], dict[str, Any]] = {}
        self.sent_history: list[dict[str, Any]] = []
        self.callback_answers: list[dict[str, Any]] = []
        self.queued_updates: list[dict[str, Any]] = []

    async def send_message(
        self,
        chat_id: str,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> dict[str, Any]:
        msg_id = self._next_message_id
        self._next_message_id += 1
        record = {
            "chat_id": str(chat_id),
            "message_id": msg_id,
            "text": text,
            "reply_markup": reply_markup,
            "parse_mode": parse_mode,
            "edits": 0,
        }
        self.messages[(str(chat_id), msg_id)] = record
        self.sent_history.append(dict(record))
        return {"message_id": msg_id, "chat": {"id": str(chat_id)}, "text": text}

    async def edit_message_text(
        self,
        chat_id: str,
        message_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any] | None = None,
        parse_mode: str = "HTML",
    ) -> dict[str, Any]:
        key = (str(chat_id), int(message_id))
        existing = self.messages.get(
            key,
            {
                "chat_id": str(chat_id),
                "message_id": int(message_id),
                "edits": 0,
            },
        )
        existing.update(
            {
                "text": text,
                "reply_markup": reply_markup,
                "parse_mode": parse_mode,
                "edits": int(existing.get("edits", 0)) + 1,
            }
        )
        self.messages[key] = existing
        return {"message_id": int(message_id), "chat": {"id": str(chat_id)}, "text": text}

    async def answer_callback_query(
        self,
        callback_query_id: str,
        text: str | None = None,
        *,
        show_alert: bool = False,
    ) -> dict[str, Any]:
        self.callback_answers.append(
            {
                "callback_query_id": callback_query_id,
                "text": text,
                "show_alert": bool(show_alert),
            }
        )
        return {"ok": True}

    async def get_updates(
        self,
        *,
        offset: int | None = None,
        timeout: int = 20,
    ) -> list[dict[str, Any]]:
        if offset is None:
            batch = list(self.queued_updates)
            self.queued_updates.clear()
            return batch
        matched = [u for u in self.queued_updates if int(u.get("update_id", 0)) >= int(offset)]
        self.queued_updates = [u for u in self.queued_updates if int(u.get("update_id", 0)) < int(offset)]
        return matched


@dataclass
class _ResolvedCallbacks:
    get_event: Callable[[str], dict[str, Any] | None] | None
    acknowledge_event: Callable[..., dict[str, Any] | None] | None
    get_status_summary: Callable[[], dict[str, Any]] | None
    list_recent_events: Callable[[int], list[dict[str, Any]]] | None


def _resolve_callbacks(callbacks: Any) -> _ResolvedCallbacks:
    """Adapt either a mapping of functions or a state-adapter object."""
    if isinstance(callbacks, Mapping):
        return _ResolvedCallbacks(
            get_event=callbacks.get("get_event"),
            acknowledge_event=callbacks.get("acknowledge_event"),
            get_status_summary=callbacks.get("get_status_summary"),
            list_recent_events=callbacks.get("list_recent_events"),
        )
    return _ResolvedCallbacks(
        get_event=getattr(callbacks, "get_event", None),
        acknowledge_event=getattr(callbacks, "acknowledge_event", None),
        get_status_summary=getattr(callbacks, "get_status_summary", None),
        list_recent_events=getattr(callbacks, "list_recent_events", None),
    )


class TelegramService:
    """Stateful Telegram ChatOps coordinator with mute rules, rate limiting, and 2-way sync."""

    def __init__(
        self,
        *,
        env: Mapping[str, str] | None = None,
        transport: TelegramTransport | None = None,
        now_fn: Callable[[], datetime] | None = None,
        monotonic_fn: Callable[[], float] | None = None,
    ) -> None:
        source_env = env if env is not None else os.environ
        self._now_fn = now_fn or (lambda: datetime.now(UTC))
        self._monotonic_fn = monotonic_fn or time.monotonic

        raw_mode = str(source_env.get("TELEGRAM_MODE", "simulated") or "simulated").strip().lower()
        self._mode = raw_mode if raw_mode in {"simulated", "live"} else "simulated"
        self._bot_token = str(source_env.get("TELEGRAM_BOT_TOKEN", "") or "").strip()
        self._webhook_secret = str(source_env.get("TELEGRAM_WEBHOOK_SECRET", "") or "").strip()
        raw_chats = str(source_env.get("TELEGRAM_ALLOWED_CHAT_IDS", "") or "")
        self._allowed_chat_ids = list(
            dict.fromkeys(cid.strip() for cid in raw_chats.split(",") if cid.strip())
        )
        self._polling_enabled = _parse_bool_env(source_env.get("TELEGRAM_POLLING_ENABLED"), default=False)
        self._app_url = str(source_env.get("TELEGRAM_APP_URL", "http://127.0.0.1:8000") or "").strip().rstrip("/")
        env_bot_username = str(source_env.get("TELEGRAM_BOT_USERNAME", "") or "").strip()
        if env_bot_username:
            self._bot_username: str | None = env_bot_username
        elif self._mode == "simulated":
            self._bot_username = "simulated_nem_bot"
        else:
            self._bot_username = None

        self._enabled = True
        self._min_severity = _normalize_severity(
            source_env.get("TELEGRAM_MIN_SEVERITY"),
            default="high",
        )
        self._rate_limit = 20
        self._rate_window_seconds = 60
        self._timezone_name = "Asia/Ho_Chi_Minh"
        self._tzinfo = _resolve_timezone(self._timezone_name)
        self._dedup_cooldown_seconds = DEDUP_COOLDOWN_SECONDS

        if transport is not None:
            self._transport: TelegramTransport = transport
        elif self._mode == "live":
            self._transport = UrllibTelegramTransport(self._bot_token)
        else:
            self._transport = SimulatedTelegramTransport()

        self._mutes: dict[str, dict[str, Any]] = {}
        self._delivery_log: deque[dict[str, Any]] = deque(maxlen=DELIVERY_LOG_MAXLEN)
        self._tracked_messages: dict[str, list[tuple[str, int]]] = {}
        self._event_cache: dict[str, dict[str, Any]] = {}
        self._notified_at: dict[str, float] = {}
        self._rate_timestamps: deque[float] = deque()
        self._callback_aliases: dict[str, str] = {}
        self._last_delivery_at: str | None = None
        self._last_error: str | None = None
        self._poll_active = False

    @property
    def mode(self) -> str:
        return self._mode

    @property
    def transport(self) -> TelegramTransport:
        return self._transport

    @property
    def is_configured(self) -> bool:
        if self._mode == "simulated":
            return True
        return bool(self._bot_token and self._allowed_chat_ids)

    def set_poll_active(self, active: bool) -> None:
        self._poll_active = bool(active)

    def should_run_polling(self, env_name: str, app_mode: str) -> bool:
        """Return True only when live polling is explicitly enabled, configured, and safe from 409 Conflict."""
        normalized_env = str(env_name or "").strip().lower()
        normalized_app_mode = str(app_mode or "").strip().lower()
        if normalized_env == "test" or normalized_app_mode == "api_v1":
            return False
        if self._mode != "live" or not self.is_configured:
            return False
        return self._polling_enabled

    def verify_webhook_secret(self, header_value: str | None) -> bool:
        """Fail-closed constant-time verification for X-Telegram-Bot-Api-Secret-Token."""
        if not self._webhook_secret or not header_value:
            return False
        return hmac.compare_digest(
            str(header_value).encode("utf-8"),
            self._webhook_secret.encode("utf-8"),
        )

    def update_settings(self, updates: Mapping[str, Any]) -> dict[str, Any]:
        """Validate and apply non-secret runtime settings."""
        forbidden_fields = {
            "bot_token",
            "token",
            "telegram_bot_token",
            "webhook_secret",
            "telegram_webhook_secret",
            "allowed_chat_ids",
            "chat_ids",
            "mode",
        }
        allowed_fields = {"enabled", "min_severity", "rate_limit", "rate_window_seconds", "timezone"}
        for key in updates:
            lowered = str(key).strip().lower()
            if lowered in forbidden_fields:
                raise ValueError(f"Field {key!r} cannot be updated via runtime settings.")
            if key not in allowed_fields:
                raise ValueError(f"Unsupported setting field: {key!r}")

        new_enabled = self._enabled
        new_severity = self._min_severity
        new_rate_limit = self._rate_limit
        new_rate_window = self._rate_window_seconds
        new_tz_name = self._timezone_name
        new_tzinfo = self._tzinfo

        if "enabled" in updates:
            val = updates["enabled"]
            if not isinstance(val, bool):
                raise ValueError("'enabled' must be a boolean.")
            new_enabled = val

        if "min_severity" in updates:
            new_severity = _normalize_severity(str(updates["min_severity"]))

        if "rate_limit" in updates:
            val = updates["rate_limit"]
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValueError("'rate_limit' must be an integer.")
            if not (MIN_RATE_LIMIT <= val <= MAX_RATE_LIMIT):
                raise ValueError(f"'rate_limit' must be between {MIN_RATE_LIMIT} and {MAX_RATE_LIMIT}.")
            new_rate_limit = val

        if "rate_window_seconds" in updates:
            val = updates["rate_window_seconds"]
            if isinstance(val, bool) or not isinstance(val, int):
                raise ValueError("'rate_window_seconds' must be an integer.")
            if not (MIN_RATE_WINDOW <= val <= MAX_RATE_WINDOW):
                raise ValueError(
                    f"'rate_window_seconds' must be between {MIN_RATE_WINDOW} and {MAX_RATE_WINDOW}."
                )
            new_rate_window = val

        if "timezone" in updates:
            tz_candidate = str(updates["timezone"]).strip()
            new_tzinfo = _resolve_timezone(tz_candidate)
            new_tz_name = tz_candidate

        self._enabled = new_enabled
        self._min_severity = new_severity
        self._rate_limit = new_rate_limit
        self._rate_window_seconds = new_rate_window
        self._timezone_name = new_tz_name
        self._tzinfo = new_tzinfo
        return self.get_status()

    def _prune_expired_mutes(self) -> None:
        now = self._now_fn()
        expired_ids = [
            mute_id
            for mute_id, item in self._mutes.items()
            if datetime.fromisoformat(item["expires_at"]) <= now
        ]
        for mute_id in expired_ids:
            self._mutes.pop(mute_id, None)

    def create_mute(
        self,
        rule_key: str,
        duration_minutes: int,
        *,
        reason: str = "",
        target: str | None = None,
        muted_by: str = "operator",
    ) -> dict[str, Any]:
        """Create a bounded rule mute entry (1..10080 minutes)."""
        cleaned_rule = str(rule_key or "").strip()
        if not cleaned_rule:
            raise ValueError("rule_key must not be empty.")
        if isinstance(duration_minutes, bool) or not isinstance(duration_minutes, int):
            raise ValueError("duration_minutes must be an integer.")
        if not (MIN_MUTE_MINUTES <= duration_minutes <= MAX_MUTE_MINUTES):
            raise ValueError(
                f"duration_minutes must be between {MIN_MUTE_MINUTES} and {MAX_MUTE_MINUTES}."
            )

        self._prune_expired_mutes()
        now = self._now_fn()
        expires_at = now + timedelta(minutes=duration_minutes)
        mute_id = f"mute-{uuid.uuid4().hex[:8]}"
        entry = {
            "id": mute_id,
            "rule_key": cleaned_rule,
            "target": str(target).strip() if target else None,
            "reason": str(reason or "").strip(),
            "muted_by": str(muted_by or "operator").strip(),
            "duration_minutes": duration_minutes,
            "created_at": now.isoformat(),
            "expires_at": expires_at.isoformat(),
        }
        self._mutes[mute_id] = entry
        return dict(entry)

    def list_mutes(self, *, include_expired: bool = False) -> list[dict[str, Any]]:
        """List active mute rules (or all when include_expired=True)."""
        if not include_expired:
            self._prune_expired_mutes()
        return [dict(item) for item in self._mutes.values()]

    def delete_mute(self, mute_id: str) -> bool:
        """Delete a mute rule by ID."""
        return self._mutes.pop(str(mute_id), None) is not None

    def is_rule_muted(self, rule_key: str, target: str | None = None) -> bool:
        """Return True if an active mute covers the given rule_key and optional target."""
        self._prune_expired_mutes()
        cleaned_rule = str(rule_key or "").strip()
        cleaned_target = str(target).strip() if target else None
        for item in self._mutes.values():
            if item["rule_key"] != cleaned_rule:
                continue
            item_target = item.get("target")
            if not item_target or item_target == cleaned_target:
                return True
        return False

    def get_delivery_log(self, limit: int = 50) -> list[dict[str, Any]]:
        """Return newest-first delivery records (capped at DELIVERY_LOG_MAXLEN)."""
        bounded = max(1, min(int(limit), DELIVERY_LOG_MAXLEN))
        return [dict(item) for item in list(self._delivery_log)[:bounded]]

    def get_status(self) -> dict[str, Any]:
        """Return safe status snapshot matching the Shared Contract (no secrets)."""
        self._prune_expired_mutes()
        cutoff = self._now_fn() - timedelta(hours=24)
        sent_24h = 0
        failed_24h = 0
        for item in self._delivery_log:
            try:
                created = datetime.fromisoformat(item["created_at"])
            except (KeyError, ValueError):
                continue
            if created < cutoff:
                continue
            if item["status"] in {"sent", "edited"}:
                sent_24h += 1
            elif item["status"] == "failed":
                failed_24h += 1

        return {
            "enabled": self._enabled,
            "mode": self._mode,
            "configured": self.is_configured,
            "bot_token_configured": bool(self._bot_token),
            "webhook_secret_configured": bool(self._webhook_secret),
            "bot_username": self._bot_username,
            "allowed_chat_count": len(self._allowed_chat_ids),
            "allowed_chat_ids_masked": [mask_chat_id(cid) for cid in self._allowed_chat_ids],
            "min_severity": self._min_severity,
            "rate_limit": self._rate_limit,
            "rate_window_seconds": self._rate_window_seconds,
            "timezone": self._timezone_name,
            "poll_active": self._poll_active,
            "last_delivery_at": self._last_delivery_at,
            "last_error": self._last_error,
            "stats": {
                "sent_24h": sent_24h,
                "failed_24h": failed_24h,
                "active_mutes": len(self._mutes),
            },
        }

    def _record_delivery(
        self,
        *,
        direction: str,
        action: str,
        status: str,
        chat_id: str,
        event_id: str | None = None,
        message_id: int | None = None,
        actor: str | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        now_iso = self._now_fn().isoformat()
        safe_error = redact_secret(error, self._bot_token) if error else None
        entry = {
            "id": f"dlv-{uuid.uuid4().hex[:10]}",
            "direction": direction,
            "action": action,
            "status": status,
            "mode": self._mode,
            "event_id": event_id,
            "chat_id_masked": mask_chat_id(chat_id),
            "message_id": message_id,
            "actor": actor,
            "error": safe_error,
            "created_at": now_iso,
        }
        self._delivery_log.appendleft(entry)
        if status in {"sent", "edited"}:
            self._last_delivery_at = now_iso
            self._last_error = None
        elif status == "failed" and safe_error:
            self._last_error = safe_error
        return dict(entry)

    def _extract_event_fields(self, event: Mapping[str, Any]) -> dict[str, str]:
        event_id = str(event.get("eventId") or event.get("event_id") or event.get("id") or "unknown")
        title = str(event.get("title") or "Security Alert")
        severity = _normalize_severity(str(event.get("severity") or "medium"), default="medium")
        raw_status = str(event.get("state") or event.get("status") or "New").strip()
        rule_key = str(
            event.get("ruleId")
            or event.get("rule_key")
            or event.get("rule_id")
            or event.get("rule")
            or "N/A"
        )
        source = str(event.get("srcIp") or event.get("source") or event.get("src_ip") or "N/A")
        target = str(event.get("asset") or event.get("target") or event.get("dstIp") or "N/A")
        detail = str(
            event.get("detail")
            or event.get("mitre")
            or event.get("rawSyslog")
            or event.get("playbook")
            or ""
        ).strip()
        actor = str(
            event.get("actor")
            or event.get("resolvedBy")
            or event.get("ackedBy")
            or ""
        ).strip()
        timestamp_raw = str(
            event.get("timestamp")
            or event.get("created_at")
            or event.get("ackedAt")
            or event.get("resolvedAt")
            or ""
        ).strip()
        if not timestamp_raw and event.get("observedDate") and event.get("observedTime"):
            obs_date = str(event.get("observedDate")).strip()
            obs_time = str(event.get("observedTime")).replace("GMT+7", "").strip()
            try:
                dt_gmt7 = datetime.strptime(f"{obs_date} {obs_time}", "%d %b %Y %H:%M:%S")
                timestamp_raw = (dt_gmt7 - timedelta(hours=7)).replace(tzinfo=UTC).isoformat()
            except ValueError:
                timestamp_raw = ""
        return {
            "event_id": event_id,
            "title": title,
            "severity": severity,
            "status": raw_status,
            "rule_key": rule_key,
            "source": source,
            "target": target,
            "detail": detail,
            "actor": actor,
            "timestamp_raw": timestamp_raw,
        }

    def _format_local_timestamp(self, timestamp_raw: str | None = None) -> str:
        dt: datetime | None = None
        if timestamp_raw:
            try:
                dt = datetime.fromisoformat(timestamp_raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=UTC)
            except ValueError:
                dt = None
        if dt is None and timestamp_raw:
            try:
                dt_gmt7 = datetime.strptime(
                    timestamp_raw.replace("GMT+7", "").strip(), "%d %b %Y, %H:%M"
                )
                dt = (dt_gmt7 - timedelta(hours=7)).replace(tzinfo=UTC)
            except ValueError:
                dt = None
        if dt is None:
            dt = self._now_fn()
        local_dt = dt.astimezone(self._tzinfo)
        offset = local_dt.utcoffset() or timedelta(0)
        hours = int(offset.total_seconds() // 3600)
        if hours == 0:
            tz_label = "UTC"
        elif hours > 0:
            tz_label = f"GMT+{hours}"
        else:
            tz_label = f"GMT{hours}"
        return f"{local_dt.strftime('%Y-%m-%d %H:%M:%S')} {tz_label}"

    def _build_callback_data(self, prefix: str, event_id: str) -> str:
        """Build callback_data strictly within Telegram's 64-byte UTF-8 ceiling."""
        direct = f"{prefix}:{event_id}"
        if len(direct.encode("utf-8")) <= MAX_CALLBACK_DATA_BYTES:
            return direct
        digest = hashlib.sha256(event_id.encode("utf-8")).hexdigest()[:16]
        alias = f"#{digest}"
        self._callback_aliases[alias] = event_id
        compact = f"{prefix}:{alias}"
        return compact

    def _resolve_callback_event_id(self, raw_key: str) -> str:
        if raw_key.startswith("#") and raw_key in self._callback_aliases:
            return self._callback_aliases[raw_key]
        return raw_key

    def build_inline_keyboard(self, event_id: str, status: str) -> dict[str, Any]:
        """Build inline keyboard with Open Dashboard, optional Acknowledge, and Mute rule 1h."""
        buttons: list[dict[str, str]] = []
        if self._app_url:
            encoded_id = urllib.parse.quote(event_id, safe="")
            buttons.append(
                {
                    "text": "Open Dashboard",
                    "url": f"{self._app_url}/alerts/{encoded_id}",
                }
            )
        normalized_status = status.strip().lower()
        if normalized_status not in {"acknowledged", "resolved"}:
            buttons.append(
                {
                    "text": "Acknowledge",
                    "callback_data": self._build_callback_data("a", event_id),
                }
            )
        buttons.append(
            {
                "text": "Mute rule 1h",
                "callback_data": self._build_callback_data("m", event_id),
            }
        )
        return {"inline_keyboard": [buttons]}

    def format_alert_message(
        self,
        event: Mapping[str, Any],
        *,
        action_note: str | None = None,
        actor_override: str | None = None,
    ) -> str:
        """Render an HTML-escaped Telegram alert card converted to the configured timezone."""
        fields = self._extract_event_fields(event)
        actor = actor_override or fields["actor"]
        ts_display = self._format_local_timestamp(fields["timestamp_raw"])

        lines = [
            f"<b>[{html.escape(fields['severity'].upper())}] {html.escape(fields['title'])}</b>",
            f"<b>Event:</b> <code>{html.escape(fields['event_id'])}</code>",
            f"<b>Status:</b> {html.escape(fields['status'])}",
            f"<b>Rule:</b> <code>{html.escape(fields['rule_key'])}</code>",
            f"<b>Source:</b> <code>{html.escape(fields['source'])}</code> -> <b>Asset:</b> <code>{html.escape(fields['target'])}</code>",
            f"<b>Time:</b> {html.escape(ts_display)}",
        ]
        if actor:
            lines.append(f"<b>Actor:</b> {html.escape(actor)}")
        if action_note:
            lines.append(f"<b>Update:</b> {html.escape(action_note)}")
        if fields["detail"]:
            snippet = fields["detail"][:300]
            lines.append(f"<b>Detail:</b> {html.escape(snippet)}")
        return "\n".join(lines)

    def _target_chats_for_outbound(self) -> list[str]:
        if self._allowed_chat_ids:
            return list(self._allowed_chat_ids)
        if self._mode == "simulated":
            return [SIMULATED_CHAT_ID]
        return []

    def _is_chat_allowed(self, chat_id: str) -> bool:
        cleaned = str(chat_id or "").strip()
        if not cleaned:
            return False
        if self._allowed_chat_ids:
            return cleaned in self._allowed_chat_ids
        if self._mode == "live":
            return False
        return cleaned == SIMULATED_CHAT_ID

    def _allow_rate_limit(self) -> bool:
        now_mono = self._monotonic_fn()
        window_start = now_mono - self._rate_window_seconds
        while self._rate_timestamps and self._rate_timestamps[0] <= window_start:
            self._rate_timestamps.popleft()
        if len(self._rate_timestamps) >= self._rate_limit:
            return False
        self._rate_timestamps.append(now_mono)
        return True

    async def notify_alert(
        self,
        event: Mapping[str, Any],
        *,
        manual: bool = False,
        actor: str | None = None,
    ) -> dict[str, Any]:
        """Deliver an alert notification or return an explicit suppression/failure result."""
        fields = self._extract_event_fields(event)
        event_id = fields["event_id"]
        self._event_cache[event_id] = dict(event)
        action = "manual_notify" if manual else "notify"

        if self._mode == "live" and not self.is_configured:
            record = self._record_delivery(
                direction="outbound",
                action=action,
                status="failed",
                chat_id="",
                event_id=event_id,
                actor=actor,
                error="Telegram live mode requires TELEGRAM_BOT_TOKEN and TELEGRAM_ALLOWED_CHAT_IDS.",
            )
            return {"sent": False, "suppressed": False, "reason": "not_configured", "deliveries": [record]}

        if not manual:
            if not self._enabled:
                return {"sent": False, "suppressed": True, "reason": "disabled", "deliveries": []}
            if SEVERITY_LEVELS[fields["severity"]] < SEVERITY_LEVELS[self._min_severity]:
                return {"sent": False, "suppressed": True, "reason": "below_min_severity", "deliveries": []}
            if self.is_rule_muted(fields["rule_key"], fields["target"]):
                return {"sent": False, "suppressed": True, "reason": "rule_muted", "deliveries": []}
            now_mono = self._monotonic_fn()
            last_sent = self._notified_at.get(event_id)
            if last_sent is not None and (now_mono - last_sent) < self._dedup_cooldown_seconds:
                return {"sent": False, "suppressed": True, "reason": "dedup_cooldown", "deliveries": []}
            if not self._allow_rate_limit():
                return {"sent": False, "suppressed": True, "reason": "rate_limited", "deliveries": []}
        else:
            self._rate_timestamps.append(self._monotonic_fn())

        targets = self._target_chats_for_outbound()
        text = self.format_alert_message(event, actor_override=actor)
        reply_markup = self.build_inline_keyboard(event_id, fields["status"])
        deliveries: list[dict[str, Any]] = []
        sent_count = 0

        for chat_id in targets:
            try:
                resp = await self._transport.send_message(
                    chat_id,
                    text,
                    reply_markup=reply_markup,
                    parse_mode="HTML",
                )
                msg_id = int(resp.get("message_id")) if resp.get("message_id") is not None else None
                if msg_id is not None:
                    tracked = self._tracked_messages.setdefault(event_id, [])
                    pair = (chat_id, msg_id)
                    if pair not in tracked:
                        tracked.append(pair)
                sent_count += 1
                deliveries.append(
                    self._record_delivery(
                        direction="outbound",
                        action=action,
                        status="sent",
                        chat_id=chat_id,
                        event_id=event_id,
                        message_id=msg_id,
                        actor=actor,
                    )
                )
            except Exception as exc:
                safe_err = redact_secret(str(exc), self._bot_token)
                deliveries.append(
                    self._record_delivery(
                        direction="outbound",
                        action=action,
                        status="failed",
                        chat_id=chat_id,
                        event_id=event_id,
                        actor=actor,
                        error=safe_err,
                    )
                )

        if sent_count > 0:
            self._notified_at[event_id] = self._monotonic_fn()

        return {
            "sent": sent_count > 0,
            "suppressed": False,
            "reason": None if sent_count > 0 else "delivery_failed",
            "deliveries": deliveries,
        }

    async def send_test(
        self,
        chat_id: str | None = None,
        message: str | None = None,
        *,
        actor: str = "operator",
    ) -> dict[str, Any]:
        """Send a test message to a validated chat target and record the delivery."""
        if self._mode == "live" and not self.is_configured:
            raise ValueError("Telegram live mode requires TELEGRAM_BOT_TOKEN and TELEGRAM_ALLOWED_CHAT_IDS.")

        if chat_id is not None and str(chat_id).strip():
            target_chat = str(chat_id).strip()
            if not self._is_chat_allowed(target_chat):
                raise PermissionError("Target chat_id is not in TELEGRAM_ALLOWED_CHAT_IDS.")
        else:
            targets = self._target_chats_for_outbound()
            if not targets:
                raise ValueError("No allowed Telegram chat target configured.")
            target_chat = targets[0]

        safe_body = html.escape(
            str(message).strip() if message and str(message).strip() else "Network Event Management Telegram test."
        )
        ts_display = self._format_local_timestamp()
        text = (
            "<b>[TEST] Network Event Management</b>\n"
            f"{safe_body}\n"
            f"<b>Actor:</b> {html.escape(actor)}\n"
            f"<b>Time:</b> {html.escape(ts_display)}"
        )

        try:
            resp = await self._transport.send_message(target_chat, text, parse_mode="HTML")
            msg_id = int(resp.get("message_id")) if resp.get("message_id") is not None else None
            return self._record_delivery(
                direction="outbound",
                action="test",
                status="sent",
                chat_id=target_chat,
                message_id=msg_id,
                actor=actor,
            )
        except Exception as exc:
            safe_err = redact_secret(str(exc), self._bot_token)
            return self._record_delivery(
                direction="outbound",
                action="test",
                status="failed",
                chat_id=target_chat,
                actor=actor,
                error=safe_err,
            )

    async def sync_alert_update(
        self,
        event: Mapping[str, Any],
        *,
        action: str,
        actor: str,
        source: str = "operator",
    ) -> dict[str, Any]:
        """Edit tracked Telegram alert cards when status changes outside Telegram."""
        # Ping-pong guard: mutations originating from Telegram must never echo back outbound.
        if source == "telegram":
            return {"synced": 0, "skipped": True, "reason": "source_telegram"}

        fields = self._extract_event_fields(event)
        event_id = fields["event_id"]
        self._event_cache[event_id] = dict(event)
        tracked = self._tracked_messages.get(event_id, [])
        if not tracked:
            return {"synced": 0, "skipped": True, "reason": "no_tracked_messages"}

        text = self.format_alert_message(
            event,
            action_note=f"{action} ({fields['status']})",
            actor_override=actor,
        )
        reply_markup = self.build_inline_keyboard(event_id, fields["status"])
        synced = 0
        deliveries: list[dict[str, Any]] = []

        for chat_id, msg_id in list(tracked):
            try:
                await self._transport.edit_message_text(
                    chat_id,
                    msg_id,
                    text,
                    reply_markup=reply_markup,
                    parse_mode="HTML",
                )
                synced += 1
                deliveries.append(
                    self._record_delivery(
                        direction="outbound",
                        action="sync_edit",
                        status="edited",
                        chat_id=chat_id,
                        event_id=event_id,
                        message_id=msg_id,
                        actor=actor,
                    )
                )
            except Exception as exc:
                deliveries.append(
                    self._record_delivery(
                        direction="outbound",
                        action="sync_edit",
                        status="failed",
                        chat_id=chat_id,
                        event_id=event_id,
                        message_id=msg_id,
                        actor=actor,
                        error=redact_secret(str(exc), self._bot_token),
                    )
                )

        return {"synced": synced, "skipped": False, "deliveries": deliveries}

    async def handle_inbound_update(
        self,
        update: Mapping[str, Any],
        *,
        state_callbacks: Any,
    ) -> dict[str, Any]:
        """Process inbound Telegram commands and inline callback queries fail-closed."""
        cb = _resolve_callbacks(state_callbacks)

        if "callback_query" in update and isinstance(update["callback_query"], Mapping):
            return await self._handle_callback_query(update["callback_query"], cb)

        if "message" in update and isinstance(update["message"], Mapping):
            return await self._handle_message_command(update["message"], cb)

        return {"ok": False, "handled": False, "reason": "unsupported_update"}

    async def _safe_send_message(
        self,
        chat_id: str,
        text: str,
        **kwargs: Any,
    ) -> dict[str, Any] | None:
        try:
            return await self._transport.send_message(chat_id, text, **kwargs)
        except Exception:
            return None

    async def _safe_answer_callback(
        self,
        cq_id: str,
        text: str,
        *,
        show_alert: bool = False,
    ) -> None:
        if not cq_id:
            return
        try:
            await self._transport.answer_callback_query(cq_id, text, show_alert=show_alert)
        except Exception:
            return

    async def _safe_edit_card(
        self,
        chat_id: str,
        message_id: int,
        text: str,
        *,
        reply_markup: dict[str, Any],
    ) -> bool:
        try:
            await self._transport.edit_message_text(
                chat_id,
                message_id,
                text,
                reply_markup=reply_markup,
                parse_mode="HTML",
            )
            return True
        except Exception:
            return False

    async def _handle_callback_query(
        self,
        cq: Mapping[str, Any],
        cb: _ResolvedCallbacks,
    ) -> dict[str, Any]:
        cq_id = str(cq.get("id") or "")
        msg = cq.get("message") or {}
        chat_id = str((msg.get("chat") or {}).get("id", "") or "")
        raw_msg_id = msg.get("message_id")
        message_id = int(raw_msg_id) if raw_msg_id is not None else None
        data = str(cq.get("data") or "")
        from_user = cq.get("from") or {}
        actor = str(
            from_user.get("username")
            or from_user.get("first_name")
            or from_user.get("id")
            or "telegram_user"
        )

        if not self._is_chat_allowed(chat_id):
            self._record_delivery(
                direction="inbound",
                action="callback",
                status="rejected",
                chat_id=chat_id,
                message_id=message_id,
                actor=actor,
                error="Unauthorized Telegram chat_id.",
            )
            await self._safe_answer_callback(cq_id, "Unauthorized chat", show_alert=True)
            return {"ok": False, "handled": False, "reason": "unauthorized_chat"}

        if ":" not in data:
            await self._safe_answer_callback(cq_id, "Unsupported action")
            return {"ok": False, "handled": False, "reason": "invalid_callback_data"}

        op, raw_key = data.split(":", 1)
        event_id = self._resolve_callback_event_id(raw_key)

        if op == "a":
            updated_event: dict[str, Any] | None = None
            if cb.acknowledge_event is not None:
                updated_event = cb.acknowledge_event(event_id, actor=actor, source="telegram")
            if updated_event is None:
                await self._safe_answer_callback(cq_id, "Alert not found", show_alert=True)
                return {"ok": False, "handled": True, "action": "ack", "reason": "event_not_found"}

            self._event_cache[event_id] = dict(updated_event)
            card_text = self.format_alert_message(
                updated_event,
                action_note="Acknowledged via Telegram",
                actor_override=actor,
            )
            card_kb = self.build_inline_keyboard(event_id, "Acknowledged")
            edited_targets: set[tuple[str, int]] = set()
            for tracked_chat, tracked_msg_id in list(self._tracked_messages.get(event_id, [])):
                edited_targets.add((str(tracked_chat), int(tracked_msg_id)))
                await self._safe_edit_card(str(tracked_chat), int(tracked_msg_id), card_text, reply_markup=card_kb)
            if message_id is not None and (chat_id, message_id) not in edited_targets:
                await self._safe_edit_card(chat_id, message_id, card_text, reply_markup=card_kb)

            await self._safe_answer_callback(cq_id, f"Acknowledged {event_id}")
            self._record_delivery(
                direction="inbound",
                action="ack",
                status="processed",
                chat_id=chat_id,
                event_id=event_id,
                message_id=message_id,
                actor=actor,
            )
            return {"ok": True, "handled": True, "action": "ack", "event_id": event_id}

        if op == "m":
            event = cb.get_event(event_id) if cb.get_event is not None else self._event_cache.get(event_id)
            rule_key = (
                str(event.get("ruleId") or event.get("rule_key") or event.get("rule_id") or event.get("rule") or event_id)
                if event
                else event_id
            )
            mute = self.create_mute(
                rule_key,
                60,
                reason=f"Muted from Telegram alert {event_id}",
                muted_by=actor,
            )
            await self._safe_answer_callback(cq_id, f"Muted rule {rule_key} for 60m")
            self._record_delivery(
                direction="inbound",
                action="mute",
                status="processed",
                chat_id=chat_id,
                event_id=event_id,
                message_id=message_id,
                actor=actor,
            )
            return {"ok": True, "handled": True, "action": "mute", "event_id": event_id, "mute": mute}

        await self._safe_answer_callback(cq_id, "Unknown action")
        return {"ok": False, "handled": False, "reason": "unknown_callback_op"}

    async def _handle_message_command(
        self,
        msg: Mapping[str, Any],
        cb: _ResolvedCallbacks,
    ) -> dict[str, Any]:
        chat_id = str((msg.get("chat") or {}).get("id", "") or "")
        text = str(msg.get("text") or "").strip()
        from_user = msg.get("from") or {}
        actor = str(
            from_user.get("username")
            or from_user.get("first_name")
            or from_user.get("id")
            or "telegram_user"
        )

        if not self._is_chat_allowed(chat_id):
            self._record_delivery(
                direction="inbound",
                action="command",
                status="rejected",
                chat_id=chat_id,
                actor=actor,
                error="Unauthorized Telegram chat_id.",
            )
            return {"ok": False, "handled": False, "reason": "unauthorized_chat"}

        if not text.startswith("/"):
            return {"ok": False, "handled": False, "reason": "not_a_command"}

        parts = text.split()
        cmd = parts[0].split("@", 1)[0].lower()

        if cmd == "/status":
            summary = cb.get_status_summary() if cb.get_status_summary is not None else {}
            status_snap = self.get_status()
            reply = (
                "<b>NEM Bot Status</b>\n"
                f"Mode: <code>{html.escape(status_snap['mode'])}</code>\n"
                f"Min severity: <code>{html.escape(status_snap['min_severity'])}</code>\n"
                f"Active mutes: {status_snap['stats']['active_mutes']}"
            )
            if summary:
                reply += "\n" + "\n".join(
                    f"{html.escape(str(k))}: <code>{html.escape(str(v))}</code>"
                    for k, v in summary.items()
                )
            resp = await self._safe_send_message(chat_id, reply, parse_mode="HTML")
            self._record_delivery(
                direction="inbound",
                action="status",
                status="processed" if resp else "failed",
                chat_id=chat_id,
                message_id=resp.get("message_id") if resp else None,
                actor=actor,
            )
            return {"ok": True, "handled": True, "action": "status"}

        if cmd == "/last":
            events = cb.list_recent_events(5) if cb.list_recent_events is not None else []
            if not events:
                reply = "No recent alerts available."
            else:
                lines = ["<b>Recent Alerts</b>"]
                for item in events[:5]:
                    f = self._extract_event_fields(item)
                    lines.append(
                        f"- <code>{html.escape(f['event_id'])}</code> [{html.escape(f['severity'].upper())}] "
                        f"{html.escape(f['title'])} ({html.escape(f['status'])})"
                    )
                reply = "\n".join(lines)
            resp = await self._safe_send_message(chat_id, reply, parse_mode="HTML")
            self._record_delivery(
                direction="inbound",
                action="last",
                status="processed" if resp else "failed",
                chat_id=chat_id,
                message_id=resp.get("message_id") if resp else None,
                actor=actor,
            )
            return {"ok": True, "handled": True, "action": "last", "count": len(events[:5])}

        if cmd == "/ack":
            if len(parts) < 2:
                await self._safe_send_message(chat_id, "Usage: /ack &lt;event_id&gt;", parse_mode="HTML")
                return {"ok": False, "handled": True, "action": "ack", "reason": "missing_event_id"}
            event_id = parts[1].strip()
            updated = (
                cb.acknowledge_event(event_id, actor=actor, source="telegram")
                if cb.acknowledge_event is not None
                else None
            )
            if updated is None:
                await self._safe_send_message(
                    chat_id,
                    f"Alert <code>{html.escape(event_id)}</code> not found.",
                    parse_mode="HTML",
                )
                return {"ok": False, "handled": True, "action": "ack", "reason": "event_not_found"}

            self._event_cache[event_id] = dict(updated)
            ack_text = self.format_alert_message(
                updated,
                action_note="Acknowledged via Telegram",
                actor_override=actor,
            )
            ack_kb = self.build_inline_keyboard(event_id, "Acknowledged")
            for tracked_chat, tracked_msg_id in self._tracked_messages.get(event_id, []):
                await self._safe_edit_card(tracked_chat, tracked_msg_id, ack_text, reply_markup=ack_kb)
            resp = await self._safe_send_message(
                chat_id,
                f"Acknowledged <code>{html.escape(event_id)}</code>.",
                parse_mode="HTML",
            )
            self._record_delivery(
                direction="inbound",
                action="ack",
                status="processed" if resp else "failed",
                chat_id=chat_id,
                event_id=event_id,
                message_id=resp.get("message_id") if resp else None,
                actor=actor,
            )
            return {"ok": True, "handled": True, "action": "ack", "event_id": event_id}

        if cmd == "/mute":
            if len(parts) < 2:
                await self._safe_send_message(
                    chat_id,
                    "Usage: /mute &lt;rule_key&gt; [minutes]",
                    parse_mode="HTML",
                )
                return {"ok": False, "handled": True, "action": "mute", "reason": "missing_rule_key"}
            rule_key = parts[1].strip()
            minutes = 60
            if len(parts) >= 3:
                try:
                    minutes = int(parts[2])
                except ValueError:
                    await self._safe_send_message(
                        chat_id,
                        "Invalid minutes value; expected integer 1..10080.",
                        parse_mode="HTML",
                    )
                    return {"ok": False, "handled": True, "action": "mute", "reason": "invalid_minutes"}
            try:
                mute = self.create_mute(rule_key, minutes, reason="Muted via /mute command", muted_by=actor)
            except ValueError as exc:
                await self._safe_send_message(chat_id, html.escape(str(exc)), parse_mode="HTML")
                return {"ok": False, "handled": True, "action": "mute", "reason": "invalid_mute_bounds"}

            resp = await self._safe_send_message(
                chat_id,
                f"Muted rule <code>{html.escape(rule_key)}</code> for {minutes}m.",
                parse_mode="HTML",
            )
            self._record_delivery(
                direction="inbound",
                action="mute",
                status="processed" if resp else "failed",
                chat_id=chat_id,
                message_id=resp.get("message_id") if resp else None,
                actor=actor,
            )
            return {"ok": True, "handled": True, "action": "mute", "mute": mute}

        return {"ok": False, "handled": False, "reason": "unknown_command"}
