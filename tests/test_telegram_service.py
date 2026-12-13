"""Unit and security tests for app.telegram_service."""

from __future__ import annotations

import asyncio
import io
import logging
import urllib.error
from datetime import UTC, datetime, timedelta
from unittest.mock import patch
from zoneinfo import ZoneInfoNotFoundError

import pytest

from app.telegram_service import (
    DELIVERY_LOG_MAXLEN,
    MAX_CALLBACK_DATA_BYTES,
    SimulatedTelegramTransport,
    TelegramService,
    TelegramTransportError,
    UrllibTelegramTransport,
    mask_chat_id,
)


def _sample_event(
    *,
    event_id: str = "EVT-2610-099",
    severity: str = "Critical",
    state: str = "New",
    rule_id: str = "100999",
    title: str = "BGP Flap <script>alert(1)</script>",
) -> dict:
    return {
        "eventId": event_id,
        "ruleId": rule_id,
        "title": title,
        "severity": severity,
        "state": state,
        "srcIp": "10.254.0.99",
        "asset": "vnpt-agg-switch-05",
        "timestamp": "2026-10-25T18:12:04Z",
        "detail": "Superior BPDU <b>blocked</b>",
    }


def test_severity_filtering_and_manual_override() -> None:
    svc = TelegramService(env={"TELEGRAM_MODE": "simulated", "TELEGRAM_MIN_SEVERITY": "high"})

    low_res = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-LOW", severity="Low")))
    assert low_res["sent"] is False
    assert low_res["suppressed"] is True
    assert low_res["reason"] == "below_min_severity"

    med_res = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-MED", severity="Medium")))
    assert med_res["sent"] is False
    assert med_res["reason"] == "below_min_severity"

    high_res = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-HIGH", severity="High")))
    assert high_res["sent"] is True
    assert high_res["deliveries"][0]["action"] == "notify"

    manual_res = asyncio.run(
        svc.notify_alert(_sample_event(event_id="EVT-LOW", severity="Low"), manual=True, actor="analyst1")
    )
    assert manual_res["sent"] is True
    assert manual_res["deliveries"][0]["action"] == "manual_notify"
    assert isinstance(svc.transport, SimulatedTelegramTransport)
    assert len(svc.transport.sent_history) == 2


def test_rule_mute_lifecycle_bounds_expiry_and_suppression() -> None:
    clock = [datetime(2026, 10, 26, 1, 0, 0, tzinfo=UTC)]
    svc = TelegramService(env={"TELEGRAM_MODE": "simulated"}, now_fn=lambda: clock[0])

    with pytest.raises(ValueError):
        svc.create_mute("", 60)
    with pytest.raises(ValueError):
        svc.create_mute("100999", 0)
    with pytest.raises(ValueError):
        svc.create_mute("100999", 10081)
    with pytest.raises(ValueError):
        svc.create_mute("100999", True)  # type: ignore[arg-type]

    min_mute = svc.create_mute("100100", 1, reason="Min boundary")
    max_mute = svc.create_mute("100999", 10080, target="vnpt-agg-switch-05", muted_by="admin")
    assert min_mute["duration_minutes"] == 1
    assert max_mute["duration_minutes"] == 10080
    assert svc.is_rule_muted("100999", "vnpt-agg-switch-05") is True
    assert svc.is_rule_muted("100999", "other-switch") is False

    suppressed = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-MUTE-1")))
    assert suppressed["sent"] is False
    assert suppressed["reason"] == "rule_muted"

    # Manual push still overrides mute.
    manual = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-MUTE-1"), manual=True))
    assert manual["sent"] is True

    # Deleting mute lifts suppression; advancing past 1 minute expires min_mute.
    assert svc.delete_mute(max_mute["id"]) is True
    assert svc.delete_mute("mute-missing") is False
    assert svc.is_rule_muted("100999", "vnpt-agg-switch-05") is False

    clock[0] = clock[0] + timedelta(minutes=2)
    assert svc.is_rule_muted("100100") is False
    assert svc.list_mutes() == []


def test_sliding_window_rate_limit_boundary() -> None:
    mono = [1000.0]
    svc = TelegramService(env={"TELEGRAM_MODE": "simulated"}, monotonic_fn=lambda: mono[0])

    for idx in range(20):
        res = asyncio.run(svc.notify_alert(_sample_event(event_id=f"EVT-RL-{idx}")))
        assert res["sent"] is True

    blocked = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-RL-20")))
    assert blocked["sent"] is False
    assert blocked["suppressed"] is True
    assert blocked["reason"] == "rate_limited"

    # Advance past the 60s window and confirm slot opens again.
    mono[0] = 1061.0
    reopened = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-RL-21")))
    assert reopened["sent"] is True


def test_urllib_transport_redacts_token_on_url_and_http_errors(caplog: pytest.LogCaptureFixture) -> None:
    secret_token = "123456:SUPER_SECRET_BOT_TOKEN_VALUE"
    transport = UrllibTelegramTransport(secret_token, timeout=5.0)
    caplog.set_level(logging.WARNING)

    url_err = urllib.error.URLError(
        f"Failed connecting to https://api.telegram.org/bot{secret_token}/sendMessage"
    )
    with patch("urllib.request.urlopen", side_effect=url_err):
        with pytest.raises(TelegramTransportError) as exc_info:
            asyncio.run(transport.send_message("99999", "hello"))
    assert secret_token not in str(exc_info.value)
    assert "SUPER_SECRET_BOT_TOKEN_VALUE" not in str(exc_info.value)
    assert "bot[REDACTED]" in str(exc_info.value)
    assert exc_info.value.__cause__ is None

    http_err = urllib.error.HTTPError(
        url=f"https://api.telegram.org/bot{secret_token}/sendMessage",
        code=401,
        msg=f"Unauthorized bot{secret_token}",
        hdrs=None,  # type: ignore[arg-type]
        fp=io.BytesIO(f'{{"description":"bad bot{secret_token}"}}'.encode()),
    )
    with patch("urllib.request.urlopen", side_effect=http_err):
        with pytest.raises(TelegramTransportError) as http_exc_info:
            asyncio.run(transport.send_message("99999", "hello"))
    assert secret_token not in str(http_exc_info.value)
    assert "bot[REDACTED]" in str(http_exc_info.value)
    for rec in caplog.records:
        assert secret_token not in rec.getMessage()


def test_verify_webhook_secret_fail_closed() -> None:
    unconfigured = TelegramService(env={"TELEGRAM_MODE": "live"})
    assert unconfigured.verify_webhook_secret("") is False
    assert unconfigured.verify_webhook_secret(None) is False
    assert unconfigured.verify_webhook_secret("anything") is False

    configured = TelegramService(env={"TELEGRAM_MODE": "live", "TELEGRAM_WEBHOOK_SECRET": "sec-abc-123"})
    assert configured.verify_webhook_secret(None) is False
    assert configured.verify_webhook_secret("wrong") is False
    assert configured.verify_webhook_secret("sec-abc-123") is True


def test_should_run_polling_matrix() -> None:
    live_polling = TelegramService(
        env={
            "TELEGRAM_MODE": "live",
            "TELEGRAM_POLLING_ENABLED": "true",
            "TELEGRAM_BOT_TOKEN": "123:ABC",
            "TELEGRAM_ALLOWED_CHAT_IDS": "12345",
        }
    )
    assert live_polling.should_run_polling("test", "legacy") is False
    assert live_polling.should_run_polling("production", "api_v1") is False
    assert live_polling.should_run_polling("production", "legacy") is True
    assert live_polling.should_run_polling("development", "legacy") is True

    missing_chats_polling = TelegramService(
        env={
            "TELEGRAM_MODE": "live",
            "TELEGRAM_POLLING_ENABLED": "true",
            "TELEGRAM_BOT_TOKEN": "123:ABC",
        }
    )
    assert missing_chats_polling.should_run_polling("production", "legacy") is False

    sim_polling = TelegramService(env={"TELEGRAM_MODE": "simulated", "TELEGRAM_POLLING_ENABLED": "true"})
    assert sim_polling.should_run_polling("production", "legacy") is False

    disabled_polling = TelegramService(env={"TELEGRAM_MODE": "live", "TELEGRAM_POLLING_ENABLED": "false"})
    assert disabled_polling.should_run_polling("production", "legacy") is False


def test_settings_validation_and_status_snapshot() -> None:
    svc = TelegramService(
        env={
            "TELEGRAM_MODE": "live",
            "TELEGRAM_BOT_TOKEN": "999999:SECRET_SHOULD_NOT_APPEAR",
            "TELEGRAM_WEBHOOK_SECRET": "SECRET_WEBHOOK",
            "TELEGRAM_ALLOWED_CHAT_IDS": "-1001234567890, 987654321",
        }
    )
    status = svc.get_status()
    assert status["mode"] == "live"
    assert status["configured"] is True
    assert status["allowed_chat_count"] == 2
    assert status["allowed_chat_ids_masked"] == ["-100***7890", "***4321"]
    assert "999999:SECRET_SHOULD_NOT_APPEAR" not in str(status)
    assert "SECRET_WEBHOOK" not in str(status)
    assert mask_chat_id("1234") == "***"

    with pytest.raises(ValueError):
        svc.update_settings({"bot_token": "override"})
    with pytest.raises(ValueError):
        svc.update_settings({"allowed_chat_ids": ["1"]})
    with pytest.raises(ValueError):
        svc.update_settings({"rate_limit": 0})
    with pytest.raises(ValueError):
        svc.update_settings({"rate_window_seconds": 3601})
    with pytest.raises(ValueError):
        svc.update_settings({"min_severity": "extreme"})
    with pytest.raises(ValueError):
        svc.update_settings({"timezone": "Mars/Olympus"})

    updated = svc.update_settings(
        {
            "enabled": False,
            "min_severity": "Critical",
            "rate_limit": 50,
            "rate_window_seconds": 120,
            "timezone": "Asia/Ho_Chi_Minh",
        }
    )
    assert updated["enabled"] is False
    assert updated["min_severity"] == "critical"
    assert updated["rate_limit"] == 50
    assert updated["rate_window_seconds"] == 120


def test_bidirectional_sync_loop_prevention_and_unauthorized_chat_rejection() -> None:
    transport = SimulatedTelegramTransport()
    svc = TelegramService(
        env={
            "TELEGRAM_MODE": "live",
            "TELEGRAM_BOT_TOKEN": "123:TOKEN",
            "TELEGRAM_ALLOWED_CHAT_IDS": "-1001234567890",
            "TELEGRAM_APP_URL": "https://soc.vnpt.local",
        },
        transport=transport,
    )

    event = _sample_event(event_id="EVT-SYNC-1")
    notify_res = asyncio.run(svc.notify_alert(event))
    assert notify_res["sent"] is True
    sent_msg = transport.sent_history[0]
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in sent_msg["text"]
    assert "2026-10-26 01:12:04 GMT+7" in sent_msg["text"]
    msg_id = sent_msg["message_id"]

    # Unauthorized chat_id rejected fail-closed (even when allowlist is empty in live mode).
    unauth_res = asyncio.run(
        svc.handle_inbound_update(
            {
                "callback_query": {
                    "id": "cq-unauth",
                    "from": {"username": "intruder"},
                    "message": {"chat": {"id": "-100999999"}, "message_id": msg_id},
                    "data": "a:EVT-SYNC-1",
                }
            },
            state_callbacks={"acknowledge_event": lambda *_args, **_kw: event},
        )
    )
    assert unauth_res["ok"] is False
    assert unauth_res["reason"] == "unauthorized_chat"

    empty_allowlist_svc = TelegramService(
        env={"TELEGRAM_MODE": "live", "TELEGRAM_BOT_TOKEN": "123:TOKEN"},
        transport=SimulatedTelegramTransport(),
    )
    fail_closed_res = asyncio.run(
        empty_allowlist_svc.handle_inbound_update(
            {"message": {"chat": {"id": "simulated-soc"}, "text": "/status"}},
            state_callbacks={},
        )
    )
    assert fail_closed_res["ok"] is False
    assert fail_closed_res["reason"] == "unauthorized_chat"

    # Authorized Telegram callback a:<id> updates alert with source="telegram" and edits card inline.
    ack_calls: list[tuple[str, str, str]] = []

    def ack_cb(event_id: str, *, actor: str, source: str) -> dict:
        ack_calls.append((event_id, actor, source))
        event["state"] = "Acknowledged"
        event["ackedBy"] = actor
        return dict(event)

    tg_ack = asyncio.run(
        svc.handle_inbound_update(
            {
                "callback_query": {
                    "id": "cq-1",
                    "from": {"username": "soc_lead"},
                    "message": {"chat": {"id": "-1001234567890"}, "message_id": msg_id},
                    "data": "a:EVT-SYNC-1",
                }
            },
            state_callbacks={"acknowledge_event": ack_cb, "get_event": lambda _eid: event},
        )
    )
    assert tg_ack["ok"] is True
    assert ack_calls == [("EVT-SYNC-1", "soc_lead", "telegram")]
    edited_card = transport.messages[("-1001234567890", msg_id)]
    assert edited_card["edits"] == 1
    assert all(
        btn.get("text") != "Acknowledge"
        for btn in edited_card["reply_markup"]["inline_keyboard"][0]
    )

    # Ping-pong prevention: sync_alert_update with source="telegram" must no-op.
    loop_guard = asyncio.run(
        svc.sync_alert_update(event, action="acknowledge", actor="soc_lead", source="telegram")
    )
    assert loop_guard["skipped"] is True
    assert loop_guard["reason"] == "source_telegram"
    assert edited_card["edits"] == 1

    # Operator Web UI resolve edits the tracked Telegram card and logs sync_edit.
    event["state"] = "Resolved"
    web_sync = asyncio.run(
        svc.sync_alert_update(event, action="resolve", actor="admin", source="operator")
    )
    assert web_sync["skipped"] is False
    assert web_sync["synced"] == 1
    assert edited_card["edits"] == 2
    assert web_sync["deliveries"][0]["action"] == "sync_edit"


def test_callback_data_64_utf8_byte_limit_and_test_send_boundaries() -> None:
    transport = SimulatedTelegramTransport()
    svc = TelegramService(env={"TELEGRAM_MODE": "simulated"}, transport=transport)

    # Long multi-byte UTF-8 event ID (> 64 bytes).
    long_id = "EVT-" + ("ă" * 40)
    res = asyncio.run(svc.notify_alert(_sample_event(event_id=long_id)))
    assert res["sent"] is True
    buttons = transport.sent_history[0]["reply_markup"]["inline_keyboard"][0]
    cb_values = [b["callback_data"] for b in buttons if "callback_data" in b]
    assert len(cb_values) == 2
    for cb in cb_values:
        assert len(cb.encode("utf-8")) <= MAX_CALLBACK_DATA_BYTES

    # Resolving the compacted callback_data maps back to the original long event_id.
    ack_cb_data = next(cb for cb in cb_values if cb.startswith("a:"))
    seen_ids: list[str] = []
    inbound = asyncio.run(
        svc.handle_inbound_update(
            {
                "callback_query": {
                    "id": "cq-long",
                    "from": {"username": "tester"},
                    "message": {
                        "chat": {"id": "simulated-soc"},
                        "message_id": transport.sent_history[0]["message_id"],
                    },
                    "data": ack_cb_data,
                }
            },
            state_callbacks={
                "acknowledge_event": lambda eid, actor, source: seen_ids.append(eid)
                or _sample_event(event_id=eid, state="Acknowledged")
            },
        )
    )
    assert inbound["ok"] is True
    assert seen_ids == [long_id]

    # Simulated send_test works out of the box; live send_test rejects unlisted chat_id.
    sim_test = asyncio.run(svc.send_test(actor="demo"))
    assert sim_test["status"] == "sent"
    assert sim_test["mode"] == "simulated"

    live_svc = TelegramService(
        env={
            "TELEGRAM_MODE": "live",
            "TELEGRAM_BOT_TOKEN": "123:ABC",
            "TELEGRAM_ALLOWED_CHAT_IDS": "111222333",
        },
        transport=SimulatedTelegramTransport(),
    )
    with pytest.raises(PermissionError):
        asyncio.run(live_svc.send_test(chat_id="999888777"))


def test_delivery_log_ring_buffer_bounded_newest_first() -> None:
    svc = TelegramService(env={"TELEGRAM_MODE": "simulated"})
    for idx in range(DELIVERY_LOG_MAXLEN + 25):
        asyncio.run(svc.send_test(message=f"msg-{idx}", actor="tester"))

    logs = svc.get_delivery_log(limit=DELIVERY_LOG_MAXLEN + 50)
    assert len(logs) == DELIVERY_LOG_MAXLEN
    assert logs[0]["message_id"] == DELIVERY_LOG_MAXLEN + 25
    assert logs[-1]["message_id"] == 26


def test_inbound_commands_and_mute_callback() -> None:
    transport = SimulatedTelegramTransport()
    svc = TelegramService(env={"TELEGRAM_MODE": "simulated"}, transport=transport)
    ev = _sample_event(event_id="EVT-CMD-1")
    asyncio.run(svc.notify_alert(ev))

    callbacks = {
        "get_event": lambda eid: ev if eid == "EVT-CMD-1" else None,
        "acknowledge_event": lambda eid, actor, source: (
            {**ev, "state": "Acknowledged", "ackedBy": actor} if eid == "EVT-CMD-1" else None
        ),
        "get_status_summary": lambda: {"open_alerts": 3},
        "list_recent_events": lambda limit: [ev][:limit],
    }

    status_res = asyncio.run(
        svc.handle_inbound_update(
            {"message": {"chat": {"id": "simulated-soc"}, "text": "/status@MyBot"}},
            state_callbacks=callbacks,
        )
    )
    assert status_res["ok"] is True

    last_res = asyncio.run(
        svc.handle_inbound_update(
            {"message": {"chat": {"id": "simulated-soc"}, "text": "/last"}},
            state_callbacks=callbacks,
        )
    )
    assert last_res["ok"] is True
    assert last_res["count"] == 1

    mute_cmd = asyncio.run(
        svc.handle_inbound_update(
            {"message": {"chat": {"id": "simulated-soc"}, "text": "/mute 100999 15"}},
            state_callbacks=callbacks,
        )
    )
    assert mute_cmd["ok"] is True
    assert svc.is_rule_muted("100999") is True

    mute_cb = asyncio.run(
        svc.handle_inbound_update(
            {
                "callback_query": {
                    "id": "cq-mute",
                    "from": {"username": "ops"},
                    "message": {"chat": {"id": "simulated-soc"}, "message_id": 1},
                    "data": "m:EVT-CMD-1",
                }
            },
            state_callbacks=callbacks,
        )
    )
    assert mute_cb["ok"] is True
    assert mute_cb["action"] == "mute"

    ack_cmd = asyncio.run(
        svc.handle_inbound_update(
            {"message": {"chat": {"id": "simulated-soc"}, "text": "/ack EVT-CMD-1"}},
            state_callbacks=callbacks,
        )
    )
    assert ack_cmd["ok"] is True
    assert transport.messages[("simulated-soc", 1)]["edits"] == 1


def test_windows_tzdata_missing_fallback_for_asia_ho_chi_minh() -> None:
    with patch("app.telegram_service.ZoneInfo", side_effect=ZoneInfoNotFoundError("no tzdata")):
        svc = TelegramService(env={"TELEGRAM_MODE": "simulated"})
        rendered = svc.format_alert_message(_sample_event())
        assert "2026-10-26 01:12:04 GMT+7" in rendered
        with pytest.raises(ValueError):
            svc.update_settings({"timezone": "America/New_York"})


def test_dedup_cooldown_disabled_and_sync_no_tracked_edge_cases() -> None:
    clock = [datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)]
    mono = [1000.0]
    svc = TelegramService(
        env={"TELEGRAM_MODE": "simulated"},
        now_fn=lambda: clock[0],
        monotonic_fn=lambda: mono[0],
    )

    # Disabled suppresses auto-notify cleanly, manual still works.
    svc.update_settings({"enabled": False})
    disabled_res = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-DIS")))
    assert disabled_res["sent"] is False
    assert disabled_res["reason"] == "disabled"

    # Re-enable and verify 900s dedup cooldown, manual override, and expiry.
    svc.update_settings({"enabled": True})
    first = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-DEDUP")))
    assert first["sent"] is True
    dup = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-DEDUP")))
    assert dup["sent"] is False
    assert dup["reason"] == "dedup_cooldown"
    manual_dup = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-DEDUP"), manual=True))
    assert manual_dup["sent"] is True

    clock[0] = clock[0] + timedelta(seconds=901)
    mono[0] += 901.0
    after_cd = asyncio.run(svc.notify_alert(_sample_event(event_id="EVT-DEDUP")))
    assert after_cd["sent"] is True

    # Untracked alert sync reports no_tracked_messages.
    untracked = asyncio.run(
        svc.sync_alert_update(_sample_event(event_id="EVT-NONE"), action="resolve", actor="admin")
    )
    assert untracked == {"synced": 0, "skipped": True, "reason": "no_tracked_messages"}


def test_non_ascii_webhook_secret_polling_config_guard_and_multichat_resilience() -> None:
    svc = TelegramService(
        env={
            "TELEGRAM_MODE": "live",
            "TELEGRAM_WEBHOOK_SECRET": "top-secret",
            "TELEGRAM_POLLING_ENABLED": "true",
        },
        transport=SimulatedTelegramTransport(),
    )
    # Missing token/chat_ids forces polling off even when live + polling enabled.
    assert svc.should_run_polling("production", "legacy") is False
    # Non-ASCII secret header must fail closed without TypeError.
    assert svc.verify_webhook_secret("bí-mật-việt") is False

    # Multi-chat a: sync + transport edit error resilience.
    class FlakyEditTransport(SimulatedTelegramTransport):
        async def edit_message_text(self, chat_id, message_id, text, *, reply_markup=None, parse_mode="HTML"):
            if chat_id == "222":
                raise TelegramTransportError("Bad Request: message is not modified")
            return await super().edit_message_text(
                chat_id, message_id, text, reply_markup=reply_markup, parse_mode=parse_mode
            )

    multi_svc = TelegramService(
        env={
            "TELEGRAM_MODE": "live",
            "TELEGRAM_BOT_TOKEN": "123:ABC",
            "TELEGRAM_ALLOWED_CHAT_IDS": "111,222",
        },
        transport=FlakyEditTransport(),
    )
    observed_ev = {
        "eventId": "EVT-OBS-1",
        "title": "SSH Brute Force",
        "severity": "Critical",
        "rule": "SSH-BRUTE",
        "observedDate": "26 Oct 2026",
        "observedTime": "01:12:04 GMT+7",
    }
    sent = asyncio.run(multi_svc.notify_alert(observed_ev))
    assert sent["sent"] is True
    assert "2026-10-26 01:12:04 GMT+7" in multi_svc.format_alert_message(observed_ev)

    res = asyncio.run(
        multi_svc.handle_inbound_update(
            {
                "callback_query": {
                    "id": "cq-multi",
                    "from": {"username": "ops"},
                    "message": {"chat": {"id": "111"}, "message_id": 1},
                    "data": "a:EVT-OBS-1",
                }
            },
            state_callbacks={"acknowledge_event": lambda eid, actor, source: {**observed_ev, "state": "Acknowledged"}},
        )
    )
    assert res["ok"] is True
    assert multi_svc._transport.messages[("111", 1)]["edits"] == 1


