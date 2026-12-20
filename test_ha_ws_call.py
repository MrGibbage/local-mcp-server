"""ha_ws_call: allowlisted HA websocket admin commands (registry edits etc.).

Added 2026-12-20 after renaming Tuya Local entities had to be done by hand:
the REST API has no entity-registry endpoints, only the websocket API does.
"""
from __future__ import annotations

import os

os.environ.setdefault("CONFIG_PATH", os.path.join(os.path.dirname(__file__), "config.example.yaml"))

import pytest  # noqa: E402

import server  # noqa: E402

ALLOW = {
    "read": ["config/entity_registry/list", "config_entries/get"],
    "write": ["config/entity_registry/update"],
}


@pytest.fixture
def ws(monkeypatch):
    sent: list[tuple] = []
    replies: dict = {}

    def fake_ws(msg_type, payload=None):
        sent.append((msg_type, payload))
        return replies.get(msg_type, {"success": True, "result": None})

    cfg = {"api_services": {"homeassistant": {"base_url": "http://ha:8123/api", "ws_allowlist": ALLOW}}}
    monkeypatch.setattr(server, "_load_config", lambda: cfg)
    monkeypatch.setattr(server, "_ha_ws", fake_ws)
    return sent, replies, cfg


def test_write_requires_confirmation(ws):
    sent, _, _ = ws
    r = server.ha_ws_call("config/entity_registry/update",
                          {"entity_id": "switch.a", "new_entity_id": "switch.b"})
    assert r["ok"] is False and "confirmed=True" in r["error"]
    assert sent == []


def test_confirmed_write_is_sent(ws):
    sent, replies, _ = ws
    replies["config/entity_registry/update"] = {
        "success": True, "result": {"entity_entry": {"entity_id": "switch.b"}}}
    r = server.ha_ws_call("config/entity_registry/update",
                          {"entity_id": "switch.a", "new_entity_id": "switch.b"}, confirmed=True)
    assert r["ok"] is True
    assert r["result"]["entity_entry"]["entity_id"] == "switch.b"
    assert sent == [("config/entity_registry/update",
                     {"entity_id": "switch.a", "new_entity_id": "switch.b"})]


def test_read_needs_no_confirmation(ws):
    sent, replies, _ = ws
    replies["config_entries/get"] = {"success": True, "result": [{"entry_id": "x"}]}
    r = server.ha_ws_call("config_entries/get", {"domain": "tuya_local"})
    assert r["ok"] is True and r["total"] == 1
    assert sent == [("config_entries/get", {"domain": "tuya_local"})]


def test_unlisted_type_refused_and_lists_allowlist(ws):
    sent, _, _ = ws
    r = server.ha_ws_call("config/area_registry/delete", {"area_id": "garage"}, confirmed=True)
    assert r["ok"] is False and "not on" in r["error"]
    assert "config/entity_registry/update" in r["error"]
    assert sent == []


@pytest.mark.parametrize("bad", [
    "auth", "auth/long_lived_access_token", "auth/refresh_tokens", "config/auth/list",
    "config/auth_provider/homeassistant/create", "application_credentials/list",
    "cloud/status", "backup/info", "hassio/update/addon", "supervisor/api",
    "call_service", "execute_script", "fire_event", "subscribe_events",
    "config_entries/flow/progress", "config_entries/subentries/flow",
])
def test_denied_families_refused_even_if_allowlisted(ws, bad):
    sent, _, cfg = ws
    cfg["api_services"]["homeassistant"]["ws_allowlist"] = {"read": [bad], "write": [bad]}
    r = server.ha_ws_call(bad, {}, confirmed=True)
    assert r["ok"] is False and "permanently denied" in r["error"]
    assert sent == []


def test_automation_types_not_caught_by_auth_prefix(ws):
    _, _, cfg = ws
    cfg["api_services"]["homeassistant"]["ws_allowlist"] = {"read": ["automation/config"]}
    assert server.ha_ws_call("automation/config", {"entity_id": "automation.x"})["ok"] is True


@pytest.mark.parametrize("key", ["id", "type"])
def test_payload_cannot_override_id_or_type(ws, key):
    sent, _, _ = ws
    r = server.ha_ws_call("config_entries/get", {key: "auth/long_lived_access_token"})
    assert r["ok"] is False and sent == []


def test_redaction_marker_in_payload_refused(ws):
    sent, _, _ = ws
    r = server.ha_ws_call("config/entity_registry/update",
                          {"entity_id": "x.y", "name": "[REDACTED-BY-PROXY]"}, confirmed=True)
    assert r["ok"] is False and "redaction marker" in r["error"]
    assert sent == []


def test_list_filter_and_truncation(ws):
    _, replies, _ = ws
    rows = [{"entity_id": f"switch.garage_{i}"} for i in range(5)] + [{"entity_id": "light.kitchen"}]
    replies["config/entity_registry/list"] = {"success": True, "result": rows}
    r = server.ha_ws_call("config/entity_registry/list", contains="GARAGE", max_items=3)
    assert r["total"] == 5 and r["truncated"] is True
    assert [x["entity_id"] for x in r["result"]] == ["switch.garage_0", "switch.garage_1", "switch.garage_2"]


def test_ha_error_is_returned(ws):
    _, replies, _ = ws
    replies["config/entity_registry/update"] = {
        "success": False, "error": {"code": "invalid_info", "message": "Entity is already registered"}}
    r = server.ha_ws_call("config/entity_registry/update",
                          {"entity_id": "a.b", "new_entity_id": "a.c"}, confirmed=True)
    assert r["ok"] is False and r["error"]["code"] == "invalid_info"


def test_missing_allowlist_refuses_everything(ws):
    sent, _, cfg = ws
    del cfg["api_services"]["homeassistant"]["ws_allowlist"]
    r = server.ha_ws_call("config_entries/get")
    assert r["ok"] is False and "not on" in r["error"] and sent == []


def test_ha_list_repairs_still_uses_helper(ws):
    sent, replies, _ = ws
    replies["repairs/list_issues"] = {"success": True, "result": {"issues": [
        {"domain": "hacs", "issue_id": "a", "ignored": False},
        {"domain": "x", "issue_id": "b", "ignored": True}]}}
    r = server.ha_list_repairs()
    assert r["ok"] is True and r["count"] == 1
    assert sent[-1][0] == "repairs/list_issues"


def test_subentry_delete_allowed_when_listed(ws):
    # 2026-12-20: Battery Notes attaches per-device subentries; deleting one is
    # admin cleanup, not a credential path (only *flows* are denied).
    sent, _, cfg = ws
    cfg["api_services"]["homeassistant"]["ws_allowlist"] = {"write": ["config_entries/subentries/delete"]}
    r = server.ha_ws_call("config_entries/subentries/delete",
                          {"entry_id": "e", "subentry_id": "s"}, confirmed=True)
    assert r["ok"] is True and sent == [("config_entries/subentries/delete", {"entry_id": "e", "subentry_id": "s"})]
