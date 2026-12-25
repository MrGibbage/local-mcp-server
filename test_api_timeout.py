"""Tests for the per-service API proxy timeout (2026-12-25).

Radarr's POST /release fetches the NZB from the indexer before it answers and
took longer than the old fixed 15 s, so grabs that had succeeded were reported
as failures. Services may now set `timeout` (seconds, clamped to 1-120), and a
read timeout on a write says the request may already have been applied.
"""
from __future__ import annotations

import os
from unittest.mock import MagicMock

import pytest
import requests

os.environ.setdefault("CONFIG_PATH", os.path.join(os.path.dirname(__file__), "config.example.yaml"))

import server  # noqa: E402

BASE = {
    "base_url": "http://svc.local:7878/api/v3",
    "auth_style": "header",
    "auth_header": "X-Api-Key",
    "_token": "k",
    "post_allowlist": ["/release$"],
}


@pytest.mark.parametrize("cfg,expected", [
    ({}, 15.0),
    ({"timeout": 60}, 60.0),
    ({"timeout": "45"}, 45.0),
    ({"timeout": 0}, 1.0),
    ({"timeout": 9999}, 120.0),
    ({"timeout": "nope"}, 15.0),
    ({"timeout": None}, 15.0),
])
def test_api_timeout_values(cfg, expected):
    assert server._api_timeout(cfg) == expected


def _patch(monkeypatch, cfg, method, side_effect=None):
    monkeypatch.setattr(server, "_api_svc_cfg", lambda svc: dict(cfg))
    m = MagicMock(return_value=MagicMock(ok=True, status_code=200, text="{}"), side_effect=side_effect)
    monkeypatch.setattr(server._requests, method, m)
    return m


@pytest.mark.parametrize("cfg,expected", [(BASE, 15.0), ({**BASE, "timeout": 60}, 60.0)])
def test_timeout_reaches_requests(monkeypatch, cfg, expected):
    g = _patch(monkeypatch, cfg, "get")
    server.homelab_api_get("radarr", "/queue")
    assert g.call_args.kwargs["timeout"] == expected

    p = _patch(monkeypatch, cfg, "post")
    server.homelab_api_post("radarr", "/release", {"guid": "g", "indexerId": 1})
    assert p.call_args.kwargs["timeout"] == expected

    for method in ("delete", "put", "patch"):
        m = _patch(monkeypatch, cfg, method)
        server.homelab_api_mutate("radarr", method.upper(), "/moviefile/1", confirmed=True)
        assert m.call_args.kwargs["timeout"] == expected, method


def test_post_read_timeout_says_maybe_applied(monkeypatch):
    _patch(monkeypatch, BASE, "post", side_effect=requests.exceptions.ReadTimeout("slow"))
    r = server.homelab_api_post("radarr", "/release", {"guid": "g", "indexerId": 1})
    assert r["ok"] is False
    assert r["maybe_applied"] is True
    assert "before retrying" in r["note"]


def test_mutate_read_timeout_says_maybe_applied(monkeypatch):
    _patch(monkeypatch, BASE, "delete", side_effect=requests.exceptions.ReadTimeout("slow"))
    r = server.homelab_api_mutate("radarr", "DELETE", "/moviefile/1", confirmed=True)
    assert r["maybe_applied"] is True


def test_connect_failure_is_not_maybe_applied(monkeypatch):
    # Nothing was sent, so a retry is safe and no warning is added.
    _patch(monkeypatch, BASE, "post", side_effect=requests.exceptions.ConnectionError("refused"))
    r = server.homelab_api_post("radarr", "/release", {"guid": "g", "indexerId": 1})
    assert r["ok"] is False
    assert "maybe_applied" not in r
