"""Tests for exact-match post_allowlist entries (trailing '$', 2026-12-23).

'/release$' on radarr4k/sonarr4k must allow POST /release (grab a searched
release) but never /release/push, which makes the app download an arbitrary
URL. Plain entries keep their '/'-bounded prefix behaviour.
"""
from __future__ import annotations

import os
from unittest.mock import MagicMock

import pytest

os.environ.setdefault("CONFIG_PATH", os.path.join(os.path.dirname(__file__), "config.example.yaml"))

import server  # noqa: E402

CFG = {
    "base_url": "http://svc.local:7878/api/v3",
    "auth_style": "header",
    "auth_header": "X-Api-Key",
    "_token": "k",
    "post_allowlist": ["/command", "/movie/editor", "/release$"],
}


@pytest.fixture
def http(monkeypatch):
    monkeypatch.setattr(server, "_api_svc_cfg", lambda svc: dict(CFG))
    m = MagicMock(return_value=MagicMock(ok=True, status_code=200, text="{}"))
    monkeypatch.setattr(server._requests, "post", m)
    return m


@pytest.mark.parametrize("path", [
    "/release",
    "/api/v3/release",          # duplicate base prefix, stripped by normalize
    "/command",
    "/command/123",             # plain entries still prefix-match
    "/movie/editor",
])
def test_allowed(http, path):
    r = server.homelab_api_post("radarr4k", path, {"guid": "g", "indexerId": 1})
    assert r["ok"], r
    http.assert_called_once()


@pytest.mark.parametrize("path", [
    "/release/push",
    "/release/push/",
    "/release/x/../push",
    "/release%2Fpush",
    "/release%252Fpush",
    "/RELEASE/push",
    "//release//push",
    "/releasepush",
    "/release$",                # the marker is not part of the path
    "/movie",                   # not a prefix of any entry
    "/commandx",                # '/'-bounded prefix only
])
def test_refused_without_request(http, path):
    r = server.homelab_api_post("radarr4k", path, {})
    assert not r["ok"]
    http.assert_not_called()


def test_helper_semantics():
    f = server._post_path_allowed
    assert f("/release", "/release$")
    assert not f("/release/push", "/release$")
    assert f("/movie/editor/x", "/movie/editor")
    assert not f("/movie/editorx", "/movie/editor")
