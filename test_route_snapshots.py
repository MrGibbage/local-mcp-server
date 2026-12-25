"""save_snapshot on the three route-list tools (added 2026-12-25).

The weekly SITREP diffs routes-caddy.json, routes-cf-tunnel.json and
access-cf.json in homelab-status. Claude used to transcribe tool output into
them by hand, so a dropped line read as route drift. The tools now write the
normalized files themselves, to fixed names in one fixed directory.
"""
from __future__ import annotations

import json
import os
from unittest.mock import patch

import pytest

os.environ.setdefault("CONFIG_PATH", os.path.join(os.path.dirname(__file__), "config.example.yaml"))

import server  # noqa: E402


@pytest.fixture
def snapdir(tmp_path, monkeypatch):
    monkeypatch.setattr(server, "_SNAPSHOT_DIR", str(tmp_path))
    return tmp_path


# --- normalizers: same shape as the hand-written snapshots ---------------------

def test_caddy_normalized_sorted_no_uuids():
    routes = [
        {"uuid": "u2", "from_domain": "b.pelorus.org", "enabled": True, "description": "x",
         "backends": [{"handle_uuid": "h2", "backend": "http://192.168.0.231:2"}]},
        {"uuid": "u1", "from_domain": "a.pelorus.org", "enabled": False, "description": "",
         "backends": [{"handle_uuid": "h1", "backend": "https://192.168.0.1:8443"}]},
        {"uuid": "u3", "from_domain": "*.pelorus.org", "enabled": True, "description": "", "backends": []},
    ]
    assert server._snapshot_caddy(routes) == [
        {"from_domain": "*.pelorus.org", "backend": "", "enabled": True},
        {"from_domain": "a.pelorus.org", "backend": "https://192.168.0.1:8443", "enabled": False},
        {"from_domain": "b.pelorus.org", "backend": "http://192.168.0.231:2", "enabled": True},
    ]


def test_caddy_multiple_backends_joined():
    routes = [{"from_domain": "a", "enabled": True,
               "backends": [{"backend": "http://x:1"}, {"backend": "http://y:2"}]}]
    assert server._snapshot_caddy(routes)[0]["backend"] == "http://x:1, http://y:2"


def test_cf_tunnel_drops_origin_request():
    routes = [{"hostname": "z.pelorus.org", "service": "http://a:1", "origin_request": {"noTLSVerify": True}},
              {"hostname": "c.pelorus.org", "service": "http://b:2", "origin_request": {}}]
    assert server._snapshot_cf_tunnel(routes) == [
        {"hostname": "c.pelorus.org", "service": "http://b:2"},
        {"hostname": "z.pelorus.org", "service": "http://a:1"},
    ]


def test_cf_access_policy_summary_matches_hand_format():
    apps = [
        {"id": "1", "name": "mealie", "domain": "mealie.pelorus.org", "other_domains": [],
         "policies": [{"decision": "allow", "include": [
             {"email": {"email": "a@example.com"}}, {"email": {"email": "b@example.com"}}]}]},
        {"id": "2", "name": "Filebrowser", "domain": "filebrowser.pelorus.org", "other_domains": [],
         "policies": [{"decision": "allow", "include": [{"email": {"email": "a@example.com"}}]}]},
        {"id": "3", "name": "shlink", "domain": "s.pelorus.org", "other_domains": [],
         "policies": [{"decision": "bypass", "include": [{"everyone": {}}]}]},
    ]
    assert server._snapshot_cf_access(apps) == [
        {"name": "Filebrowser", "domain": "filebrowser.pelorus.org", "policy": "allow a@example.com"},
        {"name": "mealie", "domain": "mealie.pelorus.org", "policy": "allow a@example.com,b@example.com"},
        {"name": "shlink", "domain": "s.pelorus.org", "policy": "bypass everyone"},
    ]


def test_cf_access_keeps_other_domains_and_odd_rules():
    apps = [{"name": "proxmox1", "domain": "proxmox1.pelorus.org", "other_domains": ["prox1.pelorus.org"],
             "policies": [{"decision": "allow", "include": [{"email_domain": {"domain": "x.org"}},
                                                             {"group": {"id": "g1"}}, {"ip": {"ip": "1.2.3.4"}}]},
                          {"decision": "deny", "include": [{"everyone": {}}]}]}]
    row = server._snapshot_cf_access(apps)[0]
    assert row["other_domains"] == ["prox1.pelorus.org"]
    assert row["policy"] == "allow @x.org,group:g1,ip; deny everyone"


# --- writer ---------------------------------------------------------------------

def test_save_writes_sorted_keys_and_trailing_newline(snapdir):
    res = server._save_snapshot("caddy", [{"from_domain": "a", "enabled": True, "backend": "b"}])
    assert res["saved"] is True and res["file"] == "snapshots/routes-caddy.json" and res["entries"] == 1
    text = (snapdir / "routes-caddy.json").read_text()
    assert text.endswith("\n]\n")
    assert text.index('"backend"') < text.index('"enabled"') < text.index('"from_domain"')
    assert json.loads(text) == [{"backend": "b", "enabled": True, "from_domain": "a"}]
    assert not [p for p in snapdir.iterdir() if p.name.startswith(".snapshot-")]


def test_save_replaces_symlink_instead_of_following_it(snapdir, tmp_path_factory):
    victim = tmp_path_factory.mktemp("elsewhere") / "victim.txt"
    victim.write_text("do not touch")
    (snapdir / "access-cf.json").symlink_to(victim)
    assert server._save_snapshot("cf_access", [])["saved"] is True
    assert victim.read_text() == "do not touch"
    assert not (snapdir / "access-cf.json").is_symlink()


def test_save_without_mounted_dir_is_an_error_not_a_crash(monkeypatch, tmp_path):
    monkeypatch.setattr(server, "_SNAPSHOT_DIR", str(tmp_path / "missing"))
    res = server._save_snapshot("cf_tunnel", [])
    assert res["saved"] is False and "isn't mounted" in res["error"]


def test_only_fixed_names_exist():
    assert set(server._SNAPSHOT_FILES.values()) == {"routes-caddy.json", "routes-cf-tunnel.json", "access-cf.json"}
    with pytest.raises(KeyError):
        server._save_snapshot("../../etc/passwd", [])


# --- tools ----------------------------------------------------------------------

def _fake_caddy_api(method, path, json=None):
    if path.endswith("searchReverseProxy"):
        return {"rows": [{"uuid": "r1", "FromDomain": "a.pelorus.org", "enabled": "1", "description": ""}]}
    return {"rows": [{"uuid": "h1", "reverse": "r1", "HttpTls": "0", "ToDomain": "192.168.0.231", "ToPort": "4090"}]}


def _call(tool, **kw):
    fn = getattr(tool, "__wrapped__", tool)
    return fn(**kw)


def test_caddy_tool_default_writes_nothing(snapdir):
    with patch.object(server, "_opnsense_api", side_effect=_fake_caddy_api):
        out = _call(server.caddy_list_routes)
    assert out["ok"] and "snapshot" not in out and not list(snapdir.iterdir())


def test_caddy_tool_save_snapshot(snapdir):
    with patch.object(server, "_opnsense_api", side_effect=_fake_caddy_api):
        out = _call(server.caddy_list_routes, save_snapshot=True)
    assert out["routes"][0]["uuid"] == "r1"  # the normal listing is unchanged
    assert out["snapshot"]["saved"] is True
    assert json.loads((snapdir / "routes-caddy.json").read_text()) == [
        {"backend": "http://192.168.0.231:4090", "enabled": True, "from_domain": "a.pelorus.org"}]


def test_caddy_tool_api_failure_writes_nothing(snapdir):
    with patch.object(server, "_opnsense_api", side_effect=ValueError("boom")):
        out = _call(server.caddy_list_routes, save_snapshot=True)
    assert out["ok"] is False and not list(snapdir.iterdir())
