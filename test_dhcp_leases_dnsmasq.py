"""opnsense_list_dhcp_leases must read Dnsmasq leases, not ISC. After the
2026-11-28 ISC -> Dnsmasq migration the old /dhcpv4/leases/searchLease endpoint
answered 200 with zero rows, so the tool reported "no leases" for every query
without an error (found 2026-11-29 while triaging a DNS threat alert)."""
from __future__ import annotations

import os

os.environ.setdefault("CONFIG_PATH", os.path.join(os.path.dirname(__file__), "config.example.yaml"))

import pytest  # noqa: E402

import server  # noqa: E402

ROWS = [
    {"expire": 1795924148, "hwaddr": "92:81:5c:f4:26:6b", "address": "192.168.0.64",
     "hostname": "Pixel-9-Pro-XL", "mac_info": "", "if_descr": "LAN", "is_reserved": []},
    {"expire": 1795925000, "hwaddr": "00:04:4b:b1:f1:fc", "address": "192.168.0.222",
     "hostname": "nvidia-shield-familyroom", "mac_info": "NVIDIA", "if_descr": "LAN",
     "is_reserved": ["hwaddr"]},
    {"expire": 1795925000, "hwaddr": "aa:bb:cc:00:00:06", "address": "192.168.0.6",
     "hostname": "six", "mac_info": "", "if_descr": "LAN", "is_reserved": ["hwaddr"]},
]


class Resp:
    def __init__(self, payload, status=200):
        import json
        self.text = json.dumps(payload)
        self.status_code = status
        self.ok = 200 <= status < 300


@pytest.fixture
def upstream(monkeypatch):
    state = {"payload": {"total": len(ROWS), "rows": ROWS}, "status": 200, "urls": []}
    monkeypatch.setattr(server, "_api_svc_cfg", lambda name: {
        "base_url": "https://opnsense.example:8443/api/dnsmasq", "auth_style": "basic",
        "_token": "user:pass", "_service": name})

    def fake_get(url, **kw):
        state["urls"].append(url)
        return Resp(state["payload"], state["status"])

    monkeypatch.setattr(server._requests, "get", fake_get)

    def no_isc(*a, **k):
        raise AssertionError("must not call the retired ISC endpoint")

    monkeypatch.setattr(server, "_opnsense_api", no_isc)
    return state


def test_reads_dnsmasq_endpoint(upstream):
    out = server.opnsense_list_dhcp_leases()
    assert out["ok"] and out["count"] == 3
    assert upstream["urls"] == ["https://opnsense.example:8443/api/dnsmasq/leases/search"]
    pixel = next(l for l in out["leases"] if l["ip"] == "192.168.0.64")
    assert pixel["hostname"] == "Pixel-9-Pro-XL"
    assert pixel["mac"] == "92:81:5c:f4:26:6b"
    assert pixel["reserved"] is False
    assert pixel["expires"].startswith("2026-11-")


def test_ip_search_is_exact(upstream):
    out = server.opnsense_list_dhcp_leases("192.168.0.6")
    assert [l["hostname"] for l in out["leases"]] == ["six"]
    assert out["total_leases"] == 3


def test_search_hostname_mac_vendor(upstream):
    assert server.opnsense_list_dhcp_leases("shield")["count"] == 1
    assert server.opnsense_list_dhcp_leases("92:81:5C")["count"] == 1
    assert server.opnsense_list_dhcp_leases("nvidia")["leases"][0]["reserved"] is True


def test_empty_lease_table_is_an_error_not_zero(upstream):
    upstream["payload"] = {"total": 0, "rows": []}
    out = server.opnsense_list_dhcp_leases()
    assert out["ok"] is False and "0 leases" in out["error"]


def test_http_error_is_reported(upstream):
    upstream["status"] = 403
    upstream["payload"] = {"status": 403, "message": "Forbidden"}
    out = server.opnsense_list_dhcp_leases()
    assert out["ok"] is False and "403" in out["error"]
