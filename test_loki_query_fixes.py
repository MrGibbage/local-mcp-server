"""Two loki_query bugs found 2026-12-04 during the weekly SITREP / Zigbee check.

1. Unknown tool arguments were silently dropped. FastMCP's argument models use
   pydantic's default extra="ignore", so `loki_query(start="7d")` (no such
   parameter) quietly ran with since="1h". _tool now makes every registered
   tool's argument model extra="forbid".
2. Metric queries lost their labels. Loki returns resultType "matrix" for
   count_over_time / sum by (...) / unwrap, and the result loop only read each
   stream's "values", so `sum by (device)` came back as bare numbers.
"""
from __future__ import annotations

import asyncio
import os

os.environ.setdefault("CONFIG_PATH", os.path.join(os.path.dirname(__file__), "config.example.yaml"))

import pytest  # noqa: E402

import server  # noqa: E402


# ---------------------------------------------------------------------------
# 1. Unknown arguments are rejected
# ---------------------------------------------------------------------------

def _call(name: str, args: dict):
    return asyncio.run(server.mcp._tool_manager.call_tool(name, args))


def test_unknown_argument_is_rejected_with_its_name():
    with pytest.raises(Exception) as exc:
        _call("loki_query", {"query": '{job="x"}', "start": "7d"})
    msg = str(exc.value)
    assert "start" in msg
    assert "Extra inputs are not permitted" in msg or "extra" in msg.lower()


def test_known_arguments_still_work(monkeypatch):
    monkeypatch.setattr(server, "_loki_cfg", lambda: "http://loki.invalid")
    monkeypatch.setattr(server._requests, "get", lambda *a, **k: _Resp({"data": {"resultType": "streams", "result": []}}))
    out = _call("loki_query", {"query": '{job="x"}', "since": "7d", "limit": 5})
    # call_tool returns the function's own result (dict) for FastMCP tools
    if isinstance(out, tuple):  # newer SDKs return (content, structured)
        out = out[1] if isinstance(out[1], dict) else out[0]
    assert "ok" in str(out)


def test_advertised_schema_forbids_additional_properties():
    tool = server.mcp._tool_manager.get_tool("loki_query")
    assert tool.parameters.get("additionalProperties") is False
    assert set(tool.parameters["properties"]) == {"since", "limit", "container", "query"}


def test_every_registered_tool_forbids_extras():
    loose = [t.name for t in server.mcp._tool_manager.list_tools()
             if t.fn_metadata.arg_model.model_config.get("extra") != "forbid"]
    assert loose == []


# ---------------------------------------------------------------------------
# 2. Metric (matrix) results keep their labels
# ---------------------------------------------------------------------------

class _Resp:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        pass

    def json(self):
        return self.payload


@pytest.fixture
def loki(monkeypatch):
    holder: dict = {}

    def fake_get(url, params=None, timeout=None):
        holder["params"] = params
        return _Resp(holder["payload"])

    monkeypatch.setattr(server, "_loki_cfg", lambda: "http://loki.invalid")
    monkeypatch.setattr(server._requests, "get", fake_get)
    return holder


def test_matrix_result_keeps_labels_and_sorts_by_latest(loki):
    loki["payload"] = {"data": {"resultType": "matrix", "result": [
        {"metric": {"device": "Open Sprinkler Power"},
         "values": [[1796300000, "1"], [1796390000, "1"]]},
        {"metric": {"device": "Family Room Christmas Tree"},
         "values": [[1796300000, "9"], [1796390000, "13"]]},
    ]}}
    out = server.loki_query(query='sum by (device) (count_over_time({job="z"}[7d]))', since="7d")
    assert out["ok"] and out["result_type"] == "matrix"
    assert out["series_count"] == 2
    first, second = out["series"]
    assert first["labels"] == {"device": "Family Room Christmas Tree"}
    assert first["latest"] == "13"                       # newest point
    assert first["points"][0]["ts"] == 1796390000         # newest first
    assert second["labels"] == {"device": "Open Sprinkler Power"}
    assert "lines" not in out


def test_matrix_points_capped_by_limit(loki):
    loki["payload"] = {"data": {"resultType": "matrix", "result": [
        {"metric": {"device": "a"}, "values": [[t, str(t)] for t in range(100)]},
    ]}}
    out = server.loki_query(query="x", since="1h", limit=3)
    assert len(out["series"][0]["points"]) == 3
    assert out["series"][0]["latest"] == "99"


def test_matrix_empty_series_has_none_latest(loki):
    loki["payload"] = {"data": {"resultType": "matrix", "result": [{"metric": {"d": "a"}, "values": []}]}}
    out = server.loki_query(query="x")
    assert out["series"][0]["latest"] is None


def test_streams_result_unchanged(loki):
    loki["payload"] = {"data": {"resultType": "streams", "result": [
        {"stream": {"job": "z"}, "values": [["2", "b"], ["1", "a"]]},
    ]}}
    out = server.loki_query(query='{job="z"}')
    assert out["count"] == 2
    assert [l["line"] for l in out["lines"]] == ["b", "a"]
    assert "series" not in out


def test_series_without_samples_in_latest_window_is_marked_stale(loki):
    loki["payload"] = {"data": {"resultType": "matrix", "result": [
        {"metric": {"device": "live"}, "values": [[100, "2"], [200, "2"]]},
        {"metric": {"device": "set"}, "values": [[100, "3"], [150, "3"]]},
    ]}}
    out = server.loki_query(query="x", since="7d")
    by = {s["labels"]["device"]: s for s in out["series"]}
    assert by["live"]["stale"] is False and by["live"]["latest_ts"] == 200
    assert by["set"]["stale"] is True and by["set"]["latest_ts"] == 150
    assert "stale" in out["note"]
