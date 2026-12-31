"""Drive the real HTTP app the way an MCP client would."""

import hashlib
import json

from starlette.testclient import TestClient

from agent_reputation.config import load_settings
from agent_reputation.server import build_server
from agent_reputation.store import MemoryStore

KEY = "rk_test"
SETTINGS = load_settings({"REPORTERS": json.dumps([{
    "id": "shop", "name": "Test Shop", "party": "shop", "key_sha256": hashlib.sha256(KEY.encode()).hexdigest(),
    "namespaces": ["zeroclick"]}]), "PUBLIC_HOSTS": "testserver"})


def call(client, method, params=None, key=None):
    headers = {"accept": "application/json, text/event-stream"}
    if key:
        headers["authorization"] = f"Bearer {key}"
    response = client.post("/mcp", headers=headers,
                           json={"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}})
    assert response.status_code == 200, response.text
    return response.json()["result"]


def test_tools_over_http():
    app = build_server(SETTINGS, MemoryStore()).streamable_http_app()
    with TestClient(app) as client:
        tools = {t["name"]: t for t in call(client, "tools/list")["tools"]}
        assert set(tools) == {"lookup_agent", "verify_agent", "report_outcome"}
        assert tools["lookup_agent"]["annotations"]["readOnlyHint"] is True
        assert tools["report_outcome"]["annotations"]["readOnlyHint"] is False

        report = {"name": "report_outcome",
                  "arguments": {"agent_id": "zeroclick:agt_1", "transaction_id": "t1", "outcome": "completed"}}
        assert call(client, "tools/call", report)["isError"] is True
        assert call(client, "tools/call", report, key="wrong")["isError"] is True
        assert call(client, "tools/call", report, key=KEY)["isError"] is False

        found = call(client, "tools/call", {"name": "lookup_agent", "arguments": {"agent_id": "zeroclick:agt_1"}})
        text = found["content"][0]["text"]
        assert "not_enough_history" in text and "Test Shop" in text

        unsigned = call(client, "tools/call", {"name": "verify_agent", "arguments": {
            "method": "GET", "url": "https://shop.example/", "headers": {}}})
        assert "not_signed" in json.dumps(unsigned)
        assert client.get("/health").json() == {"status": "ok"}
