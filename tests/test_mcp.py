import asyncio
import json

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from bridge.errors import BridgeError
from bridge.mcp import LEGACY, MAX_BODY, META_VERSION, STATELESS, mcp_router


class FakeService:
    def tools(self, principal):
        return [
            {"name": "echo", "inputSchema": {"type": "object"}},
            {"name": "fail", "inputSchema": {"type": "object"}},
        ]

    def call(self, principal, name, arguments):
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            pass
        else:
            raise AssertionError("ran on event loop")
        if name == "fail":
            raise BridgeError(409, "conflict")
        return {"user": principal, **arguments}


def authenticate(request):
    auth = request.headers.get("authorization")
    if auth == "Bearer good":
        return "alice"
    if auth == "Bearer limited":
        raise BridgeError(403, "forbidden")
    raise BridgeError(401, "unauthorized")


@pytest.fixture
def client():
    app = FastAPI()
    app.include_router(mcp_router(FakeService(), authenticate))
    return TestClient(app, headers={"Authorization": "Bearer good"})


def rpc(client, method, params=None, headers=None, rid=1):
    body = {
        "jsonrpc": "2.0",
        "method": method,
        **({"id": rid} if rid is not None else {}),
    }
    if params is not None:
        body["params"] = params
    return client.post("/mcp", json=body, headers=headers or {})


def stateless(method, name=None):
    h = {"MCP-Protocol-Version": STATELESS, "Mcp-Method": method}
    return h | ({"Mcp-Name": name} if name else {})


def test_legacy_handshake(client):
    r = rpc(
        client,
        "initialize",
        {
            "protocolVersion": LEGACY,
            "capabilities": {},
            "clientInfo": {"name": "t", "version": "1"},
        },
    )
    assert r.status_code == 200 and r.json()["result"]["protocolVersion"] == LEGACY
    assert r.json()["result"]["serverInfo"]["name"] == "personal-bridge"
    assert "mcp-session-id" not in r.headers
    n = rpc(
        client,
        "notifications/initialized",
        rid=None,
        headers={"MCP-Protocol-Version": LEGACY},
    )
    assert n.status_code == 202 and n.content == b""
    tools = rpc(client, "tools/list", headers={"MCP-Protocol-Version": LEGACY}).json()[
        "result"
    ]["tools"]
    assert [t["name"] for t in tools] == ["echo", "fail"]


def test_stateless_discover_and_call(client):
    d = rpc(
        client,
        "server/discover",
        {"_meta": {META_VERSION: STATELESS}},
        headers=stateless("server/discover"),
    ).json()["result"]
    assert STATELESS in d["supportedVersions"] and d["_meta"][META_VERSION] == STATELESS
    params = {
        "name": "echo",
        "arguments": {"text": "hi"},
        "_meta": {META_VERSION: STATELESS},
    }
    res = rpc(client, "tools/call", params, stateless("tools/call", "echo")).json()[
        "result"
    ]
    assert res["isError"] is False and res["structuredContent"] == {
        "user": "alice",
        "text": "hi",
    }
    assert (
        rpc(
            client,
            "initialize",
            {"protocolVersion": STATELESS},
            stateless("initialize"),
        ).json()["error"]["code"]
        == -32601
    )


def test_stateless_mirroring_enforced(client):
    params = {"name": "echo", "arguments": {}}
    assert (
        rpc(
            client, "tools/list", headers={"MCP-Protocol-Version": STATELESS}
        ).status_code
        == 400
    )
    assert (
        rpc(client, "tools/call", params, stateless("tools/call", "fail")).status_code
        == 400
    )
    assert (
        rpc(client, "tools/call", params, stateless("tools/list", "echo")).status_code
        == 400
    )
    bad_meta = {**params, "_meta": {META_VERSION: LEGACY}}
    assert (
        rpc(client, "tools/call", bad_meta, stateless("tools/call", "echo")).status_code
        == 400
    )


def test_tool_errors(client):
    res = rpc(client, "tools/call", {"name": "fail", "arguments": {}}).json()["result"]
    assert res["isError"] is True
    assert json.loads(res["content"][0]["text"]) == {"status": 409, "code": "conflict"}
    assert rpc(client, "tools/call", {"name": "nope"}).json()["error"]["code"] == -32602
    assert (
        rpc(client, "tools/call", {"name": "echo", "arguments": []}).json()["error"][
            "code"
        ]
        == -32602
    )


def test_auth_origin_and_get(client):
    r = rpc(client, "ping", headers={"Authorization": ""})
    assert (
        r.status_code == 401
        and r.json() == {"error": "unauthorized"}
        and r.headers["www-authenticate"]
    )
    assert (
        rpc(client, "ping", headers={"Authorization": "Bearer limited"}).status_code
        == 403
    )
    assert (
        rpc(client, "ping", headers={"Origin": "https://evil.example"}).status_code
        == 403
    )
    assert client.get("/mcp", headers={"Authorization": ""}).status_code == 401
    g = client.get("/mcp")
    assert g.status_code == 405 and g.headers["allow"] == "POST"


def test_invalid_requests(client):
    post = lambda content, ct="application/json": client.post(
        "/mcp", content=content, headers={"Content-Type": ct}
    )
    r = post(b"{bad")
    assert r.status_code == 400 and r.json()["error"]["code"] == -32700
    assert (
        post(b'[{"jsonrpc":"2.0","method":"ping","id":1}]').json()["error"]["code"]
        == -32600
    )
    assert post(b'{"jsonrpc":"2.0","method":"ping","id":true}').status_code == 400
    assert post(b"{}", "text/plain").status_code == 415
    assert post(b" " * (MAX_BODY + 1)).status_code == 413
    assert rpc(client, "nope").json()["error"]["code"] == -32601
    assert (
        rpc(client, "ping", headers={"MCP-Protocol-Version": "1999-01-01"}).status_code
        == 400
    )
    assert rpc(client, "ping").json() == {"jsonrpc": "2.0", "id": 1, "result": {}}
