"""Stateless MCP Streamable HTTP endpoint with JSON responses only.

Supports protocol 2025-11-25 (initialize handshake, never stateful) and
2026-07-28 stateless (server/discover, Mcp-Method/Mcp-Name header mirroring,
per-request ``_meta`` protocol version). Protocol names are centralized below.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable
from typing import Any, Protocol

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse, Response
from starlette.concurrency import run_in_threadpool

from bridge.errors import BridgeError, ERROR_MESSAGES
from bridge.contracts import OPS

log = logging.getLogger(__name__)

LEGACY = "2025-11-25"
STATELESS = "2026-07-28"
SUPPORTED = (STATELESS, LEGACY)
MAX_BODY = 1 << 20
MAX_RESULT = 1 << 20
MAX_NAME = 128
META_VERSION = "io.modelcontextprotocol/protocolVersion"
SERVER_INFO = {"name": "personal-bridge", "version": "1.0.0"}
CAPABILITIES = {"tools": {"listChanged": False}}
METHODS = {
    LEGACY: frozenset(
        {"initialize", "ping", "tools/list", "tools/call", "server/discover"}
    ),
    STATELESS: frozenset({"server/discover", "ping", "tools/list", "tools/call"}),
}

PARSE_ERROR = -32700
INVALID_REQUEST = -32600
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
INTERNAL_ERROR = -32603


class Service(Protocol):
    def tools(self, principal: Any) -> list[dict]: ...
    def call(self, principal: Any, name: str, arguments: dict) -> dict: ...


class _RpcError(Exception):
    def __init__(
        self, code: int, message: str, status: int = 200, data: dict | None = None
    ):
        super().__init__(message)
        self.code, self.message, self.status, self.data = code, message, status, data


def _ok(rid: Any, result: dict) -> JSONResponse:
    return JSONResponse({"jsonrpc": "2.0", "id": rid, "result": result})


def _err(
    rid: Any, code: int, message: str, status: int = 200, data: dict | None = None
) -> JSONResponse:
    error: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        error["data"] = data
    return JSONResponse(
        {"jsonrpc": "2.0", "id": rid, "error": error}, status_code=status
    )


def _http_error(exc: BridgeError) -> JSONResponse:
    status = (
        exc.status if isinstance(exc.status, int) and 400 <= exc.status <= 599 else 500
    )
    code = exc.code if status == exc.status else "internal_error"
    headers = {"WWW-Authenticate": "Bearer"} if status == 401 else None
    return JSONResponse({"error": code}, status_code=status, headers=headers)


def _tool_error(status: int, code: str) -> dict:
    data = {"status": status, "code": code}
    if code in ERROR_MESSAGES:
        data["message"] = ERROR_MESSAGES[code]
    text = json.dumps(data, ensure_ascii=False)
    return {"content": [{"type": "text", "text": text}], "isError": True}


def _reject_constant(value: str) -> Any:
    raise ValueError(f"invalid constant {value}")


def _check_media(request: Request) -> None:
    ctype = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if ctype != "application/json":
        raise BridgeError(415, "unsupported_media_type")
    accept = request.headers.get("accept")
    if accept and not any(
        t in accept for t in ("application/json", "application/*", "*/*")
    ):
        raise BridgeError(406, "not_acceptable")


async def _read_body(request: Request) -> bytes:
    length = request.headers.get("content-length")
    if length is not None:
        try:
            declared = int(length)
        except ValueError:
            raise BridgeError(400, "invalid_content_length") from None
        if declared > MAX_BODY:
            raise BridgeError(413, "request_too_large")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise BridgeError(413, "request_too_large")
    return bytes(body)


def _negotiate(request: Request, method: str, params: dict) -> str:
    version = request.headers.get("mcp-protocol-version") or LEGACY
    if version not in SUPPORTED:
        raise _RpcError(
            -32022,
            "Unsupported protocol version",
            400,
            {"supported": list(SUPPORTED)},
        )
    if method not in METHODS[version]:
        raise _RpcError(
            METHOD_NOT_FOUND, "Method not found", 404 if version == STATELESS else 200
        )
    stateless = version == STATELESS
    mirrored = request.headers.get("mcp-method")
    if (mirrored is None and stateless) or (
        mirrored is not None and mirrored != method
    ):
        raise _RpcError(-32020, "Mcp-Method header mismatch", 400)
    if method == "tools/call":
        name = request.headers.get("mcp-name")
        if (name is None and stateless) or (
            name is not None and name != params.get("name")
        ):
            raise _RpcError(-32020, "Mcp-Name header mismatch", 400)
    meta = params.get("_meta")
    if stateless and (not isinstance(meta, dict) or META_VERSION not in meta):
        raise _RpcError(-32020, "Protocol version missing", 400)
    if meta is not None:
        if not isinstance(meta, dict):
            raise _RpcError(INVALID_PARAMS, "Invalid params")
        if META_VERSION in meta and meta[META_VERSION] != version:
            raise _RpcError(-32020, "Protocol version mismatch", 400)
    return version


class _Bridge:
    def __init__(
        self,
        service: Service,
        authenticate: Callable[[Request], Any],
        origins: frozenset[str],
    ):
        self.service, self.authenticate, self.origins = service, authenticate, origins

    async def admit(self, request: Request) -> Any:
        origin = request.headers.get("origin")
        if origin is not None and origin not in self.origins:
            raise BridgeError(403, "origin_not_allowed")
        try:
            return await run_in_threadpool(self.authenticate, request)
        except BridgeError:
            raise
        except Exception as exc:
            log.error("authenticate failed: %s", type(exc).__name__)
            raise BridgeError(500, "internal_error") from None

    async def tools(self, principal: Any) -> list[dict]:
        tools = await run_in_threadpool(self.service.tools, principal)
        if not isinstance(tools, list) or not all(
            isinstance(t, dict) and isinstance(t.get("name"), str) for t in tools
        ):
            raise _RpcError(INTERNAL_ERROR, "Internal error")
        return tools

    async def call_tool(self, principal: Any, params: dict) -> dict:
        name, args = params.get("name"), params.get("arguments", {})
        if (
            not isinstance(name, str)
            or not 0 < len(name) <= MAX_NAME
            or not isinstance(args, dict)
        ):
            raise _RpcError(INVALID_PARAMS, "Invalid params")
        if name not in {t["name"] for t in await self.tools(principal)}:
            if name in OPS:
                raise BridgeError(403, "insufficient_scope")
            raise _RpcError(INVALID_PARAMS, "Unknown tool")
        try:
            result = await run_in_threadpool(self.service.call, principal, name, args)
        except BridgeError as exc:
            if exc.status in (401, 403):
                raise
            return _tool_error(exc.status, exc.code)
        except Exception as exc:
            log.error("tool %s failed: %s", name, type(exc).__name__)
            return _tool_error(500, "internal_error")
        try:
            if not isinstance(result, dict):
                raise TypeError("tool result must be a dict")
            text = json.dumps(result, ensure_ascii=False, allow_nan=False)
        except (TypeError, ValueError):
            log.error("tool %s returned an invalid result", name)
            return _tool_error(500, "invalid_tool_result")
        if len(text.encode()) > MAX_RESULT:
            return _tool_error(502, "result_too_large")
        return {
            "content": [{"type": "text", "text": text}],
            "structuredContent": result,
            "isError": False,
        }

    async def handle(self, method: str, params: dict, principal: Any) -> dict:
        if method == "initialize":
            if not isinstance(params.get("protocolVersion"), str):
                raise _RpcError(INVALID_PARAMS, "Invalid params")
            return {
                "protocolVersion": LEGACY,
                "capabilities": CAPABILITIES,
                "serverInfo": SERVER_INFO,
            }
        if method == "server/discover":
            return {
                "supportedVersions": list(SUPPORTED),
                "capabilities": CAPABILITIES,
                "serverInfo": SERVER_INFO,
            }
        if method == "ping":
            return {}
        if method == "tools/list":
            return {"tools": await self.tools(principal)}
        return await self.call_tool(principal, params)

    async def dispatch(self, request: Request, msg: Any, principal: Any) -> Response:
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            return _err(None, INVALID_REQUEST, "Invalid Request", 400)
        method = msg.get("method")
        if method is None and "id" in msg and ("result" in msg or "error" in msg):
            return Response(status_code=202)
        if not isinstance(method, str):
            return _err(None, INVALID_REQUEST, "Invalid Request", 400)
        rid = msg.get("id")
        if "id" in msg and (isinstance(rid, bool) or not isinstance(rid, (str, int))):
            return _err(None, INVALID_REQUEST, "Invalid Request", 400)
        params = msg.get("params", {})
        if not isinstance(params, dict):
            return _err(rid, INVALID_PARAMS, "Invalid params")
        if "id" not in msg:
            version = request.headers.get("mcp-protocol-version")
            if version is not None and version not in SUPPORTED:
                return _err(None, INVALID_REQUEST, "Unsupported protocol version", 400)
            return Response(status_code=202)
        try:
            version = _negotiate(request, method, params)
            result = await self.handle(method, params, principal)
        except _RpcError as exc:
            return _err(rid, exc.code, exc.message, exc.status, exc.data)
        except BridgeError as exc:
            if exc.status in (401, 403):
                return _http_error(exc)
            return _err(
                rid,
                INTERNAL_ERROR,
                "Service error",
                data={"status": exc.status, "code": exc.code},
            )
        except Exception as exc:
            log.error("mcp %s failed: %s", method, type(exc).__name__)
            return _err(rid, INTERNAL_ERROR, "Internal error")
        if version == STATELESS:
            result = {
                **result,
                "resultType": "complete",
                "_meta": {
                    **result.get("_meta", {}),
                    META_VERSION: version,
                    "io.modelcontextprotocol/serverInfo": SERVER_INFO,
                },
            }
        return _ok(rid, result)


def mcp_router(
    service: Service,
    authenticate: Callable[[Request], Any],
    *,
    allowed_origins: Iterable[str] = (),
) -> APIRouter:
    bridge = _Bridge(service, authenticate, frozenset(allowed_origins))
    router = APIRouter()

    @router.post("/mcp")
    async def post(request: Request) -> Response:
        try:
            principal = await bridge.admit(request)
            _check_media(request)
            body = await _read_body(request)
        except BridgeError as exc:
            return _http_error(exc)
        try:
            msg = json.loads(body, parse_constant=_reject_constant)
        except (ValueError, RecursionError):
            return _err(None, PARSE_ERROR, "Parse error", 400)
        return await bridge.dispatch(request, msg, principal)

    @router.get("/mcp")
    async def get(request: Request) -> Response:
        try:
            await bridge.admit(request)
        except BridgeError as exc:
            return _http_error(exc)
        return JSONResponse(
            {"error": "method_not_allowed"}, status_code=405, headers={"Allow": "POST"}
        )

    return router
