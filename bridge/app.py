"""HTTP adapters. Use one worker per pod; approval payloads only live in RAM."""

import asyncio
from contextlib import asynccontextmanager
import json
import logging
import os
import re
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from starlette.concurrency import run_in_threadpool
import httpx

from .admin import admin_router
from .contracts import OPS, require_creation_calendar
from .dav import DavClient
from .errors import BridgeError, ERROR_MESSAGES
from .mail import MailClient
from .mcp import mcp_router
from .providers import Providers
from .security import Auth, Vault
from .service import Bridge
from .store import Store


def rest_endpoint(op, service, auth, filters=False):
    async def dispatch(request: Request):
        principal = auth(request)
        principal.require(*op.scopes)
        if op.name == "calendar_create_event":
            require_creation_calendar(request.path_params.get("calendar_id"))
        if request.method == "GET":
            args = dict(request.query_params)
            if "calendars" in args:
                args["calendars"] = args["calendars"].split(",")
            if filters:
                if "query" in args:
                    raise BridgeError(400, "use_search_body")
                if "limit" in args:
                    try:
                        args["limit"] = int(args["limit"])
                    except ValueError:
                        raise BridgeError(400, "invalid_limit") from None
                if "unread" in args:
                    if args["unread"] not in ("true", "false"):
                        raise BridgeError(400, "invalid_filter")
                    args["unread"] = args["unread"] == "true"
        else:
            if request.query_params:
                raise BridgeError(400, "unexpected_query")
            raw = await request.body()
            try:
                args = json.loads(raw) if raw else {}
            except (ValueError, RecursionError):
                raise BridgeError(400, "invalid_json") from None
        if (
            not isinstance(args, dict)
            or (set(request.path_params) | {"idempotency_key", "etag"}) & args.keys()
        ):
            raise BridgeError(400, "invalid_body")
        args.update(request.path_params)
        for field, header in (
            ("idempotency_key", "idempotency-key"),
            ("etag", "if-match"),
        ):
            if field in op.model.model_fields:
                values = request.headers.getlist(header)
                if len(values) != 1 or not values[0].strip():
                    raise BridgeError(400, "missing_" + field)
                args[field] = values[0]
        result = await run_in_threadpool(service.call, principal, op.name, args)
        return JSONResponse(
            result,
            status_code=202 if result.get("state") in ("pending", "running") else 200,
        )

    return dispatch


def create_app(service, auth, admin=None, *, key_resolver=None):
    @asynccontextmanager
    async def lifespan(app):
        async def sweep():
            while True:
                try:
                    await run_in_threadpool(service.sweep)
                except Exception:
                    logging.error("cleanup unavailable")
                await asyncio.sleep(60)

        task = asyncio.create_task(sweep())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    app = FastAPI(
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
        redirect_slashes=False,
    )

    @app.middleware("http")
    async def boundary(req, call_next):
        path = req.url.path
        if path.startswith("/approvals"):
            if (
                not admin
                or req.headers.get("host") != urlsplit(admin["admin_url"]).netloc
            ):
                return JSONResponse({"error": "not_found"}, 404)
            if req.method == "POST" and not req.headers.get(
                "content-type", ""
            ).startswith("application/x-www-form-urlencoded"):
                return JSONResponse({"error": "unsupported_media"}, 415)
        if req.method not in ("GET", "HEAD"):
            length = req.headers.get("content-length", "0")
            if not length.isdecimal() or len(length) > 9 or int(length) > 1048576:
                return JSONResponse({"error": "too_large"}, 413)
            if req.headers.get("transfer-encoding") and path != "/mcp":
                return JSONResponse({"error": "length_required"}, 411)
        # No raw request or provider exceptions in the ASGI error logger.
        try:
            result = await call_next(req)
        except Exception:
            result = JSONResponse({"error": "internal_error"}, 500)
        # Keep the approval desk's no-transform directive through the outer layer.
        if not path.startswith("/approvals") or "Cache-Control" not in result.headers:
            result.headers["Cache-Control"] = "no-store"
        return result

    @app.exception_handler(BridgeError)
    async def error(req, exc):
        body = {"error": exc.code}
        if exc.code in ERROR_MESSAGES:
            body["message"] = ERROR_MESSAGES[exc.code]
        headers = {"WWW-Authenticate": "Bearer"} if exc.status == 401 else {}
        if exc.code == "unknown_account":
            body["accounts"] = getattr(exc, "accounts", [])
        return JSONResponse(body, exc.status, headers=headers)

    @app.exception_handler(RequestValidationError)
    async def validation(req, exc):
        return JSONResponse({"error": "invalid_request"}, 400)

    @app.get("/healthz")
    async def health():
        return {"ok": True}

    for op in OPS.values():
        app.add_api_route(
            op.path, rest_endpoint(op, service, auth), methods=[op.verb], name=op.name
        )
    app.add_api_route(
        "/api/v1/mail/accounts/{account}/messages",
        rest_endpoint(OPS["mail_search"], service, auth, True),
        methods=["GET"],
    )
    # These POST-only error paths never infer a target from the body or config.
    for path in (
        "/api/v1/events",
        "/api/v1/calendars/events",
        "/api/v1/calendars//events",
    ):
        for suffix in ("", "/"):
            app.add_api_route(
                path + suffix,
                rest_endpoint(OPS["calendar_create_event"], service, auth),
                methods=["POST"],
                include_in_schema=False,
            )
    app.include_router(mcp_router(service, auth))
    if admin:
        app.include_router(admin_router(admin, service, key_resolver=key_resolver))
    return app


def build():
    for name in ("httpx", "httpcore", "psycopg", "uvicorn.access"):
        logging.getLogger(name).disabled = True
    cfg = json.loads(os.environ["BRIDGE_CONFIG"])
    auth = Auth(cfg["clients"])
    vault = Vault(cfg["secret"])
    admin = cfg["admin"]
    webhook = cfg["discord_webhook"]
    if not re.fullmatch(
        r"https://discord\.com/api/webhooks/[0-9]+/[a-zA-Z0-9._-]+", webhook
    ):
        raise ValueError("Invalid webhook configuration")

    def notify():
        with httpx.Client(trust_env=False, timeout=5) as client:
            client.post(
                webhook,
                json={
                    "content": "승인 대기 요청이 있습니다. 10분 이내 확인해 주세요.\n<"
                    + admin["admin_url"]
                    + "/approvals>",
                    "flags": 4,
                    "allowed_mentions": {"parse": []},
                },
            ).raise_for_status()

    dav = {
        kind: DavClient(
            os.environ["ICLOUD_USERNAME"], os.environ["ICLOUD_APP_PASSWORD"], kind
        )
        for kind in ("calendar", "contacts")
    }
    if any(not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", a) for a in cfg["mail"]):
        raise ValueError("Invalid account nickname")
    mail = {alias: MailClient(conf) for alias, conf in cfg["mail"].items()}
    service = Bridge(
        Providers(vault, dav, mail, cfg.get("defaults", {})),
        Store(os.environ["DATABASE_URL"]),
        notify,
    )
    return create_app(service, auth, admin)
