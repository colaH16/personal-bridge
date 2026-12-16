"""Cloudflare Access protected approval desk (Korean, script-free HTML)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time
import uuid
from collections.abc import Callable
from datetime import datetime
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx
import jwt
from fastapi import APIRouter, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from jinja2 import Environment

from bridge.errors import BridgeError

JWT_HEADER = "cf-access-jwt-assertion"
DECISIONS = frozenset({"approve", "reject", "confirmed_sent", "confirmed_failed"})
MANUAL = frozenset({"confirmed_sent", "confirmed_failed"})
MAX_TOKEN, MAX_JWKS_BYTES, MAX_KEYS = 8192, 65536, 16
MAX_ITEMS, MAX_FIELDS, MAX_VALUE = 200, 40, 1048576
CSRF_TTL, JWKS_TTL, JWKS_MIN_REFRESH, LEEWAY = 3600, 300.0, 30.0, 10
_FP = re.compile(r"[A-Za-z0-9._:+/=-]{1,256}")
_CODE = re.compile(r"[a-z0-9_]{1,64}")
_MESSAGES = {
    401: "인증이 필요합니다.",
    403: "접근이 거부되었습니다.",
    404: "요청을 찾을 수 없습니다.",
    409: "요청 상태가 이미 변경되었습니다. 목록을 새로고침하세요.",
    410: "요청이 만료되었습니다.",
}

_TEMPLATE = Environment(autoescape=True).from_string("""<!doctype html>
<html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="same-origin"><title>승인 데스크</title>
<style nonce="{{ nonce }}">
:root{color-scheme:light dark;--bg:#f6f7f9;--fg:#16181d;--muted:#6b7280;--card:#fff;--line:#e5e7eb;--ok:#0f766e;--no:#b91c1c;--warn:#b45309}
@media(prefers-color-scheme:dark){:root{--bg:#0f1115;--fg:#e8eaed;--muted:#9aa0a6;--card:#171a21;--line:#2a2f3a}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.55 system-ui,-apple-system,"Apple SD Gothic Neo","Noto Sans KR",sans-serif}
main{max-width:720px;margin:0 auto;padding:24px 16px 48px}a{color:inherit}
header{display:flex;justify-content:space-between;align-items:baseline;gap:12px;flex-wrap:wrap;margin-bottom:20px}
h1{font-size:1.35rem;margin:0}.muted{color:var(--muted);font-size:.875rem}
.card,.err{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:16px;margin:0 0 14px}
.err{border-color:var(--no)}.top{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
.badge{font-size:.75rem;padding:2px 10px;border-radius:999px;background:var(--line)}
.unknown .badge{background:var(--warn);color:#fff}
dl{display:grid;grid-template-columns:minmax(80px,30%) 1fr;gap:4px 12px;margin:12px 0}
dt{color:var(--muted)}dd{margin:0;overflow-wrap:anywhere;white-space:pre-wrap}
.row{display:flex;gap:8px;flex-wrap:wrap}form{margin:0}
button{font:inherit;border:0;border-radius:10px;padding:10px 18px;min-height:44px;cursor:pointer;color:#fff;background:var(--muted)}
.ok{background:var(--ok)}.no{background:var(--no)}
.note{border-left:3px solid var(--warn);padding-left:10px;font-size:.9rem}
label{display:flex;gap:8px;align-items:center;margin:10px 0}
@media(max-width:480px){dl{grid-template-columns:1fr}.row>*{flex:1}button{width:100%}}
</style></head><body><main>
<header><h1>승인 데스크</h1>{% if email %}<span class="muted">{{ email }}</span>{% endif %}</header>
{% macro hidden(it) %}<input type="hidden" name="csrf" value="{{ csrf }}"><input type="hidden" name="fingerprint" value="{{ it.fingerprint }}">{% endmacro %}
{% if error %}<div class="err" role="alert"><p>{{ error }}</p><p class="muted">코드: {{ code }}</p><p><a href="/approvals">목록으로</a></p></div>
{% elif not items %}<p class="muted">대기 중인 요청이 없습니다.</p>{% endif %}
{% for it in items %}<article class="card {{ it.state }}">
<div class="top"><span class="badge">{{ "승인 대기" if it.state == "pending" else "결과 불명" }}</span><strong>{{ it.action }}</strong></div>
{% if it.preview %}<dl>{% for k, v in it.preview %}<dt>{{ k }}</dt><dd>{{ v }}</dd>{% endfor %}</dl>{% endif %}
<p class="muted">생성 {{ it.created_at }} · 만료 {{ it.expires_at }}</p>
{% if it.state == "pending" %}<div class="row">
<form method="post" action="/approvals/{{ it.id }}/approve">{{ hidden(it) }}<button class="ok">승인</button></form>
<form method="post" action="/approvals/{{ it.id }}/reject">{{ hidden(it) }}<button class="no">거절</button></form></div>
{% else %}<p class="note">전송 결과를 확인할 수 없습니다. 수신 측에서 직접 확인한 뒤 결과만 기록하세요. 이 화면은 절대 재전송하지 않습니다.</p>
<form method="post" action="/approvals/{{ it.id }}/confirmed_sent">{{ hidden(it) }}
<label><input type="checkbox" name="ack" value="1" required> 외부에서 결과를 직접 확인했습니다</label>
<div class="row"><button>전송됨으로 기록</button><button class="no" formaction="/approvals/{{ it.id }}/confirmed_failed">실패로 기록</button></div></form>
{% endif %}</article>{% endfor %}
</main></body></html>""")


def _https_origin(value: Any) -> str:
    if not isinstance(value, str):
        raise BridgeError(500, "invalid_settings")
    try:
        parts = urlsplit(value)
        parts.port  # noqa: B018 - validates port
    except ValueError:
        raise BridgeError(500, "invalid_settings") from None
    if (
        parts.scheme != "https"
        or not parts.hostname
        or parts.username
        or parts.password
        or value != urlunsplit(("https", parts.netloc.lower(), "", "", ""))
    ):
        raise BridgeError(500, "invalid_settings")
    return value


class _JwksCache:
    """Per-request key lookup by kid against a bounded, TTL-cached JWKS."""

    def __init__(self, issuer: str) -> None:
        self._url = f"{issuer}/cdn-cgi/access/certs"
        self._keys: dict[str, Any] = {}
        self._fetched = float("-inf")
        self._attempted = float("-inf")
        self._lock = threading.Lock()

    def __call__(self, token: str) -> Any:
        try:
            kid = jwt.get_unverified_header(token).get("kid")
        except jwt.PyJWTError:
            raise BridgeError(401, "invalid_token") from None
        if not isinstance(kid, str) or not 0 < len(kid) <= 128:
            raise BridgeError(401, "invalid_token")
        with self._lock:
            now = time.monotonic()
            stale = now - self._fetched > JWKS_TTL
            if (
                stale or kid not in self._keys
            ) and now - self._attempted >= JWKS_MIN_REFRESH:
                self._attempted = now
                self._keys, self._fetched = self._fetch(), now
            key = self._keys.get(kid)
        if key is None:
            raise BridgeError(401, "invalid_token")
        return key

    def _fetch(self) -> dict[str, Any]:
        try:
            with httpx.stream(
                "GET", self._url, timeout=5.0, follow_redirects=False
            ) as resp:
                if resp.status_code != 200:
                    raise BridgeError(503, "jwks_unavailable")
                body = bytearray()
                for chunk in resp.iter_bytes():
                    body += chunk
                    if len(body) > MAX_JWKS_BYTES:
                        raise BridgeError(503, "jwks_unavailable")
            data = json.loads(body)
        except (httpx.HTTPError, ValueError):
            raise BridgeError(503, "jwks_unavailable") from None
        raw = data.get("keys") if isinstance(data, dict) else None
        if not isinstance(raw, list):
            raise BridgeError(503, "jwks_unavailable")
        keys: dict[str, Any] = {}
        for jwk in raw[:MAX_KEYS]:
            if (
                not isinstance(jwk, dict)
                or jwk.get("kty") != "RSA"
                or jwk.get("alg", "RS256") != "RS256"
                or not isinstance(jwk.get("kid"), str)
            ):
                continue
            try:
                keys[jwk["kid"]] = jwt.PyJWK(jwk, algorithm="RS256").key
            except (jwt.PyJWTError, ValueError, TypeError, KeyError):
                continue
        if not keys:
            raise BridgeError(503, "jwks_unavailable")
        return keys


def _clip(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 1] + "…"


def _uuid(value: Any) -> str | None:
    if not isinstance(value, str) or len(value) != 36:
        return None
    try:
        canonical = str(uuid.UUID(value))
    except ValueError:
        return None
    return canonical if canonical == value.lower() else None


def _when(value: Any) -> str:
    if not isinstance(value, str) or len(value) > 64:
        return "-"
    try:
        return datetime.fromisoformat(value).strftime("%Y-%m-%d %H:%M %Z").strip()
    except ValueError:
        return "-"


def _preview(preview: Any) -> list[tuple[str, str]]:
    if not isinstance(preview, dict):
        return []
    out = []
    recipients = {"to": "받는 사람", "cc": "참조", "bcc": "숨은참조"}
    for key, value in list(preview.items())[:MAX_FIELDS]:
        if (
            key in recipients
            and isinstance(value, list)
            and all(isinstance(addr, str) for addr in value)
        ):
            out.append((recipients[key], "\n".join(value) or "없음"))
            continue
        text = (
            value
            if isinstance(value, str)
            else json.dumps(value, ensure_ascii=False, default=str)
        )
        out.append((_clip(str(key), 64), _clip(text, MAX_VALUE)))
    return out


def _items(raw: Any) -> list[dict[str, Any]]:
    if not isinstance(raw, list):
        raise BridgeError(502, "bad_inbox")
    out = []
    for it in raw[:MAX_ITEMS]:
        if not isinstance(it, dict):
            continue
        rid, state, fp, action = (
            _uuid(it.get("id")),
            it.get("state"),
            it.get("fingerprint"),
            it.get("action"),
        )
        if (
            rid is None
            or state not in ("pending", "unknown")
            or not isinstance(action, str)
            or not isinstance(fp, str)
            or not _FP.fullmatch(fp)
        ):
            continue
        out.append(
            {
                "id": rid,
                "state": state,
                "fingerprint": fp,
                "action": _clip(action, 80),
                "created_at": _when(it.get("created_at")),
                "expires_at": _when(it.get("expires_at")),
                "preview": _preview(it.get("preview")),
            }
        )
    return out


def _secure(resp: Response, nonce: str | None = None) -> Response:
    style = f"'nonce-{nonce}'" if nonce else "'none'"
    resp.headers.update(
        {
            "Content-Security-Policy": f"default-src 'none'; style-src {style}; form-action 'self'; "
            "frame-ancestors 'none'; base-uri 'none'",
            "Cache-Control": "no-store, no-transform, max-age=0",
            "Pragma": "no-cache",
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "same-origin",
        }
    )
    return resp


def _render(status: int, **ctx: Any) -> Response:
    nonce = secrets.token_urlsafe(16)
    ctx = {"email": None, "items": [], "csrf": "", "error": None, "code": "", **ctx}
    return _secure(
        HTMLResponse(_TEMPLATE.render(nonce=nonce, **ctx), status_code=status), nonce
    )


def _error(exc: BridgeError) -> Response:
    status = (
        exc.status if isinstance(exc.status, int) and 400 <= exc.status <= 599 else 500
    )
    code = (
        exc.code if isinstance(exc.code, str) and _CODE.fullmatch(exc.code) else "error"
    )
    return _render(
        status, error=_MESSAGES.get(status, "요청을 처리할 수 없습니다."), code=code
    )


def admin_router(
    settings: dict, service: Any, key_resolver: Callable[[str], Any] | None = None
) -> APIRouter:
    issuer = _https_origin(settings.get("issuer"))
    admin_url = _https_origin(settings.get("admin_url"))
    audience, approver = settings.get("audience"), settings.get("approver")
    if (
        not isinstance(audience, str)
        or not audience
        or not isinstance(approver, str)
        or "@" not in approver
    ):
        raise BridgeError(500, "invalid_settings")
    approver = approver.casefold()
    raw_secret = settings.get("csrf_secret")  # set it when running multiple workers
    if isinstance(raw_secret, str):
        raw_secret = raw_secret.encode()
    secret = (
        raw_secret
        if isinstance(raw_secret, bytes) and len(raw_secret) >= 32
        else secrets.token_bytes(32)
    )
    resolve = key_resolver or _JwksCache(issuer)

    def authenticate(request: Request) -> dict[str, str]:
        token = request.headers.get(JWT_HEADER, "")
        if not token or len(token) > MAX_TOKEN:
            raise BridgeError(401, "unauthenticated")
        try:
            if jwt.get_unverified_header(token).get("alg") != "RS256":
                raise BridgeError(401, "invalid_token")
            key = resolve(token)
            claims = jwt.decode(
                token,
                key,
                algorithms=["RS256"],
                audience=audience,
                issuer=issuer,
                leeway=LEEWAY,
                options={"require": ["exp", "iss", "aud", "sub", "email"]},
            )
        except BridgeError:
            raise
        except Exception:
            raise BridgeError(401, "invalid_token") from None
        if claims.get("common_name") or claims.get("type", "app") != "app":
            raise BridgeError(403, "service_token")
        sub, email = claims.get("sub"), claims.get("email")
        if (
            not isinstance(sub, str)
            or not sub
            or not isinstance(email, str)
            or email.casefold() != approver
        ):
            raise BridgeError(403, "forbidden")
        return {"sub": sub, "email": email}

    def mac(ts: str, ident: dict[str, str]) -> bytes:
        msg = f"{ts}\x00{ident['sub']}\x00{ident['email']}".encode()
        return base64.urlsafe_b64encode(
            hmac.new(secret, msg, hashlib.sha256).digest()
        ).rstrip(b"=")

    def csrf_issue(ident: dict[str, str]) -> str:
        ts = str(int(time.time()))
        return f"{ts}.{mac(ts, ident).decode()}"

    def csrf_ok(token: str, ident: dict[str, str]) -> bool:
        if not token or len(token) > 128:
            return False
        ts, _, sig = token.partition(".")
        if not (
            ts.isascii() and ts.isdigit() and -60 <= time.time() - int(ts) <= CSRF_TTL
        ):
            return False
        return hmac.compare_digest(sig.encode(), mac(ts, ident))

    def check_origin(request: Request) -> None:
        site = request.headers.get("sec-fetch-site")
        if request.headers.get("origin") != admin_url or site not in (
            None,
            "same-origin",
        ):
            raise BridgeError(403, "bad_origin")

    router = APIRouter()

    @router.get("/approvals", response_class=HTMLResponse)
    def approvals(request: Request) -> Response:
        try:
            ident = authenticate(request)
            items = _items(service.inbox())
            return _render(
                200, email=ident["email"], items=items, csrf=csrf_issue(ident)
            )
        except BridgeError as exc:
            return _error(exc)
        except Exception:
            return _error(BridgeError(500, "internal"))

    @router.post("/approvals/{request_id}/{decision}")
    def decide(
        request: Request,
        request_id: str,
        decision: str,
        csrf: str = Form(""),
        fingerprint: str = Form(""),
        ack: str = Form(""),
    ) -> Response:
        try:
            check_origin(request)
            ident = authenticate(request)
            if not csrf_ok(csrf, ident):
                raise BridgeError(403, "bad_csrf")
            rid = _uuid(request_id)
            if rid is None or decision not in DECISIONS:
                raise BridgeError(404, "not_found")
            if not _FP.fullmatch(fingerprint):
                raise BridgeError(400, "bad_fingerprint")
            if decision in MANUAL and ack != "1":
                raise BridgeError(400, "ack_required")
            if not isinstance(service.decide(rid, decision, fingerprint), dict):
                raise BridgeError(502, "bad_service_response")
        except BridgeError as exc:
            return _error(exc)
        except Exception:
            return _error(BridgeError(500, "internal"))
        return _secure(RedirectResponse(f"{admin_url}/approvals", status_code=303))

    return router
