"""Authentication, stable per-installation handles and private fingerprints."""

import base64
from dataclasses import dataclass
from datetime import UTC, datetime
from hashlib import sha256
import hmac
import json
import re
import time
from threading import Lock

from cryptography.hazmat.primitives.ciphers.aead import AESSIV

from .errors import BridgeError

SCOPES = frozenset(
    (
        "calendar:read",
        "calendar:write",
        "contacts:read",
        "contacts:write",
        "mail:read",
        "mail:mark-read",
        "mail:send",
    )
)


def canonical(value):
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    ).encode()


class Vault:
    def __init__(self, secret: str):
        if len(secret) < 43 or not secret.isascii():
            raise ValueError("Provide a random 32-byte base64 key")
        self._mac = hmac.digest(secret.encode(), b"fingerprints-v1", "sha256")
        self._cipher = AESSIV(hmac.digest(secret.encode(), b"handles-v1", "sha512"))

    def fingerprint(self, *values):
        return hmac.digest(self._mac, canonical(values), "sha256").hex()

    def seal(self, kind: str, *values):
        raw = self._cipher.encrypt(canonical(values), [kind.encode()])
        return base64.urlsafe_b64encode(raw).decode().rstrip("=")

    def unseal(self, kind: str, value: str):
        try:
            if not re.fullmatch(r"[\w-]{16,6000}", value, flags=re.ASCII):
                raise ValueError()
            raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
            values = json.loads(self._cipher.decrypt(raw, [kind.encode()]))
            if self.seal(kind, *values) != value:
                raise ValueError()
            return values
        except Exception:
            raise BridgeError(404, "not_found") from None


@dataclass(frozen=True)
class Principal:
    name: str
    scopes: frozenset[str]
    access: dict
    expires: datetime

    def require(self, *scopes):
        if self.expires <= datetime.now(UTC):
            raise BridgeError(401, "unauthorized")
        if not self.scopes.issuperset(scopes):
            raise BridgeError(403, "insufficient_scope")

    def permits(self, kind, resource):
        allow = self.access.get(kind, [])
        return resource in allow or "*" in allow


class Auth:
    def __init__(self, configs):
        self.entries = {}
        self._tokens = []
        self._lock = Lock()
        self._requests = {}
        for name, row in configs.items():
            token = row["token"]
            if not re.fullmatch(r"[A-Za-z0-9._~+/-]{43,512}={0,2}", token):
                raise ValueError("Use random, URL-safe 32-byte tokens")
            digest = sha256(token.encode()).digest()
            if digest in (d for d, _ in self._tokens):
                raise ValueError("Duplicate token")
            scopes = frozenset(row["scopes"])
            expires = datetime.fromisoformat(row["expires_at"])
            access = {k: row.get(k, []) for k in ("mail", "calendar", "contacts")}
            if (
                not scopes <= SCOPES
                or expires.tzinfo is None
                or any(
                    not isinstance(v, list)
                    or not all(isinstance(x, str) and x for x in v)
                    for v in access.values()
                )
            ):
                raise ValueError("Invalid token configuration")
            self.entries[name] = Principal(name, scopes, access, expires)
            self._tokens.append((digest, name))

    def __call__(self, request):
        headers = request.headers.getlist("authorization")
        m = (
            re.fullmatch(r"(?i:bearer) ([!-~]{1,520})", headers[0])
            if len(headers) == 1
            else None
        )
        digest = sha256((m[1] if m else "").encode()).digest()
        name = None
        for key, subject in self._tokens:
            if hmac.compare_digest(digest, key):
                name = subject
        if name is None:
            raise BridgeError(401, "unauthorized")
        principal = self.entries[name]
        principal.require()
        with self._lock:
            now = time.monotonic()
            calls = [t for t in self._requests.get(name, []) if now - t < 60]
            if len(calls) >= 120:
                raise BridgeError(429, "rate_limited")
            self._requests[name] = calls + [now]
        return principal
