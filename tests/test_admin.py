import re
import time
import uuid

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from bridge.admin import admin_router
from bridge.app import create_app
from bridge.errors import BridgeError

KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ADMIN = "https://desk.example.com"
SETTINGS = {
    "issuer": "https://team.cloudflareaccess.com",
    "audience": "aud-1",
    "approver": "me@example.com",
    "admin_url": ADMIN,
    "csrf_secret": "s" * 32,
}
PID, UID = str(uuid.uuid4()), str(uuid.uuid4())


class FakeService:
    def __init__(self):
        self.calls = []

    def inbox(self):
        base = {
            "action": "send_email",
            "created_at": "2026-12-16T00:00:00+00:00",
            "expires_at": "2026-12-17T00:00:00+00:00",
        }
        return [
            {
                **base,
                "id": PID,
                "state": "pending",
                "fingerprint": "fp1",
                "preview": {
                    "to": ["a@example.com", "b@example.com"],
                    "cc": ["c@example.com"],
                    "bcc": ["d@example.com"],
                    "body": "<script>alert(1)</script>",
                },
            },
            {
                **base,
                "id": UID,
                "state": "unknown",
                "fingerprint": "fp2",
                "preview": {},
            },
        ]

    def decide(self, rid, decision, fp):
        self.calls.append((rid, decision, fp))
        return {"state": "done"}


def token(**over):
    claims = {
        "iss": SETTINGS["issuer"],
        "aud": ["aud-1"],
        "sub": "u1",
        "email": "me@example.com",
        "exp": int(time.time()) + 300,
        "type": "app",
        **over,
    }
    return jwt.encode(
        {k: v for k, v in claims.items() if v is not None}, KEY, algorithm="RS256"
    )


def auth(t=None):
    return {"Cf-Access-Jwt-Assertion": t or token()}


@pytest.fixture
def env():
    svc = FakeService()
    app = create_app(svc, None, SETTINGS, key_resolver=lambda t: KEY.public_key())
    return TestClient(app, base_url=ADMIN, follow_redirects=False), svc


def csrf(client):
    return re.search(
        r'name="csrf" value="([^"]+)"', client.get("/approvals", headers=auth()).text
    )[1]


def post(client, rid, decision, data, origin=ADMIN):
    return client.post(
        f"/approvals/{rid}/{decision}", data=data, headers={**auth(), "Origin": origin}
    )


def test_get_renders_escaped_and_secure(env):
    client, _ = env
    r = client.get("/approvals", headers=auth())
    assert r.status_code == 200
    assert "&lt;script&gt;" in r.text and "<script" not in r.text
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert "no-store" in r.headers["cache-control"]
    assert "no-transform" in r.headers["cache-control"]
    assert "<dt>받는 사람</dt><dd>a@example.com\nb@example.com</dd>" in r.text
    assert "<dt>참조</dt><dd>c@example.com</dd>" in r.text
    assert "<dt>숨은참조</dt><dd>d@example.com</dd>" in r.text
    assert r.headers["referrer-policy"] == "same-origin"
    assert 'lang="ko"' in r.text and "재전송하지 않습니다" in r.text


@pytest.mark.parametrize(
    "headers,status",
    [
        ({}, 401),
        (auth(token(email="evil@example.com")), 403),
        (auth(token(sub="", common_name="svc")), 403),
        (auth(token(exp=int(time.time()) - 100)), 401),
        (auth(token(aud="other")), 401),
        (auth(token(email=None)), 401),
        (
            auth(
                jwt.encode(
                    {"sub": "u1", "email": "me@example.com"},
                    "k" * 32,
                    algorithm="HS256",
                )
            ),
            401,
        ),
    ],
)
def test_auth_rejections(env, headers, status):
    client, _ = env
    r = client.get("/approvals", headers=headers)
    assert r.status_code == status
    assert "no-store" in r.headers["cache-control"]
    assert r.headers["referrer-policy"] == "same-origin"


def test_approve_redirects(env):
    client, svc = env
    r = post(client, PID, "approve", {"csrf": csrf(client), "fingerprint": "fp1"})
    assert r.status_code == 303 and r.headers["location"] == f"{ADMIN}/approvals"
    assert svc.calls == [(PID, "approve", "fp1")]


@pytest.mark.parametrize(
    "data,origin",
    [
        ({"fingerprint": "fp1"}, ADMIN),
        ({"csrf": "1.forged", "fingerprint": "fp1"}, ADMIN),
        (None, "https://evil.example.com"),
        (None, "null"),
    ],
)
def test_csrf_and_origin_enforced(env, data, origin):
    client, svc = env
    data = data or {"csrf": csrf(client), "fingerprint": "fp1"}
    assert post(client, PID, "approve", data, origin).status_code == 403
    assert svc.calls == []


def test_unknown_requires_ack_and_valid_decision(env):
    client, svc = env
    token_ = csrf(client)
    assert (
        post(
            client, UID, "confirmed_sent", {"csrf": token_, "fingerprint": "fp2"}
        ).status_code
        == 400
    )
    assert (
        post(client, UID, "resend", {"csrf": token_, "fingerprint": "fp2"}).status_code
        == 404
    )
    r = post(
        client,
        UID,
        "confirmed_sent",
        {"csrf": token_, "fingerprint": "fp2", "ack": "1"},
    )
    assert r.status_code == 303 and svc.calls == [(UID, "confirmed_sent", "fp2")]


def test_no_decision_via_get(env):
    client, svc = env
    assert client.get(f"/approvals/{PID}/approve", headers=auth()).status_code == 405
    assert svc.calls == []


@pytest.mark.parametrize(
    "url", ["https://x.com/", "http://x.com", "https://x.com/admin", "https://X.com"]
)
def test_admin_url_must_be_https_origin(url):
    with pytest.raises(BridgeError):
        admin_router(
            {**SETTINGS, "admin_url": url}, FakeService(), key_resolver=lambda t: None
        )
