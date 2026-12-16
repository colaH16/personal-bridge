"""Contract tests: actual HTTP and PostgreSQL, entirely synthetic providers."""

import os
from concurrent.futures import ThreadPoolExecutor
import uuid
import secrets
import pytest
from fastapi.testclient import TestClient
from bridge.app import create_app
from bridge.security import Auth, Vault, SCOPES
from bridge.providers import Providers
from bridge.service import Bridge
from bridge.store import Store
from bridge.errors import BridgeError
from bridge.dav import Resources


class DAV:
    def __init__(self):
        self.items = {}
        self.writes = 0
        self.fail = False

    def discover(self):
        if self.fail:
            raise BridgeError(502, "unavailable")
        return [
            dict(
                href="https://test.invalid/" + x + "/",
                name=x,
                read_only=False,
                color=None,
            )
            for x in ("one", "two")
        ]

    def query(self, col, *_):
        return [v for k, v in self.items.items() if k.startswith(col)]

    def search(self, col, term, limit):
        rows = self.query(col)
        results = Resources(rows[:limit])
        results.truncated = len(rows) > limit
        return results

    def get(self, col, url):
        return self.items[url]

    def put(self, col, url, data, etag):
        assert url.startswith(col)
        if self.items.get(url, {}).get("etag") != etag:
            raise BridgeError(412, "conflict")
        self.writes += 1
        self.items[url] = {"href": url, "data": data, "etag": f'"v{self.writes}"'}
        return self.items[url]


class Mail:
    def __init__(self):
        self.sent = []
        self.read = set()

    def search(self, *args):
        return [
            dict(box="INBOX", uid=u, validity=99, read=u in self.read) for u in (5, 6)
        ]

    def get(self, box, val, uid):
        return {
            **self.search()[uid - 5],
            "sender": "test@example.org",
            "to": ["other@example.org"],
            "cc": [],
            "date": None,
            "subject": "hello",
            "text": "test",
            "has_attachments": True,
        }

    def mark_read(self, box, validity, uid):
        self.read.add(uid)

    def validate(self, args):
        pass

    def send(self, args, mid):
        self.sent.append((args, mid))
        return "submitted"


@pytest.fixture
def env():
    url = os.environ.get("TEST_DATABASE_URL")
    if not url:
        pytest.skip("requires disposable TEST_DATABASE_URL")
    store = Store(url)
    store.migrate()
    vault = Vault(secrets.token_urlsafe(32))
    dav = DAV()
    letters = Mail()
    prov = Providers(
        vault,
        dict(calendar=dav, contacts=dav),
        dict(personal=letters, other=Mail()),
        {
            k: vault.fingerprint("collection", k, "https://test.invalid/one/")
            for k in ("calendar", "contacts")
        },
    )
    notifications = []
    svc = Bridge(prov, store, lambda: notifications.append(1))
    keys = [secrets.token_urlsafe(32) for _ in range(2)]
    auth = Auth(
        {
            str(i): dict(
                token=k,
                scopes=list(SCOPES) if i == 0 else ["calendar:read", "mail:read"],
                expires_at="2099-01-01T00:00:00Z",
                mail=["personal"],
                calendar=["*"],
                contacts=["*"],
            )
            for i, k in enumerate(keys)
        }
    )
    with TestClient(create_app(svc, auth)) as client:
        yield (
            svc,
            client,
            auth.entries["0"],
            [{"Authorization": "Bearer " + k} for k in keys],
            dav,
            letters,
            notifications,
        )


def rpc(client, header, name, args):
    return client.post(
        "/mcp",
        headers=header,
        json=dict(
            jsonrpc="2.0",
            id=1,
            method="tools/call",
            params=dict(name=name, arguments=args),
        ),
    )


def test_http_calendar(env):
    svc, c, p, (h, ro), dav, *_ = env
    assert c.get("/healthz").json() == {"ok": True}
    assert c.get("/v1/events").status_code == 404
    assert c.get("/api/v1/events").status_code == 401
    calendar = c.get("/api/v1/calendars", headers=h).json()["calendars"][1]["id"]
    url = f"/api/v1/calendars/{calendar}/events"
    event = {
        "title": "test",
        "start": "2026-12-01",
        "end": "2026-12-02",
        "all_day": True,
    }
    assert c.post(url, headers=h, json=event).status_code == 400
    assert c.post(url, headers=ro, json=event).status_code == 403
    assert rpc(c, ro, "calendar_create_event", event).status_code == 403
    interval = {"from": "2026-12-01T00:00:00+09:00", "to": "2026-12-07T00:00:00+09:00"}
    get = lambda: c.get("/api/v1/events", headers=h, params=interval)
    assert get().json()["events"] == []
    result = c.post(url, headers={**h, "Idempotency-Key": "event1"}, json=event)
    assert result.status_code == 200, result.text
    event_id = result.json()["id"]
    m = rpc(
        c,
        h,
        "calendar_create_event",
        dict(event, calendar_id=calendar, idempotency_key="event1"),
    )
    assert m.json()["result"]["structuredContent"]["id"] == event_id
    row = get().json()["events"][0]
    assert row["calendar_id"] == calendar
    assert row["id"] == event_id and row["all_day"] and not row["recurring"]
    assert dav.writes == 1
    old = {**h, "If-Match": row["etag"]}
    assert (
        c.patch(url + "/" + event_id, headers=old, json={"title": "new"}).status_code
        == 200
    )
    assert (
        c.patch(url + "/" + event_id, headers=old, json={"title": "new"}).status_code
        == 412
    )
    assert get().json()["events"][0]["title"] == "new"
    dav.fail = True
    assert get().json()["stale"] is False  # still fresh
    for k, (stamp, *rest) in svc.cache.items():
        svc.cache[k] = (stamp - 61, *rest)
    assert get().json()["stale"]
    assert c.get("/api/v1/events", headers=ro, params=interval).status_code == 502
    assert c.delete(url + "/" + event_id, headers=h).status_code == 405


def test_contact_flow(env):
    svc, c, p, (h, _), dav, *_ = env
    a, b = c.get("/api/v1/contacts/addressbooks", headers=h).json()["addressbooks"]
    assert a["default"] and not b["default"]
    args = {"name": "Ada", "addressbook_id": b["id"], "idempotency_key": "k1"}
    with ThreadPoolExecutor(max_workers=4) as ex:
        list(ex.map(lambda _: svc.call(p, "contacts_create", args), range(4)))
    assert dav.writes == 1
    q = c.post("/api/v1/contacts/search", headers=h, json={"query": "Ada"})
    r = q.json()["contacts"][0]
    assert r["addressbook_id"] == b["id"]
    path = f"/api/v1/contacts/addressbooks/{b['id']}/contacts/{r['id']}"
    card = c.get(path, headers=h).json()
    header = {**h, "If-Match": card["etag"]}
    assert c.patch(path, headers=header, json={"notes": "a"}).status_code == 200
    assert c.patch(path, headers=header, json={"notes": "a"}).status_code == 412
    assert c.get(path, headers=h).json()["notes"] == "a"
    assert c.get(path.replace(b["id"], a["id"]), headers=h).status_code == 404
    assert c.get("/api/v1/contacts?query=invalid", headers=h).status_code == 404


def test_mail_flow(env):
    svc, c, p, (h, ro), _, mail, notices = env
    base = "/api/v1/mail/accounts"
    assert c.get(base + "/other/messages", headers=h).json()["accounts"] == ["personal"]
    path = base + "/personal/messages"
    a, b = c.get(path, headers=h).json()["messages"]
    assert "uid" not in a and "validity" not in b
    item = path + "/" + a["id"]
    assert c.get(item, headers=h).json()["text"] == "test"
    assert c.post(item + "/read", headers=ro).status_code == 403 and not mail.read
    assert (
        c.post(item + "/read", headers=h).status_code == 200
        and mail.read == {5}
        and not notices
    )
    msg = {"to": ["friend@example.net"]}
    opts = {**h, "Idempotency-Key": "key"}
    assert (
        c.post(
            item + "/forward", headers=opts, json=dict(msg, dry_run=True)
        ).status_code
        == 200
    )
    assert not notices
    res = c.post(item + "/forward", headers=opts, json=msg)
    assert res.status_code == 202 and not mail.sent and len(notices) == 1
    assert c.post(item + "/forward", headers=opts, json=msg).json() == res.json()
    assert (
        c.post(
            item + "/forward", headers=opts, json=dict(msg, text="changed")
        ).status_code
        == 409
    )
    rid = res.json()["request_id"]
    assert c.get("/api/v1/requests/" + rid, headers=ro).status_code == 404
    card = next(x for x in svc.inbox() if x["id"] == rid)
    assert card["preview"]["omitted_attachments"]
    assert svc.decide(rid, "approve", card["fingerprint"])["state"] == "submitted"
    with pytest.raises(BridgeError):
        svc.decide(rid, "approve", card["fingerprint"])
    assert "To: other@example.org" in mail.sent[0][0]["text"]
    assert len(mail.sent) == 1 and len(notices) == 1
    assert c.get("/api/v1/requests/" + rid, headers=h).json()["state"] == "submitted"


def test_retention_and_reconcile(env):
    store = env[0].store
    record = lambda approval=False: store.reserve(
        "test",
        "mail_send",
        str(uuid.uuid4()),
        "hash",
        approval=approval,
        account="test",
        count=1,
    )[0]["id"]
    a, b, c = record(), record(), record(True)
    store.finish(a, "unknown")
    store.finish(b, "unknown")
    with store.transaction() as db:
        assert db.execute(
            "select expires_at>now()+interval '89 days' as kept from bridge_requests where id=%s",
            (a,),
        ).fetchone()["kept"]
        db.execute(
            "update bridge_requests set expires_at=now()-interval '1 second' where id in (%s,%s)",
            (b, c),
        )
        db.execute(
            "update bridge_requests set created_at=now()-interval '80 days',expires_at=now()+interval '10 days' where id=%s",
            (a,),
        )
    with pytest.raises(BridgeError):
        store.transition(c, "hash", "approve")
    store.transition(a, "hash", "confirmed_sent")
    store.cleanup()
    assert store.status("test", a)["state"] == "confirmed_sent"
    with store.transaction() as db:
        assert db.execute(
            "select expires_at>now()+interval '29 days' as kept from bridge_requests where id=%s",
            (a,),
        ).fetchone()["kept"]
    with pytest.raises(BridgeError):
        store.status("test", b)
    with pytest.raises(BridgeError):
        store.transition(a, "hash", "confirmed_failed")
    assert store.status("test", c)["state"] == "expired"


def test_calendar_target_required_even_with_default(env, monkeypatch):
    import json

    svc, c, p, (h, ro), dav, *_ = env
    assert svc.providers.defaults["calendar"]
    tools = {t["name"]: t for t in svc.tools(p)}
    assert "calendar_id" in tools["calendar_create_event"]["inputSchema"]["required"]
    assert "addressbook_id" not in tools["contacts_create"]["inputSchema"]["required"]
    fields = {
        "title": "Test",
        "start": "2027-01-01",
        "end": "2027-01-02",
        "all_day": True,
    }
    key = {"Idempotency-Key": "no-fallback"}
    assert c.post("/api/v1/events", json=fields).status_code == 401
    assert (
        c.post("/api/v1/calendars/events", headers=ro, json=fields).status_code == 403
    )
    with monkeypatch.context() as patch:

        def forbidden(*args, **kwargs):
            pytest.fail("An invalid target reached the DB or DAV provider")

        patch.setattr(svc.store, "lookup", forbidden)
        patch.setattr(svc.store, "reserve", forbidden)
        patch.setattr(dav, "discover", forbidden)
        for path in [
            "events",
            "calendars/events",
            "calendars/events/",
            "calendars//events",
            "calendars/%20/events",
            "calendars/default/events",
            "calendars/DEFAULT/events",
        ]:
            r = c.post("/api/v1/" + path, headers={**h, **key}, json=fields)
            assert r.status_code == 400
            assert r.json() == {
                "error": "calendar_id_required",
                "message": "캘린더를 지정해 주세요.",
            }
        for target in [
            {},
            {"calendar_id": None},
            {"calendar_id": []},
            {"calendar_id": 23},
            {"calendar_id": "default"},
            {"calendar_id": " Default "},
            {"calendar_id": ""},
            {"calendar_id": "\u00a0\t\n\u200b"},
            {"dry_run": True},
        ]:
            args = {**fields, "idempotency_key": "no-fallback", **target}
            result = rpc(c, h, "calendar_create_event", args).json()["result"]
            assert result["isError"] is True
            assert json.loads(result["content"][0]["text"]) == {
                "status": 400,
                "code": "calendar_id_required",
                "message": "캘린더를 지정해 주세요.",
            }
    assert dav.writes == 0
    selected = c.get("/api/v1/calendars", headers=h).json()["calendars"][1]["id"]
    args = {**fields, "idempotency_key": "no-fallback", "calendar_id": selected}
    result = rpc(c, h, "calendar_create_event", args).json()["result"]
    assert result["structuredContent"]["calendar_id"] == selected and dav.writes == 1
    r = c.post(
        "/api/v1/contacts/addressbooks/default/contacts",
        headers={**h, **key},
        json={"name": "Example"},
    )
    assert r.json()["addressbook_id"] == svc.providers.defaults["contacts"]


def test_contact_spacing_and_candidate_budget(env, monkeypatch):
    svc, c, p, (h, _), dav, *_ = env
    from bridge.contacts import create_contact

    def add(col, i, fields):
        href = f"https://test.invalid/{col}/{i}.vcf"
        dav.items[href] = dict(
            href=href, etag='"1"', data=create_contact(fields, f"u{i}")
        )

    add("one", 1, dict(name="한 하늘"))
    add("one", 2, dict(name="박　하늘"))
    add("two", 3, dict(name="박하늘"))
    add("two", 4, dict(name="별명", family_name="박", given_name="하늘"))
    add(
        "two",
        5,
        dict(
            name="회사",
            organization="Park Co",
            emails=[dict(label="work", address="info@example.org")],
        ),
    )

    def search(q, limit=200):
        return c.post(
            "/api/v1/contacts/search", headers=h, json={"query": q, "limit": limit}
        )

    results = search("박하늘").json()
    assert not results["truncated"]
    cards = results["contacts"]
    assert [r["name"] for r in cards] == ["박　하늘", "박하늘", "별명"]
    assert len({r["id"] for r in cards}) == 3
    for q in ("박 하늘", "박\u00a0하늘", "박\u200b하늘", "박하늘"):
        other = rpc(c, h, "contacts_search", {"query": q}).json()["result"][
            "structuredContent"
        ]
        assert cards == other["contacts"]
    assert search("박하늘", 1).json()["contacts"] == cards[:1]
    assert search("박하늘", 1).json()["truncated"]
    assert len(search("park co").json()["contacts"]) == 1
    assert not search("ParkCo").json()["contacts"]
    assert len(search("INFO@example.org").json()["contacts"]) == 1
    assert search("박", 201).status_code == 400
    assert search("\u200b").status_code == 400
    calls = []

    def broad(col, q, limit):
        calls.append(limit)
        page = Resources([next(iter(dav.items.values()))] * min(340, limit))
        page.truncated = 340 > limit
        return page

    monkeypatch.setattr(dav, "search", broad)
    miss = search("없는 이름").json()
    assert calls == [500, 160] and miss["truncated"] and not miss["contacts"]


@pytest.mark.parametrize("decision", ["approve", "reject", "expire"])
def test_unbounded_create_requires_approval(env, decision):
    svc, c, _, (h, ro), dav, _, notices = env
    cid = c.get("/api/v1/calendars", headers=h).json()["calendars"][0]["id"]
    url = f"/api/v1/calendars/{cid}/events"
    event = dict(
        title="demo",
        start="2027-01-01",
        end="2027-01-02",
        all_day=True,
        recurrence="RRULE:FREQ=WEEKLY;BYDAY=FR",
    )
    key = str(uuid.uuid4())
    headers = {**h, "Idempotency-Key": key}
    args = dict(event, calendar_id=cid, idempotency_key=key)
    assert rpc(c, ro, "calendar_create_event", args).status_code == 403
    preview = c.post(url, headers=headers, json=dict(event, dry_run=True)).json()
    assert preview["approval_required"] and preview["preview"]["warning"]
    assert (
        rpc(c, h, "calendar_create_event", dict(args, dry_run=True)).json()["result"][
            "structuredContent"
        ]
        == preview
    )
    assert not notices and not dav.writes
    result = rpc(c, h, "calendar_create_event", args).json()["result"][
        "structuredContent"
    ]
    rid = result["request_id"]
    assert result["state"] == "pending"
    again = c.post(url, headers=headers, json=event)
    assert again.status_code == 202 and again.json()["request_id"] == rid
    assert not dav.writes and len(notices) == 1
    card = next(item for item in svc.inbox() if item["id"] == rid)
    assert card["preview"]["changes"]["recurrence"] == event["recurrence"]
    if decision == "expire":
        with svc.store.transaction() as db:
            db.execute(
                "UPDATE bridge_requests SET expires_at=now()-interval '1 second' WHERE id=%s",
                (rid,),
            )
    else:
        approved = svc.decide(rid, decision, card["fingerprint"])
        assert approved["state"] == ("done" if decision == "approve" else "rejected")
        assert (
            c.post(url, headers=headers, json=event).json()["state"]
            == approved["state"]
        )
    with pytest.raises(BridgeError):
        svc.decide(rid, "approve", card["fingerprint"])
    assert dav.writes == int(decision == "approve")


@pytest.mark.parametrize("rule", ["FREQ=WEEKLY;COUNT=3", "FREQ=DAILY;UNTIL=20270110"])
def test_finite_creation_remains_direct(env, rule):
    svc, c, _, (h, _), dav, _, notices = env
    cid = c.get("/api/v1/calendars", headers=h).json()["calendars"][0]["id"]
    url = f"/api/v1/calendars/{cid}/events"
    event = dict(
        title="demo",
        start="2027-01-01",
        end="2027-01-02",
        all_day=True,
        recurrence=rule,
    )
    headers = {**h, "Idempotency-Key": str(uuid.uuid4())}
    assert not c.post(url, headers=headers, json=dict(event, dry_run=True)).json()[
        "approval_required"
    ]
    assert c.post(url, headers=headers, json=event).status_code == 200
    assert dav.writes == 1 and not notices


def test_mcp_tool_annotations(env):
    _, c, _, (h, ro), *_ = env
    reads = {
        "calendar_list_calendars",
        "calendar_list_events",
        "contacts_addressbooks",
        "contacts_search",
        "contacts_get",
        "mail_accounts",
        "mail_mailboxes",
        "mail_search",
        "mail_get",
        "request_status",
    }

    def catalog(headers):
        result = c.post(
            "/mcp", headers=headers, json=dict(jsonrpc="2.0", method="tools/list", id=1)
        ).json()["result"]
        return {x["name"]: x["annotations"] for x in result["tools"]}

    all_tools = catalog(h)
    assert len(all_tools) == 17
    for name, meta in all_tools.items():
        assert meta == dict(
            readOnlyHint=name in reads,
            destructiveHint=name in {"calendar_update_event", "contacts_update"},
            idempotentHint=name in reads or name == "mail_mark_read",
            openWorldHint=name not in {"mail_accounts", "request_status"},
        )
    limited = catalog(ro)
    assert limited and limited.keys() <= reads
    assert all(meta == all_tools[k] for k, meta in limited.items())


def test_adding_unbounded_rule_to_existing_event_needs_approval(env):
    svc, c, _, (h, _), dav, _, notices = env
    cid = c.get("/api/v1/calendars", headers=h).json()["calendars"][0]["id"]
    url = f"/api/v1/calendars/{cid}/events"
    event = dict(title="one", start="2027-01-01", end="2027-01-02", all_day=True)
    row = c.post(
        url, headers={**h, "Idempotency-Key": str(uuid.uuid4())}, json=event
    ).json()
    target = url + "/" + row["id"]
    change = {"recurrence": "FREQ=WEEKLY"}
    hdr = {**h, "If-Match": row["etag"]}
    assert c.patch(target, headers=hdr, json=dict(change, dry_run=True)).json()[
        "approval_required"
    ]
    pending = c.patch(target, headers=hdr, json=change)
    assert pending.status_code == 202 and dav.writes == 1 and len(notices) == 1
    rid = pending.json()["request_id"]
    card = next(item for item in svc.inbox() if item["id"] == rid)
    svc.decide(rid, "reject", card["fingerprint"])
    assert dav.writes == 1
