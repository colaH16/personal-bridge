from datetime import datetime, timedelta, timezone

import httpx
import pytest

from bridge.dav import DavClient
from bridge.errors import BridgeError

BASE = "https://caldav.icloud.com/"
COLL = "https://p42-caldav.icloud.com/123/calendars/home/"
CCOLL = "https://p7-contacts.icloud.com/123/carddavhome/card/"
NS = 'xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav" xmlns:r="urn:ietf:params:xml:ns:carddav" xmlns:a="http://apple.com/ns/ical/"'


def ms(*rs: str) -> bytes:
    return f'<?xml version="1.0"?><d:multistatus {NS}>{"".join(rs)}</d:multistatus>'.encode()


def r(href: str, props: str, status: str = "200 OK") -> str:
    return (
        f"<d:response><d:href>{href}</d:href><d:propstat><d:prop>{props}</d:prop>"
        f"<d:status>HTTP/1.1 {status}</d:status></d:propstat></d:response>"
    )


def make(handler, kind="calendar"):
    seen = []

    def h(req):
        seen.append(req)
        return handler(req)

    return DavClient(
        "u", "secret", kind, client=httpx.Client(transport=httpx.MockTransport(h))
    ), seen


CAL = "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"
PRIV = "<d:current-user-privilege-set>{}</d:current-user-privilege-set>"


def test_discover_principal_home_shard():
    def h(req):
        if str(req.url) == BASE:
            return httpx.Response(
                207,
                content=ms(
                    r(
                        "/",
                        "<d:current-user-principal><d:href>/123/principal/</d:href></d:current-user-principal>",
                    )
                ),
            )
        if req.url.path == "/123/principal/":
            return httpx.Response(
                207,
                content=ms(
                    r(
                        "/123/principal/",
                        "<c:calendar-home-set><d:href>https://p42-caldav.icloud.com:443/123/calendars/</d:href></c:calendar-home-set>",
                    )
                ),
            )
        assert req.url.host == "p42-caldav.icloud.com" and req.headers["Depth"] == "1"
        return httpx.Response(
            207,
            content=ms(
                r(
                    "/123/calendars/",
                    "<d:resourcetype><d:collection/></d:resourcetype>",
                ),
                r(
                    "/123/calendars/home/",
                    CAL
                    + "<d:displayname>Home</d:displayname><a:calendar-color>#FF2968FF</a:calendar-color>"
                    + PRIV.format(
                        "<d:privilege><d:read/></d:privilege><d:privilege><d:write/></d:privilege>"
                    ),
                ),
                r(
                    "/123/calendars/shared",
                    CAL
                    + "<d:displayname>Shared</d:displayname><a:calendar-color>red</a:calendar-color>"
                    + PRIV.format("<d:privilege><d:read/></d:privilege>"),
                ),
            ),
        )

    c, seen = make(h)
    assert c.discover() == [
        {"href": COLL, "name": "Home", "color": "#FF2968FF", "read_only": False},
        {
            "href": "https://p42-caldav.icloud.com/123/calendars/shared/",
            "name": "Shared",
            "color": None,
            "read_only": True,
        },
    ]
    assert len(seen) == 3 and all(
        q.method == "PROPFIND" and "authorization" in q.headers for q in seen
    )


@pytest.mark.parametrize(
    "loc",
    [
        "https://caldav.icloud.com.evil.com/",
        "http://p1-caldav.icloud.com/",
        "https://p1-contacts.icloud.com/",
        "https://u@p1-caldav.icloud.com/",
        "https://p1-caldav.icloud.com:8443/",
    ],
)
def test_redirect_outside_allowlist_never_requested(loc):
    c, seen = make(lambda req: httpx.Response(301, headers={"Location": loc}))
    with pytest.raises(BridgeError) as e:
        c.discover()
    assert e.value.status == 502 and len(seen) == 1


def test_query_report():
    def h(req):
        assert req.method == "REPORT" and req.headers["Depth"] == "1"
        assert (
            b'start="20260101T000000Z"' in req.content and b"expand" not in req.content
        )
        return httpx.Response(
            207,
            content=ms(
                r(COLL, "<d:getetag/>"),
                r(
                    "/123/calendars/home/a.ics",
                    '<d:getetag>"e1"</d:getetag><c:calendar-data>BEGIN:VCALENDAR</c:calendar-data>',
                ),
            ),
        )

    c, _ = make(h)
    start = datetime(2026, 1, 1, 1, tzinfo=timezone(timedelta(hours=1)))
    assert c.query(COLL, start, start + timedelta(days=7)) == [
        {"href": COLL + "a.ics", "data": b"BEGIN:VCALENDAR", "etag": '"e1"'}
    ]
    with pytest.raises(BridgeError) as e:
        c.query(COLL, datetime(2026, 1, 1), datetime(2026, 2, 1))
    assert e.value.code == "invalid_datetime"


@pytest.mark.parametrize(
    "item,code",
    [
        (
            r(
                "/123/calendars/other/b.ics",
                '<d:getetag>"e"</d:getetag><c:calendar-data>X</c:calendar-data>',
            ),
            "outside_collection",
        ),
        (
            r(
                "https://evil.com/123/calendars/home/b.ics",
                '<d:getetag>"e"</d:getetag>',
            ),
            "host_not_allowed",
        ),
        (
            r(
                "/123/calendars/home/b.ics",
                "<c:calendar-data/>",
                "500 Internal Server Error",
            ),
            "partial_response",
        ),
        (
            r("/123/calendars/home/b.ics", '<d:getetag>"e"</d:getetag>'),
            "partial_response",
        ),
    ],
)
def test_query_rejects_bad_results(item, code):
    c, _ = make(lambda req: httpx.Response(207, content=ms(item)))
    t = datetime(2026, 1, 1, tzinfo=timezone.utc)
    with pytest.raises(BridgeError) as e:
        c.query(COLL, t, t + timedelta(days=1))
    assert (e.value.status, e.value.code) == (502, code)


def test_put_new_refreshes_when_etag_missing():
    def h(req):
        if req.method == "PUT":
            assert req.headers["If-None-Match"] == "*" and "If-Match" not in req.headers
            return httpx.Response(201)
        return httpx.Response(200, content=b"canon", headers={"ETag": '"e2"'})

    c, seen = make(h)
    assert c.put(COLL, "n.ics", b"canon") == {
        "href": COLL + "n.ics",
        "data": b"canon",
        "etag": '"e2"',
    }
    assert [q.method for q in seen] == ["PUT", "GET"]


def test_put_conflict_and_weak_etag():
    def h(req):
        assert req.headers["If-Match"] == '"e1"'
        return httpx.Response(412)

    c, seen = make(h)
    with pytest.raises(BridgeError) as e:
        c.put(COLL, "a.ics", b"x", etag="e1")
    assert (e.value.status, e.value.code) == (412, "precondition_failed")
    with pytest.raises(BridgeError) as e:
        c.put(COLL, "a.ics", b"x", etag='W/"e1"')
    assert e.value.code == "weak_etag" and len(seen) == 1


def test_retry_only_safe_reads():
    calls = []

    def h(req):
        calls.append(req.method)
        if len(calls) in (1, 3):
            raise httpx.ConnectTimeout("t")
        return httpx.Response(200, content=b"x", headers={"ETag": '"e"'})

    c, _ = make(h)
    assert c.get(COLL, "a.ics")["etag"] == '"e"'
    with pytest.raises(BridgeError) as e:
        c.put(COLL, "a.ics", b"x")
    assert e.value.status == 504 and calls == ["GET", "GET", "PUT"]


@pytest.mark.parametrize(
    "href",
    [
        "../other/x.ics",
        "sub/x.ics",
        "%2e%2e/x.ics",
        "https://p1-caldav.icloud.com/123/calendars/home/x.ics",
    ],
)
def test_get_outside_collection(href):
    c, seen = make(lambda req: httpx.Response(500))
    with pytest.raises(BridgeError) as e:
        c.get(COLL, href)
    assert e.value.status == 400 and not seen


def test_search_escapes_bounds_and_empty():
    def h(req):
        assert b"&lt;a&amp;b&gt;" in req.content and b'name="EMAIL"' in req.content
        items = [
            r(
                f"/123/carddavhome/card/{i}.vcf",
                f'<d:getetag>"{i}"</d:getetag><r:address-data>FN:x</r:address-data>',
            )
            for i in range(3)
        ]
        return httpx.Response(
            207,
            content=ms(
                *items,
                f"<d:response><d:href>{CCOLL}</d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status></d:response>",
            ),
        )

    c, seen = make(h, "contacts")
    assert c.search(CCOLL, "  ") == [] and not seen
    res = c.search(CCOLL, "<a&b>", limit=2)
    assert res.truncated
    assert [x["etag"] for x in res] == ['"0"', '"1"'] and res[0]["data"] == b"FN:x"


@pytest.mark.parametrize(
    "href, marker, accepted",
    [
        (CCOLL + "search/limit", "d:number-of-matches-within-limits", True),
        (CCOLL + "card.vcf", "d:quota-not-exceeded", False),
        (CCOLL + "search/limit", "r:number-of-matches-within-limits", False),
        (CCOLL.rstrip("/") + "-other/x", "d:number-of-matches-within-limits", False),
    ],
)
def test_carddav_limit_marker(href, marker, accepted):
    doc = ms(
        r(
            CCOLL + "card.vcf",
            '<d:getetag>"1"</d:getetag><r:address-data>FN:x</r:address-data>',
        ),
        f"<d:response><d:href>{href}</d:href><d:status>HTTP/1.1 507 Insufficient Storage</d:status>"
        f"<d:error><{marker}/></d:error></d:response>",
    )
    c, _ = make(lambda req: httpx.Response(207, content=doc), "contacts")
    if accepted:
        page = c.search(CCOLL, "x", 1)
        assert page.truncated
        assert [x["data"] for x in page] == [b"FN:x"]
    else:
        with pytest.raises(BridgeError, match="partial_response"):
            c.search(CCOLL, "x", 1)


def test_put_race_does_not_grant_newer_etag():
    def h(req):
        if req.method == "PUT":
            return httpx.Response(204)
        return httpx.Response(200, content=b"later", headers={"ETag": '"later"'})

    c, _ = make(h)
    with pytest.raises(BridgeError, match="write_requires_reconciliation"):
        c.put(COLL, "n.ics", b"own")


def test_name_query_uses_partial_fn_and_n_but_preserves_other_terms():
    from defusedxml import ElementTree

    c, seen = make(lambda req: httpx.Response(207, content=ms()), "contacts")
    for query in ("박하늘", "박 하늘"):
        page = c.search(CCOLL, query, 500)
        assert not page and not page.truncated
        doc = ElementTree.fromstring(seen[-1].content)
        filters = {
            el.get("name"): el[0].text for el in doc.findall(".//{*}prop-filter")
        }
        assert filters["FN"] == filters["N"] == "늘"
        assert filters["ORG"] == filters["EMAIL"] == filters["TEL"] == query
        assert doc.find(".//{*}nresults").text == "500"
    with pytest.raises(BridgeError):
        c.search(CCOLL, "박", 501)


@pytest.mark.parametrize("term,anchor", [("12 34", "4"), ("A @ B", "@")])
def test_nonletter_display_name_anchor(term, anchor):
    from defusedxml import ElementTree

    c, seen = make(lambda req: httpx.Response(207, content=ms()), "contacts")
    c.search(CCOLL, term)
    doc = ElementTree.fromstring(seen[0].content)
    filters = {el.get("name"): el[0].text for el in doc.findall(".//{*}prop-filter")}
    assert filters["FN"] == filters["N"] == anchor
