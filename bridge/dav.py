"""Synchronous iCloud CalDAV/CardDAV client with strict host, href and size bounds."""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, unquote, urljoin, urlsplit
from xml.sax.saxutils import escape

import httpx
from defusedxml import ElementTree as ET
from defusedxml.common import DefusedXmlException

from bridge.errors import BridgeError
from bridge.contacts import CANDIDATE_LIMIT, search_text

NS_D, NS_C, NS_R, NS_A = (
    "DAV:",
    "urn:ietf:params:xml:ns:caldav",
    "urn:ietf:params:xml:ns:carddav",
    "http://apple.com/ns/ical/",
)
D, C, R, A = (f"{{{ns}}}" for ns in (NS_D, NS_C, NS_R, NS_A))

TIMEOUT = httpx.Timeout(10.0)
MAX_BODY = 16 * 1024 * 1024
MAX_RESOURCE = 1024 * 1024
MAX_ITEMS = 2000
MAX_REDIRECTS = 3
MAX_URL = 2048
MAX_TEXT = 256
MAX_QUERY = 100
_SAFE = "!$&'()*+,;=:@~"
_ETAG = re.compile(r'"[\x21\x23-\x7e]*"')
_COLOR = re.compile(r"#[0-9A-Fa-f]{6}(?:[0-9A-Fa-f]{2})?")
_STATUS_LINE = re.compile(r"HTTP/\d(?:\.\d)?\s+(\d{3})")
_REDIRECTS = (301, 302, 307, 308)
_ERRORS = {
    401: (401, "unauthorized"),
    403: (403, "forbidden"),
    404: (404, "not_found"),
    412: (412, "precondition_failed"),
    429: (503, "rate_limited"),
}
# kind -> (default base, service, home-set prop (prefixed, clark), collection type, content type)
_KINDS = {
    "calendar": (
        "https://caldav.icloud.com/",
        "caldav",
        "c:calendar-home-set",
        C + "calendar-home-set",
        C + "calendar",
        "text/calendar; charset=utf-8",
    ),
    "contacts": (
        "https://contacts.icloud.com/",
        "contacts",
        "r:addressbook-home-set",
        R + "addressbook-home-set",
        R + "addressbook",
        "text/vcard; charset=utf-8",
    ),
}
_CARD_PROPS = ("VERSION", "UID", "FN", "N", "ORG", "EMAIL", "TEL")
_SEARCH_PROPS = ("FN", "N", "ORG", "EMAIL", "TEL")

Resource = dict[str, Any]


class Resources(list[Resource]):
    """Result metadata belongs to this request, not the shared DAV client."""

    truncated: bool = False


def _fail(status: int) -> BridgeError:
    return BridgeError(*_ERRORS.get(status, (502, "upstream_error")))


def _xml(content: bytes):
    try:
        return ET.fromstring(content, forbid_dtd=True)
    except (ET.ParseError, DefusedXmlException, ValueError):
        raise BridgeError(502, "invalid_xml") from None


def _status(text: str | None) -> int:
    m = _STATUS_LINE.match((text or "").strip())
    return int(m.group(1)) if m else 0


def _text(el) -> str:
    return (el.text or "").strip()[:MAX_TEXT] if el is not None else ""


def _etag_from(value: str | None) -> str:
    etag = (value or "").strip()
    if not etag or len(etag) > MAX_TEXT:
        raise BridgeError(502, "missing_etag")
    return etag


def _strong(etag: Any) -> str:
    if not isinstance(etag, str):
        raise BridgeError(400, "invalid_etag")
    etag = etag.strip()
    if etag.startswith("W/"):
        raise BridgeError(400, "weak_etag")
    if etag and not etag.startswith('"'):
        etag = f'"{etag}"'
    if len(etag) > MAX_TEXT or not _ETAG.fullmatch(etag):
        raise BridgeError(400, "invalid_etag")
    return etag


def _utc(dt: Any) -> datetime:
    if not isinstance(dt, datetime) or dt.tzinfo is None or dt.utcoffset() is None:
        raise BridgeError(400, "invalid_datetime")
    return dt.astimezone(timezone.utc)


def _read_only(el) -> bool:
    if el is None:
        return True  # unknown privileges: be conservative
    privs = {p.tag for p in el.iterfind(f"{D}privilege/*")}
    return not privs & {D + "all", D + "write", D + "write-content"}


def _propfind(*props: str) -> bytes:
    inner = "".join(f"<{p}/>" for p in props)
    return (
        f'<?xml version="1.0" encoding="utf-8"?><d:propfind xmlns:d="{NS_D}" xmlns:c="{NS_C}" '
        f'xmlns:r="{NS_R}" xmlns:a="{NS_A}"><d:prop>{inner}</d:prop></d:propfind>'
    ).encode()


def _read(resp: httpx.Response, limit: int) -> bytes:
    buf = bytearray()
    for chunk in resp.iter_bytes():
        buf += chunk
        if len(buf) > limit:
            raise BridgeError(502, "response_too_large")
    return bytes(buf)


class DavClient:
    def __init__(
        self,
        username: str,
        password: str,
        kind: str,
        client: httpx.Client | None = None,
        base_url: str | None = None,
    ) -> None:
        if kind not in _KINDS:
            raise BridgeError(400, "invalid_kind")
        if not username or not password:
            raise BridgeError(400, "missing_credentials")
        (
            default,
            svc,
            self._home_prefixed,
            self._home_prop,
            self._coll_type,
            self._ctype,
        ) = _KINDS[kind]
        self.kind = kind
        self._host = re.compile(rf"(?:p\d{{1,3}}-)?{svc}\.icloud\.com")
        self._auth = httpx.BasicAuth(username, password)
        self._owns = client is None
        self._client = client or httpx.Client(
            timeout=TIMEOUT, follow_redirects=False, trust_env=False
        )
        self.base_url = self._norm(base_url or default, err=400)

    def close(self) -> None:
        if self._owns:
            self._client.close()

    def __enter__(self) -> DavClient:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # --- URL policy -------------------------------------------------------
    def _norm(self, href: Any, base: str | None = None, err: int = 502) -> str:
        """Resolve and canonicalize; only https iCloud shards of this kind, no userinfo/query."""
        if not isinstance(href, str):
            raise BridgeError(err, "invalid_url")
        href = href.strip()
        if not href or len(href) > MAX_URL or not href.isprintable():
            raise BridgeError(err, "invalid_url")
        try:
            p = urlsplit(urljoin(base, href) if base else href)
            port, segs = (
                p.port,
                [unquote(s, errors="strict") for s in p.path.split("/")[1:]],
            )
        except ValueError:
            raise BridgeError(err, "invalid_url") from None
        host = p.hostname or ""
        if (
            p.scheme != "https"
            or p.username is not None
            or p.password is not None
            or port not in (None, 443)
            or p.query
            or p.fragment
            or not self._host.fullmatch(host)
        ):
            raise BridgeError(err, "host_not_allowed")
        if any(
            s in (".", "..") or "/" in s or "\\" in s or not s.isprintable()
            for s in segs
        ):
            raise BridgeError(err, "invalid_url")
        return f"https://{host}/" + "/".join(quote(s, safe=_SAFE) for s in segs)

    def _collection(self, collection: Any) -> str:
        url = self._norm(collection, err=400)
        url = url if url.endswith("/") else url + "/"
        if urlsplit(url).path == "/":
            raise BridgeError(400, "invalid_collection")
        return url

    def _member(self, coll: str, href: Any, err: int) -> str:
        url = self._norm(href, coll, err)
        rest = url[len(coll) :] if url.startswith(coll) else ""
        if not rest or "/" in rest:
            raise BridgeError(err, "outside_collection")
        return url

    # --- transport --------------------------------------------------------
    def _send(
        self,
        method: str,
        url: str,
        body: bytes | None,
        headers: dict[str, str],
        safe: bool,
        limit: int,
    ) -> tuple[httpx.Response, bytes]:
        attempts = 2 if safe else 1
        for i in range(attempts):
            last = i == attempts - 1
            try:
                req = self._client.build_request(
                    method, url, content=body, headers=headers, timeout=TIMEOUT
                )
                resp = self._client.send(
                    req, auth=self._auth, stream=True, follow_redirects=False
                )
                try:
                    content = _read(resp, limit)
                finally:
                    resp.close()
            except httpx.RequestError as e:
                if not last:
                    continue
                code = 504 if isinstance(e, httpx.TimeoutException) else 502
                raise BridgeError(code, "upstream_unavailable") from None
            if not last and resp.status_code in (502, 503, 504):
                continue
            return resp, content
        raise BridgeError(502, "upstream_unavailable")  # pragma: no cover

    def _request(
        self,
        method: str,
        url: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        *,
        safe: bool = False,
        limit: int = MAX_BODY,
    ) -> tuple[httpx.Response, bytes, str]:
        hdrs = {"User-Agent": "bridge-dav/1", **(headers or {})}
        for _ in range(MAX_REDIRECTS + 1):
            resp, content = self._send(method, url, body, hdrs, safe, limit)
            if resp.status_code not in _REDIRECTS:
                return resp, content, url
            url = self._norm(
                resp.headers.get("Location", ""), url
            )  # validated before any auth'd request
        raise BridgeError(502, "too_many_redirects")

    def _multistatus(
        self,
        method: str,
        url: str,
        body: bytes,
        depth: str,
        search: Resources | None = None,
    ) -> list[tuple[str, dict[str, Any]]]:
        headers = {"Depth": depth, "Content-Type": "application/xml; charset=utf-8"}
        resp, content, final = self._request(method, url, body, headers, safe=True)
        if resp.status_code != 207:
            raise _fail(resp.status_code)
        root = _xml(content)
        if root.tag != D + "multistatus":
            raise BridgeError(502, "invalid_xml")
        out: list[tuple[str, dict[str, Any]]] = []
        for r in root.iterfind(D + "response"):
            if len(out) >= MAX_ITEMS:
                raise BridgeError(502, "too_many_items")
            href = self._norm(r.findtext(D + "href") or "", final)
            if (st := r.findtext(D + "status")) is not None:
                code = _status(st)
                if search is not None and code == 507:
                    if href.rstrip("/") == url.rstrip("/"):
                        search.truncated = True
                        continue  # Collection-level search limit.
                    # iCloud can report the limit on a synthetic child href.
                    # Do not hide unrelated resource or collection failures.
                    if (
                        href.startswith(url.rstrip("/") + "/")
                        and len(r.findall(D + "href")) == 1
                        and len(r.findall(D + "status")) == 1
                        and r.find(D + "propstat") is None
                        and r.find(f"{D}error/{D}number-of-matches-within-limits")
                        is not None
                    ):
                        search.truncated = True
                        continue
                if not 200 <= code < 300:
                    raise BridgeError(502, "partial_response")
            props: dict[str, Any] = {}
            for ps in r.iterfind(D + "propstat"):
                code = _status(ps.findtext(D + "status"))
                if code == 404:
                    continue
                if code != 200:
                    raise BridgeError(502, "partial_response")
                props.update((p.tag, p) for p in ps.iterfind(D + "prop/*"))
            out.append((href, props))
        return out

    def _href_prop(self, ms: list[tuple[str, dict[str, Any]]], tag: str) -> str:
        for href, props in ms:
            if (el := props.get(tag)) is not None and (h := el.findtext(D + "href")):
                return self._norm(h, href)
        raise BridgeError(502, "discovery_failed")

    def _resources(
        self, coll: str, body: bytes, data_tag: str, limit: int | None = None
    ) -> Resources:
        out = Resources()
        for href, props in self._multistatus(
            "REPORT", coll, body, "1", out if limit is not None else None
        ):
            if href.rstrip("/") == coll.rstrip("/"):
                continue
            url = self._member(coll, href, 502)
            if limit is not None and len(out) >= limit:
                out.truncated = True
                break
            data = props.get(data_tag)
            etag = props.get(D + "getetag")
            if data is None or not data.text or etag is None:
                raise BridgeError(502, "partial_response")
            raw = data.text.encode()
            if len(raw) > MAX_RESOURCE:
                raise BridgeError(502, "resource_too_large")
            out.append({"href": url, "data": raw, "etag": _etag_from(etag.text)})
        return out

    # --- public API -------------------------------------------------------
    def discover(self) -> list[dict[str, Any]]:
        ms = self._multistatus(
            "PROPFIND", self.base_url, _propfind("d:current-user-principal"), "0"
        )
        principal = self._href_prop(ms, D + "current-user-principal")
        ms = self._multistatus(
            "PROPFIND", principal, _propfind(self._home_prefixed), "0"
        )
        home = self._href_prop(ms, self._home_prop)
        home = home if home.endswith("/") else home + "/"
        body = _propfind(
            "d:resourcetype",
            "d:displayname",
            "a:calendar-color",
            "d:current-user-privilege-set",
        )
        out: list[dict[str, Any]] = []
        seen: set[str] = set()
        for href, props in self._multistatus("PROPFIND", home, body, "1"):
            rt = props.get(D + "resourcetype")
            if rt is None or rt.find(self._coll_type) is None:
                continue
            href = href if href.endswith("/") else href + "/"
            if href in seen or href == home or not href.startswith(home):
                continue
            seen.add(href)
            color = _text(props.get(A + "calendar-color"))
            out.append(
                {
                    "href": href,
                    "name": _text(props.get(D + "displayname"))
                    or href.rstrip("/").rsplit("/", 1)[-1],
                    "color": color if _COLOR.fullmatch(color) else None,
                    "read_only": _read_only(
                        props.get(D + "current-user-privilege-set")
                    ),
                }
            )
        return out

    def query(self, collection: str, start: datetime, end: datetime) -> list[Resource]:
        if self.kind != "calendar":
            raise BridgeError(400, "wrong_kind")
        coll = self._collection(collection)
        s, e = _utc(start), _utc(end)
        if e <= s:
            raise BridgeError(400, "invalid_range")
        fmt = "%Y%m%dT%H%M%SZ"
        body = (
            f'<?xml version="1.0" encoding="utf-8"?><c:calendar-query xmlns:d="{NS_D}" xmlns:c="{NS_C}">'
            '<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter><c:comp-filter name="VCALENDAR">'
            f'<c:comp-filter name="VEVENT"><c:time-range start="{s:{fmt}}" end="{e:{fmt}}"/>'
            "</c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"
        ).encode()
        return self._resources(coll, body, C + "calendar-data")

    def search(self, collection: str, query: str, limit: int = 50) -> Resources:
        if self.kind != "contacts":
            raise BridgeError(400, "wrong_kind")
        coll = self._collection(collection)
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= CANDIDATE_LIMIT
        ):
            raise BridgeError(400, "invalid_limit")
        if not isinstance(query, str):
            raise BridgeError(400, "invalid_query")
        q = search_text(query)
        if not q:
            return Resources()
        if len(q) > MAX_QUERY or not q.isprintable():
            raise BridgeError(400, "invalid_query")
        # A full substring cannot find a spaced FN. Use one name character
        # as a necessary condition, then verify the complete name locally.
        # Prefer the last character to avoid common family-name prefixes.
        anchor = "@" if "@" in q else q[-1]
        wanted = "".join(f'<r:prop name="{n}"/>' for n in _CARD_PROPS)
        filters = "".join(
            f'<r:prop-filter name="{n}"><r:text-match collation="i;unicode-casemap" match-type="contains">'
            f"{escape(anchor if n in ('FN', 'N') else q)}</r:text-match></r:prop-filter>"
            for n in _SEARCH_PROPS
        )
        body = (
            f'<?xml version="1.0" encoding="utf-8"?><r:addressbook-query xmlns:d="{NS_D}" xmlns:r="{NS_R}">'
            f"<d:prop><d:getetag/><r:address-data>{wanted}</r:address-data></d:prop>"
            f'<r:filter test="anyof">{filters}</r:filter>'
            f"<r:limit><r:nresults>{limit}</r:nresults></r:limit></r:addressbook-query>"
        ).encode()
        return self._resources(coll, body, R + "address-data", limit)

    def get(self, collection: str, href: str) -> Resource:
        url = self._member(self._collection(collection), href, 400)
        headers = {"Accept": self._ctype.split(";")[0]}
        resp, content, _ = self._request(
            "GET", url, headers=headers, safe=True, limit=MAX_RESOURCE
        )
        if resp.status_code != 200:
            raise _fail(resp.status_code)
        return {
            "href": url,
            "data": content,
            "etag": _etag_from(resp.headers.get("ETag")),
        }

    def put(
        self, collection: str, href: str, data: bytes, etag: str | None = None
    ) -> Resource:
        coll = self._collection(collection)
        url = self._member(coll, href, 400)
        if not isinstance(data, bytes) or not data:
            raise BridgeError(400, "invalid_data")
        if len(data) > MAX_RESOURCE:
            raise BridgeError(413, "too_large")
        headers = {"Content-Type": self._ctype}
        if etag is None:
            headers["If-None-Match"] = "*"
        else:
            headers["If-Match"] = _strong(etag)
        resp, _, _ = self._request("PUT", url, data, headers)
        if resp.status_code not in (200, 201, 204):
            raise _fail(resp.status_code)
        new = (resp.headers.get("ETag") or "").strip()
        if _ETAG.fullmatch(new) and len(new) <= MAX_TEXT:
            return {"href": url, "data": data, "etag": new}
        # Don't hand out a concurrent writer's ETag as our own.
        current = self.get(coll, url)

        def unfolded(value):
            return (
                re.sub(rb"\r?\n[ \t]", b"", value).replace(b"\r\n", b"\n").rstrip(b"\n")
            )

        if unfolded(current["data"]) != unfolded(data):
            raise BridgeError(502, "write_requires_reconciliation")
        _strong(current["etag"])
        return current
