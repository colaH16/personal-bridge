"""Lossless vCard 3.0/4.0 contact editing.

Unmodified properties are re-emitted byte-for-byte. That includes folding, grouping,
parameters, PHOTO and unknown X- props. Only the properties touched by an edit are
re-serialized, as CRLF lines folded at 75 octets without splitting UTF-8 sequences.
"""

from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field
from datetime import date

from bridge.errors import BridgeError

CANDIDATE_LIMIT = 500


def search_text(value: str) -> str:
    # Remove formatting spaces without changing how the stored contact is displayed.
    value = value.replace("\u200b", "").replace("\ufeff", "")
    return unicodedata.normalize("NFC", " ".join(value.split()))


def matches(card: dict, query: str) -> bool:
    term = search_text(query).casefold()
    compact = term.replace(" ", "")
    names = (
        card["name"],
        card["family_name"] + card["given_name"],
        card["given_name"] + card["family_name"],
    )
    if any(compact in search_text(n).replace(" ", "").casefold() for n in names):
        return True
    others = [
        card["organization"],
        *(v["number"] for v in card["phones"]),
        *(v["address"] for v in card["emails"]),
    ]
    return any(term in search_text(v).casefold() for v in others)


MAX_BYTES = 1 << 20
MAX_PROPS = 5000
MAX_TEXT = 1024
MAX_NOTES = 16384
MAX_ITEMS = 50
MAX_LABEL = 64
FIELDS = frozenset(
    {
        "uid",
        "name",
        "given_name",
        "family_name",
        "phones",
        "emails",
        "organization",
        "title",
        "notes",
        "birthday",
    }
)
TEXT_PROPS = {"name": "FN", "organization": "ORG", "title": "TITLE", "notes": "NOTE"}
PHONE_TYPES = frozenset({"home", "work", "cell", "fax", "pager", "video"})
EMAIL_TYPES = frozenset({"home", "work"})
IGNORED_TYPES = frozenset({"pref", "voice", "internet", "x400"})
BOM = b"\xef\xbb\xbf"

_NAME = re.compile(r"(?:([A-Za-z0-9-]+)\.)?([A-Za-z0-9-]+)")
_APPLE = re.compile(r"_\$!<(.+)>!\$_")
_UNESC = re.compile(r"\\(.)", re.S)
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_PHONE = re.compile(r"[0-9A-Za-z+*#()./ -]{1,64}")
_EMAIL = re.compile(r"[^\s@\\,;:\"<>]{1,64}@[^\s@\\,;:\"<>]{1,190}")
_UID = re.compile(r"[A-Za-z0-9._:@-]{1,255}")
_BDAY = re.compile(r"(\d{4})-?(\d{2})-?(\d{2})(?:T.*)?")
_ISO = re.compile(r"\d{4}-\d{2}-\d{2}")


def _escape(s: str) -> str:
    return (
        s.replace("\\", "\\\\")
        .replace("\n", "\\n")
        .replace(",", "\\,")
        .replace(";", "\\;")
    )


def _unescape(s: str) -> str:
    return _UNESC.sub(lambda m: "\n" if m[1] in "nN" else m[1], s)


def _split_quoted(s: str, sep: str) -> list[str]:
    out, cur, quoted = [], [], False
    for ch in s:
        if ch == '"':
            quoted = not quoted
        if ch == sep and not quoted:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    out.append("".join(cur))
    return out


def _find_colon(s: str) -> int:
    quoted = False
    for i, ch in enumerate(s):
        if ch == '"':
            quoted = not quoted
        elif ch == ":" and not quoted:
            return i
    return -1


def _comps(value: str) -> list[str]:
    """Split a structured value on unescaped ';', keeping escapes intact."""
    out, cur, i = [], [], 0
    while i < len(value):
        ch = value[i]
        if ch == "\\" and i + 1 < len(value):
            cur.append(value[i : i + 2])
            i += 2
            continue
        if ch == ";":
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    out.append("".join(cur))
    return out


def _fold(line: str) -> bytes:
    data, chunks, limit = line.encode("utf-8"), [], 75
    while len(data) > limit:
        cut = limit
        while data[cut] & 0xC0 == 0x80:
            cut -= 1
        chunks.append(data[:cut])
        data, limit = data[cut:], 74
    chunks.append(data)
    return b"\r\n ".join(chunks) + b"\r\n"


@dataclass
class _Prop:
    raw: bytes | None
    group: str | None = None
    name: str = ""
    head: str = ""
    value: str = ""
    params: dict[str, list[str]] = field(default_factory=dict)

    def set(self, value: str, head: str | None = None) -> None:
        head = self.head if head is None else head
        if self.raw is None or (value, head) != (self.value, self.head):
            self.value, self.head, self.raw = value, head, None

    def to_bytes(self) -> bytes:
        return self.raw if self.raw is not None else _fold(f"{self.head}:{self.value}")


def _decode(chunk: list[bytes]) -> _Prop:
    raw = b"".join(chunk)
    # Unfold at byte level so UTF-8 sequences split across folds decode correctly.
    logical = b"".join(
        ln.rstrip(b"\r\n")[1 if i else 0 :] for i, ln in enumerate(chunk)
    )
    if not logical.strip():
        return _Prop(raw)
    try:
        text = logical.decode("utf-8")
    except UnicodeDecodeError:
        raise BridgeError(400, "invalid_encoding") from None
    colon = _find_colon(text)
    if colon < 0:
        raise BridgeError(400, "invalid_vcard")
    parts = _split_quoted(text[:colon], ";")
    m = _NAME.fullmatch(parts[0])
    if not m:
        raise BridgeError(400, "invalid_vcard")
    params: dict[str, list[str]] = {}
    for p in parts[1:]:
        key, eq, val = p.partition("=")
        if not eq:  # vCard 3.0 bare type, e.g. TEL;HOME
            key, val = "TYPE", key
        params.setdefault(key.upper(), []).extend(
            x.strip('"')
            for v in _split_quoted(val, ",")
            for x in v.strip('"').split(",")
        )
    return _Prop(raw, m[1], m[2].upper(), text[:colon], text[colon + 1 :], params)


class _Card:
    def __init__(self, data: bytes) -> None:
        if not isinstance(data, (bytes, bytearray)):
            raise BridgeError(400, "invalid_vcard")
        if len(data) > MAX_BYTES:
            raise BridgeError(413, "too_large")
        data = bytes(data)
        self.bom = data.startswith(BOM)
        chunks: list[list[bytes]] = []
        for ln in data[3 if self.bom else 0 :].splitlines(keepends=True):
            if ln[:1] in (b" ", b"\t") and chunks and chunks[-1][0].strip():
                chunks[-1].append(ln)
            else:
                chunks.append([ln])
                if len(chunks) > MAX_PROPS:
                    raise BridgeError(413, "too_large")
        self.props = [_decode(c) for c in chunks]
        named = [p for p in self.props if p.name]
        if (
            not named
            or named[0].name != "BEGIN"
            or named[-1].name != "END"
            or named[0].value.strip().upper() != "VCARD"
            or named[-1].value.strip().upper() != "VCARD"
            or sum(p.name in ("BEGIN", "END") for p in named) != 2
        ):
            raise BridgeError(400, "invalid_vcard")
        versions = [p.value.strip() for p in named if p.name == "VERSION"]
        if len(versions) != 1 or versions[0] not in ("3.0", "4.0"):
            raise BridgeError(400, "unsupported_version")
        self.v4 = versions[0] == "4.0"

    def all(self, name: str) -> list[_Prop]:
        return [p for p in self.props if p.name == name]

    def first(self, name: str) -> _Prop | None:
        return next((p for p in self.props if p.name == name), None)

    def text(self, name: str) -> str:
        p = self.first(name)
        return _unescape(p.value) if p else ""

    def end(self) -> int:
        return max(i for i, p in enumerate(self.props) if p.name == "END")

    def add(self, name: str, value: str = "") -> _Prop:
        prop = _Prop(None, None, name, name, value)
        self.props.insert(self.end(), prop)
        return prop

    def remove(self, name: str) -> None:
        self.props = [p for p in self.props if p.name != name]

    def to_bytes(self) -> bytes:
        return (BOM if self.bom else b"") + b"".join(p.to_bytes() for p in self.props)

    def label(self, prop: _Prop) -> str:
        if prop.group:
            for q in self.props:
                if (
                    q.name == "X-ABLABEL"
                    and q.group
                    and q.group.lower() == prop.group.lower()
                ):
                    text = _unescape(q.value)
                    m = _APPLE.fullmatch(text)
                    return (m[1].lower() if m else text) or "other"
        types = [
            t.lower()
            for t in prop.params.get("TYPE", [])
            if t.lower() not in IGNORED_TYPES
        ]
        return types[0] if types else "other"

    @staticmethod
    def check_safe(prop: _Prop, allow_value: bool = False) -> None:
        value_type = prop.params.get("VALUE", ["text"])[0].lower()
        if (
            "ENCODING" in prop.params
            or "CHARSET" in prop.params
            or (not allow_value and value_type != "text")
        ):
            raise BridgeError(422, "unsafe_edit")

    def set_text(self, name: str, value: str, structured: bool = False) -> None:
        prop = self.first(name)
        if prop:
            self.check_safe(prop)
        if not value:
            if prop and structured and any(_comps(prop.value)[1:]):
                prop.set(";".join([""] + _comps(prop.value)[1:]))
            else:
                self.remove(name)
            return
        prop = prop or self.add(name)
        if structured and prop.value:
            comps = _comps(prop.value)
            prop.set(";".join([_escape(value)] + comps[1:]))
        else:
            prop.set(_escape(value))

    def set_name(self, given: str | None, family: str | None) -> None:
        prop = self.first("N") or self.add("N", ";;;;")
        self.check_safe(prop)
        comps = _comps(prop.value)
        comps += [""] * (5 - len(comps))
        if family is not None:
            comps[0] = _escape(family)
        if given is not None:
            comps[1] = _escape(given)
        prop.set(";".join(comps))

    def set_birthday(self, value: str) -> None:
        prop = self.first("BDAY")
        if prop:
            self.check_safe(prop, allow_value=True)
        if not value:
            self.remove("BDAY")
            return
        prop = prop or self.add("BDAY")
        head = (f"{prop.group}." if prop.group else "") + "BDAY"
        prop.set(value.replace("-", "") if self.v4 else value, head)

    def replace_list(self, name: str, items: list[tuple[str, str]]) -> None:
        old = self.all(name)
        idx = self.props.index(old[0]) if old else self.end()
        gone = {p.group.lower() for p in old if p.group}
        keep = [p for p in self.props if p.name != name]
        alive = {p.group.lower() for p in keep if p.group and p.name != "X-ABLABEL"}
        orphans = gone - alive
        keep = [
            p
            for p in keep
            if not (p.name == "X-ABLABEL" and p.group and p.group.lower() in orphans)
        ]
        kept_ids = {id(p) for p in keep}
        pos = sum(id(p) in kept_ids for p in self.props[:idx])
        used = {p.group.lower() for p in keep if p.group}
        std = PHONE_TYPES if name == "TEL" else EMAIL_TYPES
        new: list[_Prop] = []
        for label, value in items:
            key = label.lower()
            key = "cell" if name == "TEL" and key == "mobile" else key
            types = ["internet"] if name == "EMAIL" and not self.v4 else []
            group = None
            if key in std:
                types.append(key)
            elif key != "other":
                n = 1
                while f"item{n}" in used:
                    n += 1
                group = f"item{n}"
                used.add(group)
            tstr = ",".join(t if self.v4 else t.upper() for t in types)
            head = (
                (f"{group}." if group else "")
                + name
                + (f";TYPE={tstr}" if tstr else "")
            )
            new.append(_Prop(None, group, name, head, _escape(value)))
            if group:
                new.append(
                    _Prop(
                        None, group, "X-ABLABEL", f"{group}.X-ABLabel", _escape(label)
                    )
                )
        self.props = keep[:pos] + new + keep[pos:]


def _clean_text(value: object, multiline: bool = False, limit: int = MAX_TEXT) -> str:
    if value is None:
        return ""
    if not isinstance(value, str):
        raise BridgeError(400, "invalid_field")
    if multiline:
        value = value.replace("\r\n", "\n")
    allowed = "\n" if multiline else ""
    if len(value) > limit or any(ch not in allowed for ch in _CTRL.findall(value)):
        raise BridgeError(400, "invalid_field")
    return value.strip()


def _clean_list(kind: str, value: object) -> list[tuple[str, str]]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_ITEMS:
        raise BridgeError(400, "invalid_field")
    key, rx = ("number", _PHONE) if kind == "phones" else ("address", _EMAIL)
    out = []
    for item in value:
        if not isinstance(item, dict) or set(item) - {"label", key}:
            raise BridgeError(400, "invalid_field")
        val = item.get(key)
        val = val.strip() if isinstance(val, str) else ""
        if not rx.fullmatch(val) or (
            kind == "phones" and not any(c.isdigit() for c in val)
        ):
            raise BridgeError(400, "invalid_field")
        out.append((_clean_text(item.get("label"), limit=MAX_LABEL) or "other", val))
    return out


def _clean(fields: object) -> dict:
    if not isinstance(fields, dict):
        raise BridgeError(400, "invalid_fields")
    if set(fields) - FIELDS:
        raise BridgeError(400, "unknown_field")
    out: dict = {}
    for key, value in fields.items():
        if key in ("phones", "emails"):
            out[key] = _clean_list(key, value)
        elif key == "birthday":
            bday = _clean_text(value)
            if bday:
                try:
                    if not _ISO.fullmatch(bday):
                        raise ValueError
                    date.fromisoformat(bday)
                except ValueError:
                    raise BridgeError(400, "invalid_field") from None
            out[key] = bday
        else:
            notes = key == "notes"
            out[key] = _clean_text(
                value, multiline=notes, limit=MAX_NOTES if notes else MAX_TEXT
            )
    return out


def _apply(card: _Card, f: dict) -> None:
    if "uid" in f and f["uid"] != card.text("UID"):
        raise BridgeError(422, "uid_immutable")
    for key, prop in TEXT_PROPS.items():
        if key in f:
            card.set_text(prop, f[key], structured=key == "organization")
    if "given_name" in f or "family_name" in f:
        card.set_name(f.get("given_name"), f.get("family_name"))
    if "birthday" in f:
        card.set_birthday(f["birthday"])
    if "phones" in f:
        card.replace_list("TEL", f["phones"])
    if "emails" in f:
        card.replace_list("EMAIL", f["emails"])
    if not card.text("FN").strip():  # FN is mandatory: derive it from N or refuse
        n = card.first("N")
        comps = [_unescape(c) for c in _comps(n.value)] + ["", ""] if n else ["", ""]
        derived = " ".join(c.strip() for c in (comps[1], comps[0]) if c.strip())
        if not derived:
            raise BridgeError(422, "name_required")
        card.set_text("FN", derived)


def create_contact(fields: dict, uid: str) -> bytes:
    if not isinstance(uid, str) or not _UID.fullmatch(uid):
        raise BridgeError(400, "invalid_uid")
    base = (
        "BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//bridge//contacts//EN\r\n"
        f"UID:{uid}\r\nEND:VCARD\r\n"
    ).encode()
    card = _Card(base)
    _apply(card, _clean(fields))
    if card.first("N") is None:  # N is required in vCard 3.0
        card.set_name("", "")
    return card.to_bytes()


def update_contact(data: bytes, fields: dict) -> bytes:
    card = _Card(data)
    _apply(card, _clean(fields))
    return card.to_bytes()


def read_contact(data: bytes) -> dict:
    card = _Card(data)
    n = card.first("N")
    comps = [_unescape(c) for c in _comps(n.value)] if n else []
    comps += [""] * (2 - len(comps))
    org = card.first("ORG")
    birthday = None
    bday = card.first("BDAY")
    if bday and (m := _BDAY.fullmatch(bday.value.strip())):
        try:
            birthday = date(int(m[1]), int(m[2]), int(m[3])).isoformat()
        except ValueError:
            birthday = None
    return {
        "uid": card.text("UID"),
        "name": card.text("FN"),
        "given_name": comps[1],
        "family_name": comps[0],
        "phones": [
            {
                "label": card.label(p),
                "number": re.sub(r"(?i)^tel:", "", _unescape(p.value)),
            }
            for p in card.all("TEL")
        ],
        "emails": [
            {
                "label": card.label(p),
                "address": re.sub(r"(?i)^mailto:", "", _unescape(p.value)),
            }
            for p in card.all("EMAIL")
        ],
        "organization": _unescape(_comps(org.value)[0]) if org else "",
        "title": card.text("TITLE"),
        "notes": card.text("NOTE"),
        "birthday": birthday,
    }
