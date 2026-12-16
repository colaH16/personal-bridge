"""Keep RFC 5322 origination and IMAP server timestamps distinct."""

import re
from datetime import UTC
from email.utils import parsedate_to_datetime
from zoneinfo import ZoneInfo

_SEOUL = ZoneInfo("Asia/Seoul")
_DATE = re.compile(
    r"(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), )?"
    r"[0-9]{1,2} [A-Za-z]{3} [0-9]{2,4} [0-9]{2}:[0-9]{2}(?::[0-9]{2})? "
    r"(?P<zone>[+-](?:[01][0-9]|2[0-3])[0-5][0-9]|UT|GMT|[ECMP][SD]T)",
    re.ASCII | re.I,
)
_INTERNAL = re.compile(
    rb'\bINTERNALDATE "([ 0-9][0-9])-([A-Za-z]{3})-([0-9]{4} [0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4})"',
    re.I,
)


def _strip_comments(s):
    """Drop nested comments, including offset-like text and quoted pairs."""
    out, depth, esc = [], 0, False
    for ch in s:
        if esc:
            esc = False
        elif depth and ch == "\\":
            esc = True
        elif ch == "(":
            depth += 1
            if depth > 8:
                return None
            out.append(" ")
        elif ch == ")":
            if not depth:
                return None
            depth -= 1
        elif not depth:
            out.append(ch)
    return None if depth or esc else "".join(out)


def _parse(raw):
    if len(raw) > 998:
        return None
    text = " ".join((_strip_comments(raw) or "").split())
    if text[3:4] == "," and text[4:5] != " ":
        text = text[:4] + " " + text[4:]
    match = _DATE.fullmatch(text)
    if not match:
        return None
    try:
        value = parsedate_to_datetime(text)
    except (TypeError, ValueError, OverflowError):
        return None
    # Only a literal -0000 in the original header denotes UTC with unknown
    # source offset. HeaderRegistry can synthesize it for missing zones.
    if match["zone"] == "-0000":
        return value.replace(tzinfo=UTC), False
    return (value, True) if value.tzinfo is not None else None


def date_fields(msg, meta: bytes) -> dict:
    internal = None
    if match := _INTERNAL.search(meta):
        stamp = _parse(b" ".join(match.groups()).decode("ascii"))
        if stamp:
            internal = stamp[0].isoformat()
            if not stamp[1]:
                internal = internal[:-6] + "-00:00"
    values = [value for k, value in msg.raw_items() if k.lower() == "date"]
    stamp = _parse(values[0]) if len(values) == 1 else None
    utc = seoul = None
    known = False
    if stamp:
        value, known = stamp
        try:
            utc = value.astimezone(UTC).isoformat().replace("+00:00", "Z")
            seoul = value.astimezone(_SEOUL).isoformat()
        except (OverflowError, ValueError):
            utc = seoul = None
            known = False
    return {
        "date_utc": utc,
        "date_seoul": seoul,
        "timezone_known": known,
        "internal_date": internal,
    }
