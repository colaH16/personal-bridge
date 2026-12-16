"""Bounded iCalendar expansion and RFC 5545 edits (sync, no I/O, no attendee writes).

Semantics:
- Floating times, and all-day dates used for overlap checks, are interpreted in Asia/Seoul.
- All-day DTEND dates are exclusive.
- RECURRENCE-ID;RANGE=THISANDFUTURE overrides are expanded here, not by the library.
  Each one applies its wall-clock shift, duration and text to every later instance,
  until the next such override. Explicit single overrides always win.
"""

import copy
import math
import re
from datetime import date, datetime, time, timedelta, timezone
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import recurring_ical_events
from dateutil.rrule import rrulestr
from icalendar import Alarm, Calendar, Event, vRecur

from bridge.errors import BridgeError

SEOUL = ZoneInfo("Asia/Seoul")
MAX_BYTES = 1_000_000
MAX_COMPONENTS = 2_000
MAX_RESULTS = 5_000
MAX_SPAN = timedelta(days=400)
MAX_RULE_ITER = 100_000
MAX_REMINDERS = 10
FREQ_SECS = {
    "SECONDLY": 1,
    "MINUTELY": 60,
    "HOURLY": 3_600,
    "DAILY": 86_400,
    "WEEKLY": 604_800,
    "MONTHLY": 2_419_200,
    "YEARLY": 31_536_000,
}
EXPANDERS = (
    "BYSECOND",
    "BYMINUTE",
    "BYHOUR",
    "BYDAY",
    "BYMONTHDAY",
    "BYYEARDAY",
    "BYWEEKNO",
    "BYMONTH",
)
FIELDS = frozenset(
    {
        "title",
        "start",
        "end",
        "timezone",
        "all_day",
        "location",
        "notes",
        "recurrence",
        "reminders",
        "scope",
        "occurrence_start",
    }
)
TEXT = {
    "title": ("SUMMARY", 500),
    "location": ("LOCATION", 1_000),
    "notes": ("DESCRIPTION", 20_000),
}
TIME_FIELDS = {"start", "end", "timezone", "all_day"}
UID_RE = re.compile(r"[A-Za-z0-9@._:+=-]{1,255}")


# ---------- parsing / value helpers ----------


def _parse(data: bytes) -> Calendar:
    if not isinstance(data, (bytes, bytearray)):
        raise BridgeError(400, "invalid_data")
    if len(data) > MAX_BYTES:
        raise BridgeError(413, "calendar_too_large")
    try:
        cal = Calendar.from_ical(bytes(data))
    except Exception:
        raise BridgeError(422, "invalid_calendar") from None
    if cal.name != "VCALENDAR" or len(cal.walk()) > MAX_COMPONENTS:
        raise BridgeError(422, "invalid_calendar")
    for e in _events(cal):
        props = ("DTSTART", "DTEND", "DURATION", "RECURRENCE-ID")
        if e.get("DTSTART") is None or any(
            e.get(p) is not None and not hasattr(e.get(p), "dt") for p in props
        ):
            raise BridgeError(422, "invalid_calendar")
    return cal


def _events(cal: Calendar) -> list:
    return [c for c in cal.subcomponents if c.name == "VEVENT"]


def _dt(comp, name: str):
    p = comp.get(name)
    return None if p is None else p.dt


def _is_aware(x) -> bool:
    return isinstance(x, datetime) and x.utcoffset() is not None


def _aware(v) -> datetime:
    if isinstance(v, datetime):
        return v if v.tzinfo else v.replace(tzinfo=SEOUL)
    return datetime.combine(v, time(), SEOUL)


def _key(v) -> str:
    if isinstance(v, datetime):
        return _aware(v).astimezone(timezone.utc).isoformat()
    return v.isoformat()


def _iso(v) -> str:
    return _aware(v).isoformat() if isinstance(v, datetime) else v.isoformat()


def _seoul(v) -> str:
    return (
        _aware(v).astimezone(SEOUL).isoformat()
        if isinstance(v, datetime)
        else v.isoformat()
    )


def _tzname(v) -> str | None:
    if not isinstance(v, datetime):
        return None
    if v.tzinfo is None:
        return "Asia/Seoul"
    return (
        getattr(v.tzinfo, "key", None) or getattr(v.tzinfo, "zone", None) or v.tzname()
    )


def _end(comp, start):
    if (e := _dt(comp, "DTEND")) is not None:
        return e
    if (d := _dt(comp, "DURATION")) is not None:
        return start + d
    return start if isinstance(start, datetime) else start + timedelta(days=1)


def _text(comp, name: str) -> str | None:
    v = comp.get(name)
    return None if v is None else str(v)


def _rules(comp) -> list:
    r = None if comp is None else comp.get("RRULE")
    return [] if r is None else (r if isinstance(r, list) else [r])


def _recurring(comp) -> bool:
    return bool(_rules(comp)) or comp.get("RDATE") is not None


def _is_tf(e) -> bool:
    r = e.get("RECURRENCE-ID")
    return r is not None and str(r.params.get("RANGE", "")).upper() == "THISANDFUTURE"


def _wall(v, ref):
    """Express v as wall time (or a date) in the frame of master DTSTART ref."""
    if not isinstance(ref, datetime):
        return v.date() if isinstance(v, datetime) else v
    if not isinstance(v, datetime):
        v = datetime.combine(v, time())
    if ref.tzinfo is None:
        return v.astimezone(SEOUL).replace(tzinfo=None) if v.tzinfo else v
    return _aware(v).astimezone(ref.tzinfo).replace(tzinfo=None)


def _unwall(w, ref):
    return (
        w.replace(tzinfo=ref.tzinfo) if isinstance(ref, datetime) and ref.tzinfo else w
    )


def _shift(ms, tf, orig):
    """Start and duration of original instance `orig` under THISANDFUTURE override `tf`."""
    os_, rid = _dt(tf, "DTSTART"), _dt(tf, "RECURRENCE-ID")
    if isinstance(os_, datetime) != isinstance(ms, datetime):
        raise BridgeError(422, "unsupported_recurrence")
    s = _unwall(_wall(orig, ms) + (_wall(os_, ms) - _wall(rid, ms)), ms)
    return s, _aware(_end(tf, os_)) - _aware(os_)


def _guard(rule, dtstart, bound: datetime) -> None:
    """Conservatively estimate rule iterations up to bound and reject dense rules."""
    try:
        freq = str(rule["FREQ"][0]).upper()
        interval = int(rule.get("INTERVAL", [1])[0])
        factor = math.prod(len(rule.get(k, [1])) for k in EXPANDERS)
        count = int(rule["COUNT"][0]) if "COUNT" in rule else None
    except (KeyError, IndexError, TypeError, ValueError):
        raise BridgeError(422, "invalid_recurrence") from None
    if freq not in FREQ_SECS or interval < 1 or (count is not None and count < 1):
        raise BridgeError(422, "invalid_recurrence")
    span = max((bound - _aware(dtstart)).total_seconds(), 0)
    est = (span / (FREQ_SECS[freq] * interval) + 1) * factor
    if count is not None and not any(k.startswith("BY") for k in rule):
        est = min(est, count)
    if est > MAX_RULE_ITER:
        raise BridgeError(422, "recurrence_too_dense")


def _occurrences(cal: Calendar, a: datetime, b: datetime) -> list:
    try:
        return recurring_ical_events.of(cal).between(a, b)
    except Exception:
        raise BridgeError(422, "invalid_calendar") from None


# ---------- read ----------


def expand(data: bytes, start: datetime, end: datetime) -> list[dict[str, Any]]:
    if not (_is_aware(start) and _is_aware(end)) or not start < end <= start + MAX_SPAN:
        raise BridgeError(400, "invalid_range")
    cal = _parse(data)
    evs = _events(cal)
    masters: dict[str, Any] = {}
    for e in evs:
        if e.get("RECURRENCE-ID") is None:
            masters.setdefault(str(e.get("UID", "")), e)
    singles: set[tuple[str, str]] = set()
    tfs: dict[str, list] = {}
    for e in evs:
        uid = str(e.get("UID", ""))
        if (rid := _dt(e, "RECURRENCE-ID")) is None:
            continue
        if _is_tf(e) and uid in masters:
            tfs.setdefault(uid, []).append(e)
        else:
            singles.add((uid, _key(rid)))
    stripped = {id(e) for rows in tfs.values() for e in rows}
    cal.subcomponents = [c for c in cal.subcomponents if id(c) not in stripped]

    pad = timedelta(days=1)
    for uid, rows in tfs.items():
        ms = _dt(masters[uid], "DTSTART")
        for tf in rows:
            rid = _dt(tf, "RECURRENCE-ID")
            s, dur = _shift(ms, tf, rid)
            pad = max(pad, timedelta(days=1) + abs(_aware(s) - _aware(rid)) + abs(dur))
        rows.sort(key=lambda t: _aware(_dt(t, "RECURRENCE-ID")))
    qs, qe = start.astimezone(SEOUL) - pad, end.astimezone(SEOUL) + pad
    for m in masters.values():
        for rule in _rules(m):
            _guard(rule, _dt(m, "DTSTART"), qe)

    found = []
    for oc in _occurrences(cal, qs, qe):
        uid = str(oc.get("UID", ""))
        m = masters.get(uid)
        s = _dt(oc, "DTSTART")
        e = _end(oc, s)
        rid = _dt(oc, "RECURRENCE-ID")
        orig = (
            (rid or s)
            if m is None or _recurring(m) or (uid, _key(rid or s)) in singles
            else None
        )
        src = oc
        if orig is not None and uid in tfs and (uid, _key(orig)) not in singles:
            hits = [
                t for t in tfs[uid] if _aware(_dt(t, "RECURRENCE-ID")) <= _aware(orig)
            ]
            if hits:
                src = hits[-1]
                s, dur = _shift(_dt(m, "DTSTART"), src, orig)
                e = s + dur
        sa, ea = _aware(s), _aware(e)
        if not (sa < end and (ea > start or (sa == ea and sa >= start))):
            continue
        rules = _rules(m)
        found.append(
            (
                sa,
                uid,
                {
                    "uid": uid,
                    "title": str(src.get("SUMMARY", "")),
                    "location": _text(src, "LOCATION"),
                    "description": _text(src, "DESCRIPTION"),
                    "start": _iso(s),
                    "end": _iso(e),
                    "all_day": not isinstance(s, datetime),
                    "recurring": orig is not None,
                    "status": _text(src, "STATUS"),
                    "timezone": _tzname(s),
                    "start_seoul": _seoul(s),
                    "end_seoul": _seoul(e),
                    "recurrence": rules[0].to_ical().decode() if rules else None,
                    "occurrence_start": _iso(orig) if orig is not None else None,
                },
            )
        )
        if len(found) > MAX_RESULTS:
            raise BridgeError(422, "too_many_occurrences")
    found.sort(key=lambda t: (t[0], t[1]))
    return [t[2] for t in found]


def event_info(data: bytes) -> dict[str, Any]:
    evs = _events(_parse(data))
    if not evs:
        raise BridgeError(422, "no_event")
    m = next((e for e in evs if e.get("RECURRENCE-ID") is None), evs[0])
    return {
        "recurring": _recurring(m) or m.get("RECURRENCE-ID") is not None,
        "attendees": any(e.get("ATTENDEE") is not None for e in evs),
        "title": str(m.get("SUMMARY", "")),
    }


# ---------- field application ----------


def _check_fields(fields, allowed) -> None:
    if not isinstance(fields, dict) or not fields.keys() <= allowed:
        raise BridgeError(400, "invalid_fields")


def _zone(name) -> ZoneInfo:
    if not isinstance(name, str) or not 0 < len(name) <= 64:
        raise BridgeError(400, "invalid_timezone")
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError):
        raise BridgeError(400, "invalid_timezone") from None


def _when(v, all_day, tz, code: str):
    if not isinstance(v, str) or not 8 <= len(v) <= 40:
        raise BridgeError(400, code)
    try:
        d = date.fromisoformat(v) if len(v) == 10 else datetime.fromisoformat(v)
    except ValueError:
        raise BridgeError(400, code) from None
    timed = isinstance(d, datetime)
    if all_day is not None and all_day == timed:
        raise BridgeError(400, code)
    if timed:
        if (
            d.tzinfo is None
            and d.replace(tzinfo=tz, fold=0).utcoffset()
            != d.replace(tzinfo=tz, fold=1).utcoffset()
        ):
            raise BridgeError(400, "ambiguous_or_nonexistent_time")
        d = (d.astimezone(tz) if d.tzinfo else d.replace(tzinfo=tz)).replace(
            microsecond=0
        )
    return d


def _apply_times(c, f, lock: bool) -> bool:
    if not TIME_FIELDS & f.keys():
        return False
    cs = _dt(c, "DTSTART")
    ce = _end(c, cs)
    cur_all = not isinstance(cs, datetime)
    want = f.get("all_day")
    if want is not None and not isinstance(want, bool):
        raise BridgeError(400, "invalid_all_day")
    floating = not cur_all and cs.tzinfo is None and f.get("timezone") is None
    if f.get("timezone") is not None:
        tz = _zone(f["timezone"])
    else:
        tz = (cs.tzinfo if not cur_all else None) or SEOUL
    if "start" in f:
        s = _when(f["start"], want, tz, "invalid_start")
    elif want is not None and want != cur_all:
        raise BridgeError(400, "start_required")
    else:
        s = cs if cur_all else _aware(cs).astimezone(tz)
    new_all = not isinstance(s, datetime)
    if lock and new_all != cur_all:
        raise BridgeError(422, "unsupported_change")
    if "end" in f:
        e = _when(f["end"], new_all, tz, "invalid_end")
    elif new_all == cur_all:
        e = s + (_aware(ce) - _aware(cs))
    else:
        e = s + (timedelta(days=1) if new_all else timedelta(hours=1))
    if _aware(e) < _aware(s) or (new_all and e <= s):
        raise BridgeError(400, "invalid_end")
    if floating and not new_all:
        s, e = (x.astimezone(SEOUL).replace(tzinfo=None) for x in (s, e))
    for p in ("DTSTART", "DTEND", "DURATION"):
        c.pop(p, None)
    c.add("DTSTART", s)
    c.add("DTEND", e)
    return new_all != cur_all


def _parse_rrule(v: str, start) -> vRecur:
    v = v.strip()
    if v[:6].upper() == "RRULE:":
        v = v[6:]
    try:
        rec = vRecur.from_ical(v)
        freq = str(rec["FREQ"][0]).upper()
    except Exception:
        raise BridgeError(400, "invalid_recurrence") from None
    if freq not in FREQ_SECS or ("COUNT" in rec and "UNTIL" in rec):
        raise BridgeError(400, "invalid_recurrence")
    if "UNTIL" in rec:  # RFC 5545: UNTIL must match DTSTART's value type (UTC if zoned)
        u = rec["UNTIL"][0]
        if not isinstance(start, datetime):
            u = _aware(u).astimezone(SEOUL).date() if isinstance(u, datetime) else u
        else:
            if not isinstance(u, datetime):
                u = datetime.combine(u, time(23, 59, 59))
            if u.tzinfo is None:
                u = u.replace(tzinfo=start.tzinfo or SEOUL)
            if start.tzinfo:
                u = u.astimezone(timezone.utc)
            else:
                u = u.astimezone(SEOUL).replace(tzinfo=None)
        rec["UNTIL"] = [u]
    if isinstance(start, datetime):
        dtstart = start
    else:
        dtstart = datetime.combine(start, time())
    try:
        rrulestr(rec.to_ical().decode(), dtstart=dtstart)
    except Exception:
        raise BridgeError(400, "invalid_recurrence") from None
    _guard(rec, start, _aware(start) + timedelta(days=366))
    return rec


def _apply_rrule(c, v) -> None:
    v = "" if v is None else v
    if not isinstance(v, str) or len(v) > 500:
        raise BridgeError(400, "invalid_recurrence")
    rec = _parse_rrule(v, _dt(c, "DTSTART")) if v.strip() else None
    old = _rules(c)
    if rec is not None and len(old) == 1 and old[0].to_ical() == rec.to_ical():
        return
    for p in ("RRULE", "RDATE", "EXDATE", "EXRULE"):
        c.pop(p, None)
    if rec is not None:
        c.add("RRULE", rec)


def _apply_reminders(c, r) -> None:
    if (
        not isinstance(r, list)
        or len(r) > MAX_REMINDERS
        or any(type(m) is not int or not 0 <= m <= 40_320 for m in r)
    ):
        raise BridgeError(400, "invalid_reminders")
    c.subcomponents = [s for s in c.subcomponents if s.name != "VALARM"]
    for m in sorted(set(r)):
        a = Alarm()
        a.add("ACTION", "DISPLAY")
        a.add("DESCRIPTION", "Reminder")
        a.add("TRIGGER", timedelta(minutes=-m))
        c.add_component(a)


def _apply(c, f: dict, lock: bool = False) -> None:
    for key, (prop, limit) in TEXT.items():
        if key not in f:
            continue
        v = "" if f[key] is None else f[key]
        if (
            not isinstance(v, str)
            or len(v) > limit
            or (key == "title" and not v.strip())
        ):
            raise BridgeError(400, f"invalid_{key}")
        c.pop(prop, None)
        if v:
            c.add(prop, v)
    toggled = _apply_times(c, f, lock)
    rec = f.get("recurrence")
    if toggled and "recurrence" not in f and (rules := _rules(c)):
        if len(rules) > 1:
            raise BridgeError(422, "unsupported_recurrence")
        rec = rules[0].to_ical().decode()  # re-normalise UNTIL to the new value type
    if "recurrence" in f or rec is not None:
        _apply_rrule(c, rec)
    if "reminders" in f:
        _apply_reminders(c, f["reminders"])


def _touch(c, bump: bool = True) -> None:
    now = datetime.now(timezone.utc).replace(microsecond=0)
    for p in ("DTSTAMP", "LAST-MODIFIED"):
        c.pop(p, None)
        c.add(p, now)
    try:
        seq = int(c.get("SEQUENCE", 0)) + bump
    except (TypeError, ValueError):
        seq = 1
    c.pop("SEQUENCE", None)
    c.add("SEQUENCE", seq)


def _finish(cal: Calendar) -> bytes:
    add = getattr(cal, "add_missing_timezones", None)  # icalendar >= 6.1
    if add is not None:
        try:
            add()
        except Exception:  # best effort: TZIDs stay IANA names, which servers accept
            pass
    return cal.to_ical()


def _shape(c):
    s = _dt(c, "DTSTART")
    return (
        _key(s),
        _tzname(s),
        [r.to_ical() for r in _rules(c)],
        c.get("RDATE") is not None,
    )


# ---------- write ----------


def _is_occurrence(m, rid) -> bool:
    ms = _dt(m, "DTSTART")
    a = _aware(rid).astimezone(SEOUL)
    for rule in _rules(m):
        _guard(rule, ms, a + timedelta(days=2))
    tmp = Calendar()
    tmp.add_component(m)
    k = _key(rid)
    window = _occurrences(tmp, a - timedelta(days=1), a + timedelta(days=1))
    return any(_key(_dt(o, "DTSTART")) == k for o in window)


def _occurrence(cal, m, evs, occ, tf: bool):
    ms = _dt(m, "DTSTART")
    timed = isinstance(ms, datetime)
    tz = (ms.tzinfo if timed else None) or SEOUL
    o = _when(occ, not timed, tz, "invalid_occurrence")
    if timed and ms.tzinfo is None:
        rid = o.astimezone(SEOUL).replace(tzinfo=None)
    else:
        rid = o
    ra, k = _aware(rid), _key(rid)
    others = [e for e in evs if e is not m]
    same = [e for e in others if _key(_dt(e, "RECURRENCE-ID")) == k]
    if same:
        if _is_tf(same[0]) != tf:
            raise BridgeError(409, "conflicting_override")
        return same[0]
    if tf and any(_is_tf(e) and _aware(_dt(e, "RECURRENCE-ID")) > ra for e in others):
        raise BridgeError(409, "conflicting_override")
    if not _is_occurrence(m, rid):
        raise BridgeError(404, "occurrence_not_found")
    prior = [e for e in others if _is_tf(e) and _aware(_dt(e, "RECURRENCE-ID")) < ra]
    if prior:
        base = max(prior, key=lambda e: _aware(_dt(e, "RECURRENCE-ID")))
        s, dur = _shift(ms, base, rid)
    else:
        base, s, dur = m, rid, _aware(_end(m, ms)) - _aware(ms)
    new = copy.deepcopy(base)  # keeps VALARMs and unknown properties
    for p in (
        "RRULE",
        "RDATE",
        "EXDATE",
        "EXRULE",
        "RECURRENCE-ID",
        "DTSTART",
        "DTEND",
        "DURATION",
    ):
        new.pop(p, None)
    new.add("DTSTART", s)
    new.add("DTEND", s + dur)
    new.add("RECURRENCE-ID", rid, parameters={"RANGE": "THISANDFUTURE"} if tf else None)
    cal.add_component(new)
    return new


def create_event(fields: dict, uid: str) -> bytes:
    return plan_creation(fields, uid)[0]


def plan_creation(fields: dict, uid: str) -> tuple[bytes, bool]:
    """Serialize the event and classify its validated VEVENT rule, not VTIMEZONE rules."""
    _check_fields(fields, FIELDS - {"scope", "occurrence_start"})
    if not isinstance(uid, str) or not UID_RE.fullmatch(uid):
        raise BridgeError(400, "invalid_uid")
    if "title" not in fields or "start" not in fields:
        raise BridgeError(400, "missing_field")
    ev = Event()
    ev.add("UID", uid)
    seed = datetime.now(SEOUL).replace(microsecond=0)  # replaced below; sets 1h default
    ev.add("DTSTART", seed)
    ev.add("DTEND", seed + timedelta(hours=1))
    _apply(ev, fields)
    _touch(ev, bump=False)
    cal = Calendar()
    cal.add("PRODID", "-//bridge//calendar//EN")
    cal.add("VERSION", "2.0")
    cal.add_component(ev)
    unbounded = any("COUNT" not in rule and "UNTIL" not in rule for rule in _rules(ev))
    return _finish(cal), unbounded


def update_event(data: bytes, fields: dict) -> bytes:
    _check_fields(fields, FIELDS)
    cal = _parse(data)
    evs = _events(cal)
    masters = [e for e in evs if e.get("RECURRENCE-ID") is None]
    if len(masters) != 1 or len({str(e.get("UID")) for e in evs}) != 1:
        raise BridgeError(422, "unsupported_calendar")
    m, occ = masters[0], fields.get("occurrence_start")
    scope = fields.get("scope") or ("single" if occ is not None else "series")
    edits = {k: v for k, v in fields.items() if k not in ("scope", "occurrence_start")}
    if scope == "series" and occ is None:
        has_exc = m.get("EXDATE") is not None or len(evs) > 1
        before = _shape(m)
        _apply(m, edits)
        if has_exc and _shape(m) != before:  # would orphan RECURRENCE-IDs / EXDATEs
            raise BridgeError(409, "series_has_exceptions")
        target = m
    elif scope in ("single", "this_and_future") and occ is not None:
        if not _recurring(m):
            raise BridgeError(400, "not_recurring")
        if "recurrence" in edits:
            raise BridgeError(400, "invalid_scope")
        tf = scope == "this_and_future"
        target = _occurrence(cal, m, evs, occ, tf)
        _apply(target, edits, lock=tf)
    else:
        raise BridgeError(400, "invalid_scope")
    _touch(target)
    return _finish(cal)
