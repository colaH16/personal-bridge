from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest

from bridge.calendar_data import create_event, event_info, expand, update_event
from bridge.errors import BridgeError

KST = ZoneInfo("Asia/Seoul")


def ics(*body):
    lines = [
        "BEGIN:VCALENDAR",
        "VERSION:2.0",
        "PRODID:-//t//EN",
        *body,
        "END:VCALENDAR",
        "",
    ]
    return "\r\n".join(lines).encode()


def vevent(*lines):
    return ["BEGIN:VEVENT", "DTSTAMP:20260101T000000Z", *lines, "END:VEVENT"]


SERIES = ics(
    *vevent(
        "UID:w1",
        "DTSTART;TZID=Asia/Seoul:20261201T100000",
        "DTEND;TZID=Asia/Seoul:20261201T110000",
        "RRULE:FREQ=WEEKLY;COUNT=10",
        "EXDATE;TZID=Asia/Seoul:20261215T100000",
        "SUMMARY:Standup",
        "X-CUSTOM:keep",
        "ATTENDEE:mailto:a@example.com",
        "BEGIN:VALARM",
        "ACTION:DISPLAY",
        "DESCRIPTION:x",
        "TRIGGER:-PT5M",
        "END:VALARM",
    ),
    *vevent(
        "UID:w1",
        "RECURRENCE-ID;TZID=Asia/Seoul:20261229T100000",
        "DTSTART;TZID=Asia/Seoul:20261222T150000",
        "DTEND;TZID=Asia/Seoul:20261222T160000",
        "SUMMARY:Moved",
    ),
)
OCC = "2026-12-08T10:00:00+09:00"


def k(y, m, d, h=0):
    return datetime(y, m, d, h, tzinfo=KST)


def view(data, a, b):
    return [(e["start"], e["title"]) for e in expand(data, a, b)]


def err(fn, *args):
    with pytest.raises(BridgeError) as exc:
        fn(*args)
    return exc.value.status, exc.value.code


def test_moved_in_exdate_and_original_id():
    got = expand(SERIES, k(2026, 12, 20), k(2026, 12, 27))
    assert [(e["start"], e["title"], e["occurrence_start"]) for e in got] == [
        ("2026-12-22T10:00:00+09:00", "Standup", "2026-12-22T10:00:00+09:00"),
        ("2026-12-22T15:00:00+09:00", "Moved", "2026-12-29T10:00:00+09:00"),
    ]
    assert got[0]["recurrence"] == "FREQ=WEEKLY;COUNT=10"
    assert got[0]["timezone"] == "Asia/Seoul" and got[0]["recurring"]
    assert expand(SERIES, k(2026, 12, 13), k(2026, 12, 17)) == []


def test_all_day_exclusive_and_floating_seoul():
    data = ics(
        *vevent(
            "UID:a",
            "DTSTART;VALUE=DATE:20261220",
            "DTEND;VALUE=DATE:20261221",
            "SUMMARY:Day",
        ),
        *vevent(
            "UID:f", "DTSTART:20261220T090000", "DTEND:20261220T093000", "SUMMARY:Float"
        ),
    )
    assert view(data, k(2026, 12, 19), k(2026, 12, 20)) == []
    assert view(data, k(2026, 12, 21), k(2026, 12, 22)) == []
    utc = datetime(2026, 12, 20, 0, 10, tzinfo=timezone.utc)
    got = {e["uid"]: e for e in expand(data, utc, utc + timedelta(minutes=5))}
    assert got["f"]["start"] == "2026-12-20T09:00:00+09:00"
    assert got["f"]["timezone"] == "Asia/Seoul" and got["f"]["occurrence_start"] is None
    (day,) = expand(data, k(2026, 12, 20, 23), k(2026, 12, 21))
    assert (day["start"], day["end"], day["all_day"], day["timezone"]) == (
        "2026-12-20",
        "2026-12-21",
        True,
        None,
    )


def test_dense_rule_guarded():
    data = ics(
        *vevent("UID:d", "DTSTART:20260101T000000Z", "RRULE:FREQ=SECONDLY", "SUMMARY:x")
    )
    assert err(expand, data, k(2026, 12, 1), k(2026, 12, 2)) == (
        422,
        "recurrence_too_dense",
    )


def test_create_roundtrip():
    data = create_event(
        {
            "title": "Lunch",
            "start": "2026-12-21T12:00",
            "location": "Cafe",
            "recurrence": "RRULE:FREQ=DAILY;COUNT=3",
            "reminders": [10],
        },
        "u-1",
    )
    got = expand(data, k(2026, 12, 21), k(2026, 12, 25))
    assert [e["occurrence_start"] for e in got] == [
        f"2026-12-{d}T12:00:00+09:00" for d in (21, 22, 23)
    ]
    assert got[0]["end"] == "2026-12-21T13:00:00+09:00" and got[0]["location"] == "Cafe"
    assert b"TRIGGER:-PT10M" in data


def test_single_override_preserves_and_info():
    assert event_info(SERIES) == {
        "recurring": True,
        "attendees": True,
        "title": "Standup",
    }
    out = update_event(
        SERIES, {"occurrence_start": OCC, "title": "Solo", "reminders": [30]}
    )
    assert view(out, k(2026, 12, 1), k(2026, 12, 9)) == [
        ("2026-12-01T10:00:00+09:00", "Standup"),
        ("2026-12-08T10:00:00+09:00", "Solo"),
    ]
    assert out.count(b"X-CUSTOM:keep") == 2
    assert b"TRIGGER:-PT5M" in out and b"TRIGGER:-PT30M" in out


def test_this_and_future_shift():
    out = update_event(
        SERIES,
        {
            "scope": "this_and_future",
            "occurrence_start": OCC,
            "start": "2026-12-08T12:00:00+09:00",
            "end": "2026-12-08T13:00:00+09:00",
            "title": "Later",
        },
    )
    assert b"RANGE=THISANDFUTURE" in out and b"RRULE:FREQ=WEEKLY;COUNT=10" in out
    assert view(out, k(2026, 12, 1), k(2027, 1, 10)) == [
        ("2026-12-01T10:00:00+09:00", "Standup"),
        ("2026-12-08T12:00:00+09:00", "Later"),
        ("2026-12-22T12:00:00+09:00", "Later"),
        ("2026-12-22T15:00:00+09:00", "Moved"),
        ("2027-01-05T12:00:00+09:00", "Later"),
    ]
    (nxt,) = expand(out, k(2027, 1, 5), k(2027, 1, 6))
    assert nxt["occurrence_start"] == "2027-01-05T10:00:00+09:00"
    assert nxt["end"] == "2027-01-05T13:00:00+09:00"


def test_guards():
    naive = (datetime(2026, 12, 1), datetime(2026, 12, 2))
    assert err(expand, SERIES, *naive) == (400, "invalid_range")
    bad = {"title": "a", "start": "2026-12-01", "attendees": ["x"]}
    assert err(create_event, bad, "u") == (400, "invalid_fields")
    exdated = {"occurrence_start": "2026-12-15T10:00:00+09:00", "title": "x"}
    assert err(update_event, SERIES, exdated) == (404, "occurrence_not_found")
    moved = {"start": "2026-12-01T09:00:00+09:00"}
    assert err(update_event, SERIES, moved) == (409, "series_has_exceptions")
    split = {"scope": "this_and_future", "occurrence_start": OCC, "recurrence": ""}
    assert err(update_event, SERIES, split) == (400, "invalid_scope")
    toggle = {
        "scope": "this_and_future",
        "occurrence_start": OCC,
        "all_day": True,
        "start": "2026-12-08",
    }
    assert err(update_event, SERIES, toggle) == (422, "unsupported_change")
    assert err(update_event, b"junk", {"title": "x"})[0] == 422


def test_dst_gaps_and_overlap_and_count_zero():
    for value in ("2026-03-08T02:30", "2026-11-01T01:30"):
        assert (
            err(
                create_event,
                dict(title="test", start=value, timezone="America/New_York"),
                "u",
            )[0]
            == 400
        )
    assert err(
        create_event,
        dict(title="test", start="2026-12-05", recurrence="FREQ=DAILY;COUNT=0"),
        "u",
    )[0] in (400, 422)
