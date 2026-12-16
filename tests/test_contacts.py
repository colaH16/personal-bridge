import pytest

from bridge.contacts import MAX_BYTES, create_contact, read_contact, update_contact
from bridge.errors import BridgeError

SAMPLE = (
    b"BEGIN:VCARD\r\nVERSION:3.0\r\nPRODID:-//Apple Inc.//iOS 17//EN\r\nUID:abc-123\r\n"
    b"N:Doe;Jane;Q.;Dr.;PhD\r\nFN:Jane Doe\r\nORG:Acme;R&D\r\n"
    b"NOTE:caf\xc3\r\n \xa9 au lait\r\n"  # fold splits a UTF-8 sequence
    b"item1.TEL;type=pref:+1 555 0100\r\nitem1.X-ABLabel:_$!<Mobile>!$_\r\n"
    b"EMAIL;TYPE=INTERNET,WORK:jane@acme.test\r\n"
    b"PHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRgABAQ\r\n AAAQABAAD/2wBDAAgGBgcGBQgH\r\n"
    b"X-SOCIAL;x-user=jd:https://example.test/jd\r\nBDAY:1990-04-15\r\nEND:VCARD\r\n"
)


def test_read_sample():
    c = read_contact(SAMPLE)
    assert c["uid"] == "abc-123" and c["name"] == "Jane Doe"
    assert (c["given_name"], c["family_name"]) == ("Jane", "Doe")
    assert c["notes"] == "café au lait" and c["organization"] == "Acme"
    assert c["phones"] == [{"label": "mobile", "number": "+1 555 0100"}]
    assert c["emails"] == [{"label": "work", "address": "jane@acme.test"}]
    assert c["birthday"] == "1990-04-15"


def test_create_roundtrip():
    fields = {
        "name": "Ann O'Neil",
        "given_name": "Ann",
        "family_name": "O'Neil",
        "phones": [
            {"label": "cell", "number": "+44 20 7946 0000"},
            {"label": "Assistant", "number": "555-0101"},
        ],
        "emails": [{"label": "home", "address": "ann@example.test"}],
        "organization": "A, B; C",
        "title": "CTO",
        "notes": "line1\nline2",
        "birthday": "1985-02-28",
    }
    data = create_contact(fields, "uid-1")
    assert b"item1.X-ABLabel:Assistant" in data
    assert read_contact(data) == {"uid": "uid-1", **fields}


def test_create_derives_fn_and_requires_name():
    data = create_contact({"given_name": "Bo", "family_name": "Li"}, "u2")
    assert read_contact(data)["name"] == "Bo Li"
    with pytest.raises(BridgeError) as e:
        create_contact({}, "u3")
    assert (e.value.status, e.value.code) == (422, "name_required")


def test_update_untouched_is_byte_identical():
    out = update_contact(SAMPLE, {"title": "CTO"})
    assert out == SAMPLE.replace(b"END:VCARD", b"TITLE:CTO\r\nEND:VCARD")
    assert update_contact(SAMPLE, {"name": "Jane Doe"}) == SAMPLE


def test_update_preserves_n_and_org_components():
    out = update_contact(SAMPLE, {"given_name": "Janet", "organization": "Globex"})
    assert b"N:Doe;Janet;Q.;Dr.;PhD\r\n" in out and b"ORG:Globex;R&D\r\n" in out


def test_arrays_replaced_only_if_present():
    assert read_contact(update_contact(SAMPLE, {"title": "x"}))["phones"]
    out = update_contact(
        SAMPLE, {"phones": [{"label": "work", "number": "+1 555 0199"}]}
    )
    assert b"item1." not in out and b"TEL;TYPE=WORK:+1 555 0199\r\n" in out
    assert b"PHOTO;ENCODING=b;TYPE=JPEG:/9j/4AAQSkZJRgABAQ\r\n AAAQ" in out
    assert read_contact(out)["emails"] == read_contact(SAMPLE)["emails"]
    assert read_contact(update_contact(SAMPLE, {"phones": []}))["phones"] == []


def test_new_lines_fold_on_utf8_boundaries():
    out = update_contact(SAMPLE, {"notes": "é" * 100})
    for line in out.split(b"\r\n"):
        assert len(line) <= 75
        line.decode("utf-8")
    assert read_contact(out)["notes"] == "é" * 100


def test_v4_birthday_basic_format():
    v4 = b"BEGIN:VCARD\nVERSION:4.0\nFN:X\nEND:VCARD\n"
    out = update_contact(v4, {"birthday": "2000-01-02"})
    assert b"BDAY:20000102\r\n" in out and read_contact(out)["birthday"] == "2000-01-02"


QP = (
    b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Q\r\n"
    b"NOTE;ENCODING=QUOTED-PRINTABLE:caf=C3=A9\r\nEND:VCARD\r\n"
)


@pytest.mark.parametrize(
    "data,fields,status,code",
    [
        (QP, {"notes": "x"}, 422, "unsafe_edit"),
        (SAMPLE, {"uid": "other"}, 422, "uid_immutable"),
        (
            SAMPLE,
            {"name": "", "given_name": "", "family_name": ""},
            422,
            "name_required",
        ),
        (SAMPLE, {"nickname": "x"}, 400, "unknown_field"),
        (SAMPLE, {"emails": [{"address": "bad"}]}, 400, "invalid_field"),
        (SAMPLE, {"title": "a\r\nX-EVIL:1"}, 400, "invalid_field"),
        (SAMPLE, {"birthday": "1990-02-30"}, 400, "invalid_field"),
        (SAMPLE.replace(b"3.0", b"2.1"), {}, 400, "unsupported_version"),
        (SAMPLE + SAMPLE, {}, 400, "invalid_vcard"),
        (b"x" * (MAX_BYTES + 1), {}, 413, "too_large"),
    ],
)
def test_rejections(data, fields, status, code):
    with pytest.raises(BridgeError) as e:
        update_contact(data, fields)
    assert (e.value.status, e.value.code) == (status, code)
