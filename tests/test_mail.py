import imaplib
import smtplib
import types

import pytest

from bridge import mail
from bridge.errors import BridgeError
from bridge.mail import MailClient

CFG = dict(
    imap_host="i",
    imap_port=993,
    imap_user="u",
    imap_password="p",
    smtp_host="s",
    smtp_port=465,
    smtp_user="u",
    smtp_password="p",
    from_address="me@example.org",
    from_name="Me",
    smtp_tls="ssl",
    sent_mailbox="Sent",
    save_sent=True,
)
MID = "<abc@example.org>"
FIELDS = {
    "to": ["a@example.org"],
    "bcc": ["b@example.org"],
    "subject": "Hi",
    "text": "hello",
}


class FakeIMAP:
    def __init__(self, env):
        self.env, self.literal = env, None

    def login(self, u, p):
        pass

    def logout(self):
        self.env.calls.append(("LOGOUT",))

    def select(self, box, readonly=False):
        self.env.calls.append(("SELECT", box, readonly))
        return "OK", [b"1"]

    def response(self, code):
        return code, [b"7"]

    def list(self, *a):
        return "OK", self.env.lists

    def append(self, *a):
        self.env.calls.append(("APPEND",) + a)
        if self.env.append_fails:
            raise imaplib.IMAP4.error("x")
        return "OK", [b""]

    def uid(self, cmd, *args):
        self.env.calls.append((cmd,) + args)
        if isinstance(r := self.env.uid[cmd], Exception):
            raise r
        return r


class FakeSMTP:
    def __init__(self, env, script):
        self.env, self.s = env, script

    def login(self, u, p):
        pass

    def mail(self, a):
        return 250, b""

    def rcpt(self, a):
        self.env.rcpts.append(a)
        return self.s.get("rcpt", {}).get(a, 250), b""

    def quit(self):
        pass

    def data(self, raw):
        self.env.data.append(raw)
        if isinstance(r := self.s.get("data", (250, b"ok")), Exception):
            raise r
        return r


@pytest.fixture
def env(monkeypatch):
    e = types.SimpleNamespace(
        calls=[],
        lists=[],
        uid={},
        append_fails=False,
        scripts=[],
        rcpts=[],
        data=[],
        attempts=0,
    )

    def smtp(*a, **k):
        e.attempts += 1
        return FakeSMTP(e, e.scripts.pop(0))

    monkeypatch.setattr(mail.imaplib, "IMAP4_SSL", lambda *a, **k: FakeIMAP(e))
    monkeypatch.setattr(mail.smtplib, "SMTP_SSL", smtp)
    return e


def cmds(env, name):
    return [c for c in env.calls if c[0] == name]


def test_send_hides_bcc_and_appends_once(env):
    env.scripts = [{}]
    assert MailClient(CFG).send(FIELDS, MID) == "submitted"
    assert env.rcpts == ["a@example.org", "b@example.org"]
    assert b"Bcc" not in env.data[0] and b"b@example.org" not in env.data[0]
    assert b"Message-ID: <abc@example.org>" in env.data[0]
    assert len(cmds(env, "APPEND")) == 1


def test_rcpt_refusal_aborts_before_data(env):
    env.scripts = [{"rcpt": {"b@example.org": 550}}]
    assert MailClient(CFG).send(FIELDS, MID) == "permanent_failure"
    assert env.data == [] and env.attempts == 1 and not cmds(env, "APPEND")


def test_temporary_retries_once_when_absent_from_sent(env):
    env.scripts = [{"rcpt": {"a@example.org": 451}}, {"data": (451, b"later")}]
    env.uid = {"SEARCH": ("OK", [b""])}
    assert MailClient(CFG).send(FIELDS, MID) == "temporary_failure"
    assert env.attempts == 2
    assert cmds(env, "SEARCH") == [("SEARCH", "HEADER", "Message-ID", f'"{MID}"')]


def test_temporary_but_found_in_sent(env):
    env.scripts, env.uid = [{"data": (452, b"")}], {"SEARCH": ("OK", [b"9"])}
    assert MailClient(CFG).send(FIELDS, MID) == "submitted"
    assert env.attempts == 1 and not cmds(env, "APPEND")


def test_sent_lookup_failure_never_retries(env):
    env.scripts, env.uid = (
        [{"rcpt": {"a@example.org": 421}}],
        {"SEARCH": imaplib.IMAP4.error("x")},
    )
    assert MailClient(CFG).send(FIELDS, MID) == "temporary_failure"
    assert env.attempts == 1
    with pytest.raises(BridgeError):
        MailClient(CFG).sent_contains(MID)


def test_unknown_outcome_no_retry_no_lookup(env):
    env.scripts = [{"data": smtplib.SMTPServerDisconnected()}]
    assert MailClient(CFG).send(FIELDS, MID) == "unknown"
    assert env.attempts == 1 and not cmds(env, "SEARCH") and not cmds(env, "APPEND")


def test_append_failure_not_retried(env):
    env.scripts, env.append_fails = [{}], True
    assert MailClient(CFG).send(FIELDS, MID) == "submitted"
    assert len(cmds(env, "APPEND")) == 1


def test_search_readonly_peek(env):
    meta = b"2 (UID 3 FLAGS (\\Seen) BODY[HEADER.FIELDS (SUBJECT FROM DATE)]<0> {30}"
    env.uid = {
        "SEARCH": ("OK", [b"3 1 2"]),
        "FETCH": ("OK", [(meta, b"Subject: =?utf-8?q?h=C3=A9?=\r\n\r\n"), b")"]),
    }
    [r] = MailClient(CFG).search("INBOX", "x", limit=1)
    assert (r["uid"], r["validity"], r["subject"], r["read"]) == (3, 7, "hé", True)
    assert ("SELECT", '"INBOX"', True) in env.calls
    assert ("SEARCH", "CHARSET", "UTF-8", "TEXT") in env.calls
    fetch = cmds(env, "FETCH")[0]
    assert fetch[1] == "3" and "BODY.PEEK" in fetch[2]


@pytest.mark.parametrize("text_hits", [b"", b"1 3"])
def test_daum_merges_subject_hits_before_limit(env, monkeypatch, text_hits):
    original = FakeIMAP.uid
    seen = []

    def record(imap, command, *args):
        if command == "SEARCH":
            seen.append((args, imap.literal))
            imap.literal = None
            return "OK", [text_hits if args[-1] == "TEXT" else b"3 5"]
        return original(imap, command, *args)

    monkeypatch.setattr(FakeIMAP, "uid", record)
    env.uid = {"FETCH": ("OK", [])}
    client = MailClient(dict(CFG, imap_host="imap.daum.net"))
    client.search("INBOX", "확인", unread=True, limit=2)
    assert seen == [
        (("CHARSET", "UTF-8", "UNSEEN", key), "확인".encode())
        for key in ("TEXT", "SUBJECT")
    ]
    assert cmds(env, "SELECT") == [("SELECT", '"INBOX"', True)]
    [fetch] = cmds(env, "FETCH")
    assert fetch[1] == "5,3" and "BODY.PEEK" in fetch[2]


def test_daum_listing_uses_one_search(env):
    env.uid = {"SEARCH": ("OK", [b""])}
    assert MailClient(dict(CFG, imap_host="imap.daum.net")).search("INBOX") == []
    assert cmds(env, "SEARCH") == [("SEARCH", "ALL")]


def test_get_and_validity(env):
    raw = b"From: A <a@x.org>\r\nTo: b@x.org\r\nCc: c@x.org\r\nBcc: d@x.org\r\nSubject: S\r\n\r\nbody\r\n"
    env.uid = {"FETCH": ("OK", [(b"1 (UID 3 FLAGS () BODY[]<0> {99}", raw), b")"])}
    r = MailClient(CFG).get("INBOX", 7, 3)
    assert (
        r["text"].strip() == "body"
        and r["to"] == ["b@x.org"]
        and r["cc"] == ["c@x.org"]
    )
    assert r["read"] is False and r["has_attachments"] is False and "bcc" not in r
    with pytest.raises(BridgeError) as e:
        MailClient(CFG).get("INBOX", 8, 3)
    assert e.value.status == 409 and len(cmds(env, "FETCH")) == 1


def test_mark_read_and_mailboxes(env):
    env.uid = {"STORE": ("OK", []), "FETCH": ("OK", [rb"1 (UID 3 FLAGS (\Seen))"])}
    MailClient(CFG).mark_read("INBOX", 7, 3)
    assert ("SELECT", '"INBOX"', False) in env.calls
    assert cmds(env, "STORE") == [("STORE", "3", "+FLAGS.SILENT", r"(\Seen)")]
    env.lists = [
        b'(\\HasNoChildren) "/" "INBOX"',
        b'(\\Noselect) "/" "[Gmail]"',
        b'() "/" "&AOk-t&AOk-"',
    ]
    assert MailClient(CFG).mailboxes() == [
        {"name": "INBOX", "box": "INBOX"},
        {"name": "été", "box": "&AOk-t&AOk-"},
    ]
    with pytest.raises(BridgeError):
        MailClient(CFG).search("a\r\nb")


def test_missing_uid_store(env):
    env.uid = {"STORE": ("OK", []), "FETCH": ("OK", [None])}
    with pytest.raises(BridgeError) as exc:
        MailClient(CFG).mark_read("INBOX", 7, 3)
    assert exc.value.status == 404
