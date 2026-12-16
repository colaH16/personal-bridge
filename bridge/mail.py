"""Per-call IMAP/SMTP mail access over TLS. Reads never set \\Seen; no CLOSE or EXPUNGE."""

from __future__ import annotations

import base64
import imaplib
import re
import smtplib
import ssl
import time
from contextlib import contextmanager
from email.headerregistry import Address
from email.message import EmailMessage
from email.parser import BytesParser
from email.policy import SMTP, default
from email.utils import formatdate, parsedate_to_datetime
from html.parser import HTMLParser

from bridge.errors import BridgeError
from bridge.mail_dates import date_fields

TIMEOUT = 30
MAX_BOXES = 1000
MAX_LIMIT = 100
MAX_QUERY = 200
MAX_FETCH = 2_000_000
MAX_HEADER_FETCH = 8192
MAX_TEXT = 200_000
MAX_RCPTS = 100
MAX_SUBJECT = 998
MAX_BODY = 1_000_000
MAX_REFS = 50
_REQUIRED = (
    "imap_host",
    "imap_port",
    "imap_user",
    "imap_password",
    "smtp_host",
    "smtp_port",
    "smtp_user",
    "smtp_password",
    "from_address",
    "smtp_tls",
    "sent_mailbox",
)
_ATOM = r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]"
_ADDR_RE = re.compile(rf"{_ATOM}{{1,64}}@[A-Za-z0-9.-]{{1,189}}")
_MSGID_RE = re.compile(rf"<{_ATOM}{{1,200}}@[A-Za-z0-9.-]{{1,200}}>")
_MUTF7_RE = re.compile(r"&([A-Za-z0-9+,]*)-")
_LIST_RE = re.compile(rb'\(([^)]*)\) (?:"(?:\\.|[^"\\])*"|NIL) ?(.*)$', re.I)
_POLICY = SMTP.clone(cte_type="7bit")


def _box(box) -> str:
    """Validate a wire mailbox name and return it IMAP-quoted."""
    if (
        not isinstance(box, str)
        or not 0 < len(box) <= 1000
        or not all(" " <= ch <= "~" for ch in box)
    ):
        raise BridgeError(400, "invalid_mailbox")
    return '"' + box.replace("\\", "\\\\").replace('"', '\\"') + '"'


def _id(value, code: str) -> int:
    if type(value) is not int or not 0 < value < 2**32:
        raise BridgeError(400, code)
    return value


def _addr(value) -> str:
    if not isinstance(value, str) or not _ADDR_RE.fullmatch(value):
        raise BridgeError(400, "invalid_address")
    return value


def _addr_list(value) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list) or len(value) > MAX_RCPTS:
        raise BridgeError(400, "invalid_recipients")
    return [_addr(a) for a in value]


def _msgid(value) -> str:
    if not isinstance(value, str) or not _MSGID_RE.fullmatch(value):
        raise BridgeError(400, "invalid_message_id")
    return value


def _mutf7(name: str) -> str:
    def dec(m: re.Match) -> str:
        s = m[1].replace(",", "/")
        return (
            base64.b64decode(s + "=" * (-len(s) % 4)).decode("utf-16-be") if s else "&"
        )

    try:
        return _MUTF7_RE.sub(dec, name)
    except (ValueError, UnicodeDecodeError):
        return name


def _records(data) -> dict[int, tuple[list[bytes], bytes, bytes]]:
    """Map UID -> (flags, literal, metadata) from imaplib FETCH output."""
    recs: list[list[bytes]] = []
    for item in data or []:
        if isinstance(item, tuple) and len(item) == 2:
            recs.append([item[0], item[1]])
        elif isinstance(item, bytes) and recs and item[:1] in (b")", b" "):
            recs[-1][0] += item
    out = {}
    for meta, body in recs:
        if m := re.search(rb"\bUID (\d+)", meta):
            f = re.search(rb"FLAGS \(([^)]*)\)", meta)
            out[int(m[1])] = (f[1].split() if f else [], body, meta)
    return out


def _parse(raw, headersonly: bool = False) -> EmailMessage:
    return BytesParser(policy=default).parsebytes(raw or b"", headersonly=headersonly)


def _hstr(msg, name: str, limit: int = 500) -> str:
    try:
        value = str(msg.get(name) or "")
    except Exception:
        return ""
    return " ".join(value.split())[:limit]


def _date(msg) -> str | None:
    try:
        return parsedate_to_datetime(str(msg.get("date"))).isoformat()
    except Exception:
        return None


def _addrs(msg, name: str) -> list[str]:
    try:
        header = msg.get(name)
        return (
            [str(a)[:320] for a in header.addresses][:MAX_RCPTS]
            if header is not None
            else []
        )
    except Exception:
        return []


def _has_att(msg) -> bool:
    try:
        return any(
            p.is_attachment()
            or p.get_filename() is not None
            or (
                not p.is_multipart()
                and p.get_content_type() not in ("text/plain", "text/html")
            )
            or p.get_content_type() == "message/rfc822"
            for p in msg.walk()
        )
    except Exception:
        return True


class _HTMLText(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out: list[str] = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        self.skip += tag in ("script", "style")

    def handle_endtag(self, tag):
        if tag in ("script", "style") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.out.append(data)


def _body_text(msg) -> str:
    try:
        part = msg.get_body(preferencelist=("plain", "html"))
        if part is None:
            return ""
        try:
            text = part.get_content()
        except Exception:
            text = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if not isinstance(text, str):
            return ""
        if part.get_content_subtype() == "html":
            parser = _HTMLText()
            parser.feed(text[: MAX_TEXT * 2])
            parser.close()
            text = "".join(parser.out)
        return text[: MAX_TEXT + 1]
    except Exception:
        return ""


def _summary(
    uid: int, validity: int, box: str, flags: list[bytes], msg, meta: bytes
) -> dict:
    return {
        "uid": uid,
        "validity": validity,
        "box": box,
        "subject": _hstr(msg, "subject"),
        "sender": _hstr(msg, "from", 320),
        "date": _date(msg),
        **date_fields(msg, meta),
        "read": b"\\Seen" in flags,
    }


def _classify(code: int, fallback: str = "permanent_failure") -> str:
    if 400 <= code < 500:
        return "temporary_failure"
    if 500 <= code < 600:
        return "permanent_failure"
    return fallback


def _close(smtp) -> None:
    try:
        smtp.quit()
    except Exception:
        try:
            smtp.close()
        except Exception:
            pass


class MailClient:
    def __init__(self, config: dict):
        self._c = dict(config)
        name = self._c.get("from_name") or ""
        try:
            if any(k not in self._c for k in _REQUIRED) or self._c["smtp_tls"] not in (
                "ssl",
                "starttls",
            ):
                raise BridgeError(500, "invalid_config")
            if (
                not isinstance(name, str)
                or len(name) > 200
                or any(ord(ch) < 32 for ch in name)
            ):
                raise BridgeError(500, "invalid_config")
            _addr(self._c["from_address"])
            _box(self._c["sent_mailbox"])
        except BridgeError:
            raise BridgeError(500, "invalid_config") from None

    def __repr__(self) -> str:
        return "MailClient(<redacted>)"

    @contextmanager
    def _imap(self):
        c = self._c
        try:
            imap = imaplib.IMAP4_SSL(
                c["imap_host"],
                int(c["imap_port"]),
                ssl_context=ssl.create_default_context(),
                timeout=TIMEOUT,
            )
        except (OSError, imaplib.IMAP4.error, ValueError):
            raise BridgeError(502, "imap_unavailable") from None
        try:
            try:
                imap.login(c["imap_user"], c["imap_password"])
            except (imaplib.IMAP4.error, ValueError):
                raise BridgeError(502, "imap_auth_failed") from None
            yield imap
        except (OSError, imaplib.IMAP4.error, ValueError):
            raise BridgeError(502, "imap_error") from None
        finally:
            try:
                imap.logout()
            except Exception:
                pass

    @staticmethod
    def _select(
        imap, quoted: str, validity: int | None = None, readonly: bool = True
    ) -> int:
        typ, _ = imap.select(quoted, readonly=readonly)
        if typ != "OK":
            raise BridgeError(404, "mailbox_not_found")
        _, data = imap.response("UIDVALIDITY")
        try:
            current = int(data[0])
        except (TypeError, ValueError, IndexError):
            raise BridgeError(502, "imap_error") from None
        if validity is not None and current != validity:
            raise BridgeError(409, "validity_mismatch")
        return current

    def mailboxes(self) -> list[dict]:
        with self._imap() as imap:
            typ, data = imap.list('""', "*")
        if typ != "OK":
            raise BridgeError(502, "imap_error")
        out = []
        for item in (data or [])[:MAX_BOXES]:
            if isinstance(item, tuple) and len(item) == 2:
                meta, raw = item
            elif isinstance(item, bytes):
                meta, raw = item, None
            else:
                continue
            m = _LIST_RE.match(meta)
            if (
                not m
                or b"\\noselect" in m[1].lower()
                or b"\\nonexistent" in m[1].lower()
            ):
                continue
            if raw is None:
                raw = m[2]
                if len(raw) >= 2 and raw[:1] == raw[-1:] == b'"':
                    raw = re.sub(rb"\\(.)", rb"\1", raw[1:-1])
            try:
                box = raw.decode("ascii")
                _box(box)
            except (UnicodeDecodeError, BridgeError):
                continue
            out.append({"name": _mutf7(box), "box": box})
        return out

    def search(
        self, box: str, query: str = "", unread: bool = False, limit: int = 30
    ) -> list[dict]:
        quoted = _box(box)
        if (
            not isinstance(query, str)
            or len(query) > MAX_QUERY
            or any(ord(ch) < 32 or ord(ch) == 127 for ch in query)
        ):
            raise BridgeError(400, "invalid_query")
        if type(limit) is not int:
            raise BridgeError(400, "invalid_limit")
        limit, query = max(1, min(limit, MAX_LIMIT)), query.strip()
        with self._imap() as imap:
            validity = self._select(imap, quoted)
            # Daum can omit subject matches from TEXT. Search both fields on
            # the same read-only mailbox, then deduplicate before applying limit.
            fields = ["TEXT"]
            if query and self._c["imap_host"].lower().rstrip(".") in (
                "imap.daum.net",
                "imap.hanmail.net",
            ):
                fields.append("SUBJECT")
            hits = set()
            for field in fields:
                args = ["UNSEEN"] if unread else []
                if query:
                    imap.literal = query.encode("utf-8")
                    args = ["CHARSET", "UTF-8", *args, field]
                typ, data = imap.uid("SEARCH", *(args or ["ALL"]))
                if typ != "OK":
                    raise BridgeError(502, "imap_error")
                hits.update(int(x) for d in data if d for x in d.split())
            uids = sorted(hits, reverse=True)[:limit]
            if not uids:
                return []
            typ, data = imap.uid(
                "FETCH",
                ",".join(map(str, uids)),
                f"(UID FLAGS INTERNALDATE BODY.PEEK[HEADER.FIELDS (SUBJECT FROM DATE)]<0.{MAX_HEADER_FETCH}>)",
            )
            if typ != "OK":
                raise BridgeError(502, "imap_error")
        recs = _records(data)
        return [
            _summary(u, validity, box, recs[u][0], _parse(recs[u][1], True), recs[u][2])
            for u in uids
            if u in recs
        ]

    def get(self, box: str, validity: int, uid: int) -> dict:
        quoted = _box(box)
        _id(validity, "invalid_validity")
        _id(uid, "invalid_uid")
        with self._imap() as imap:
            self._select(imap, quoted, validity)
            typ, data = imap.uid(
                "FETCH",
                str(uid),
                f"(UID FLAGS INTERNALDATE BODY.PEEK[]<0.{MAX_FETCH}>)",
            )
            if typ != "OK":
                raise BridgeError(502, "imap_error")
        rec = _records(data).get(uid)
        if rec is None:
            raise BridgeError(404, "message_not_found")
        if len(rec[1]) >= MAX_FETCH:
            raise BridgeError(413, "message_too_large")
        msg = _parse(rec[1])
        result = _summary(uid, validity, box, rec[0], msg, rec[2])
        result.update(
            text=_body_text(msg),
            has_attachments=_has_att(msg),
            to=_addrs(msg, "to"),
            cc=_addrs(msg, "cc"),
            message_id=_hstr(msg, "message-id", 300),
        )
        if len(result["text"]) > MAX_TEXT:
            raise BridgeError(413, "message_too_large")
        return result

    def mark_read(self, box: str, validity: int, uid: int) -> None:
        quoted = _box(box)
        _id(validity, "invalid_validity")
        _id(uid, "invalid_uid")
        with self._imap() as imap:
            self._select(imap, quoted, validity, readonly=False)
            typ, _ = imap.uid("STORE", str(uid), "+FLAGS.SILENT", r"(\Seen)")
            if typ != "OK":
                raise BridgeError(502, "imap_error")

            # UID STORE can succeed even if the UID disappeared.
            typ, flags = imap.uid("FETCH", str(uid), "(UID FLAGS)")
            if typ != "OK":
                raise BridgeError(502, "flag_check_failed")
            for item in flags or []:
                if isinstance(item, bytes) and re.search(
                    rb"\bUID " + str(uid).encode() + rb"\b", item
                ):
                    if b"\\Seen" in imaplib.ParseFlags(item):
                        return
                    raise BridgeError(502, "flag_not_set")
            raise BridgeError(404, "message_not_found")

    def sent_contains(self, message_id: str) -> bool:
        mid = _msgid(message_id)
        with self._imap() as imap:
            self._select(imap, _box(self._c["sent_mailbox"]))
            typ, data = imap.uid("SEARCH", "HEADER", "Message-ID", f'"{mid}"')
            if typ != "OK":
                raise BridgeError(502, "sent_lookup_failed")
        return any(d and d.split() for d in data or [])

    def validate(self, fields):
        self._build(fields, "<preview@personal-bridge.invalid>")

    def send(self, fields: dict, message_id: str) -> str:
        rcpts, raw = self._build(fields, message_id)
        status = self._attempt(rcpts, raw)
        if status == "temporary_failure":
            try:
                if self.sent_contains(message_id):
                    return "submitted"
            except Exception:
                return "temporary_failure"
            status = self._attempt(rcpts, raw)
        if status == "submitted" and self._c.get("save_sent") is True:
            self._save(raw)
        return status

    def _build(self, fields: dict, message_id: str) -> tuple[list[str], bytes]:
        if not isinstance(fields, dict):
            raise BridgeError(400, "invalid_fields")
        mid = _msgid(message_id)
        to, cc, bcc = (_addr_list(fields.get(k)) for k in ("to", "cc", "bcc"))
        rcpts = list(dict.fromkeys(to + cc + bcc))
        if not rcpts or len(rcpts) > MAX_RCPTS:
            raise BridgeError(400, "invalid_recipients")
        subject = fields.get("subject", "")
        if (
            not isinstance(subject, str)
            or len(subject) > MAX_SUBJECT
            or any(ch in subject for ch in "\r\n\0")
        ):
            raise BridgeError(400, "invalid_subject")
        text, body_html = fields.get("text"), fields.get("html")
        if not isinstance(text, str) or len(text) > MAX_BODY:
            raise BridgeError(400, "invalid_text")
        if body_html is not None and (
            not isinstance(body_html, str) or len(body_html) > MAX_BODY
        ):
            raise BridgeError(400, "invalid_html")
        irt = fields.get("in_reply_to")
        refs = fields.get("references") or []
        if not isinstance(refs, list) or len(refs) > MAX_REFS:
            raise BridgeError(400, "invalid_message_id")
        refs = [_msgid(r) for r in refs]
        try:
            msg = EmailMessage(policy=_POLICY)
            msg["From"] = Address(
                self._c.get("from_name") or "", addr_spec=self._c["from_address"]
            )
            if to:
                msg["To"] = ", ".join(to)
            if cc:
                msg["Cc"] = ", ".join(cc)
            msg["Subject"] = subject
            msg["Date"] = formatdate()
            msg["Message-ID"] = mid
            if irt is not None:
                msg["In-Reply-To"] = _msgid(irt)
            if refs:
                msg["References"] = " ".join(refs)
            msg.set_content(text)
            if body_html is not None:
                msg.add_alternative(body_html, subtype="html")
            return rcpts, msg.as_bytes()
        except ValueError:
            raise BridgeError(400, "invalid_fields") from None

    def _smtp(self):
        c, ctx = self._c, ssl.create_default_context()
        if c["smtp_tls"] == "ssl":
            smtp = smtplib.SMTP_SSL(
                c["smtp_host"], int(c["smtp_port"]), timeout=TIMEOUT, context=ctx
            )
        else:
            smtp = smtplib.SMTP(c["smtp_host"], int(c["smtp_port"]), timeout=TIMEOUT)
        try:
            if c["smtp_tls"] == "starttls":
                smtp.ehlo()
                smtp.starttls(context=ctx)
                smtp.ehlo()
            smtp.login(c["smtp_user"], c["smtp_password"])
        except BaseException:
            _close(smtp)
            raise
        return smtp

    def _attempt(self, rcpts: list[str], raw: bytes) -> str:
        """One SMTP transaction. 'temporary_failure' only when the message was definitely not accepted."""
        try:
            smtp = self._smtp()
        except smtplib.SMTPNotSupportedError:
            return "permanent_failure"
        except smtplib.SMTPResponseException as e:
            return _classify(e.smtp_code, "temporary_failure")
        except (OSError, smtplib.SMTPException, ValueError):
            return "temporary_failure"
        try:
            try:
                code, _ = smtp.mail(self._c["from_address"])
                if code != 250:
                    return _classify(code)
                for rcpt in rcpts:
                    code, _ = smtp.rcpt(rcpt)
                    if code not in (250, 251):
                        return _classify(code)  # abort whole transaction before DATA
            except (OSError, smtplib.SMTPException):
                return "temporary_failure"
            try:
                code, _ = smtp.data(raw)
            except (
                smtplib.SMTPDataError
            ) as e:  # DATA refused before any content was sent
                return _classify(e.smtp_code)
            except (OSError, smtplib.SMTPException):
                return "unknown"
            return "submitted" if code == 250 else _classify(code, "unknown")
        finally:
            _close(smtp)

    def _save(self, raw: bytes) -> None:
        try:
            with self._imap() as imap:
                imap.append(
                    _box(self._c["sent_mailbox"]),
                    r"(\Seen)",
                    imaplib.Time2Internaldate(time.time()),
                    raw,
                )
        except Exception:
            pass  # single attempt by design
