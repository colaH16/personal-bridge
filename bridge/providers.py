"""Operations shared by REST and MCP. Provider URLs and UIDs never act as capabilities."""

import datetime as dt
import re
from dataclasses import dataclass
from typing import Callable
from . import calendar_data as events
from . import contacts
from .errors import BridgeError


@dataclass
class Plan:
    preview: dict
    execute: Callable
    approval: bool = False
    account: str | None = None
    invalidate: bool = False


def instant(raw):
    try:
        value = dt.datetime.fromisoformat(raw)
        if not value.tzinfo or not re.fullmatch(
            r"\d{4}-\d\d-\d\d[Tt]\d\d:\d\d:\d\d(?:\.\d+)?(?:[Zz]|[+-]\d\d:\d\d)", raw
        ):
            raise ValueError()
        return value.astimezone(dt.UTC)
    except (ValueError, OverflowError):
        raise BridgeError(400, "invalid_range") from None


class Providers:
    def __init__(self, vault, dav, mail, defaults):
        self.vault = vault
        self.dav = dav
        self.mail = mail
        self.defaults = defaults

    def collections(self, p, kind):
        rows = []
        for row in self.dav[kind].discover():
            cid = self.vault.fingerprint("collection", kind, row["href"])
            if p.permits(kind, cid):
                rows.append(
                    {**row, "id": cid, "default": self.defaults.get(kind) == cid}
                )
        return rows

    def target(self, p, kind, cid):
        wanted = self.defaults.get(kind) if cid == "default" else cid
        if not wanted:
            raise BridgeError(409, "default_not_configured")
        for row in self.collections(p, kind):
            if row["id"] == wanted:
                return row
        raise BridgeError(404, "not_found")

    def unpack(self, kind, target, handle):
        cid, url = self.vault.unseal(kind, handle)
        if cid != target["id"]:
            raise BridgeError(404, "not_found")
        return url

    def fields(self, kind, col, resource):
        return {
            "id": self.vault.seal(kind, col["id"], resource["href"]),
            ("calendar_id" if kind == "calendar" else "addressbook_id"): col["id"],
            "etag": resource["etag"],
        }

    def read_dav(self, p, op, args):
        kind = op.split("_")[0]
        dav = self.dav[kind]
        if op in ("calendar_list_calendars", "contacts_addressbooks"):
            key = "calendars" if kind == "calendar" else "addressbooks"
            return {
                key: [
                    {k: v for k, v in r.items() if k != "href"}
                    for r in self.collections(p, kind)
                ]
            }
        if op == "calendar_list_events":
            a, b = instant(args["from"]), instant(args["to"])
            if not dt.timedelta() < b - a <= dt.timedelta(days=62):
                raise BridgeError(400, "invalid_range")
            ids = args.get("calendars")
            cols = self.collections(p, kind)
            if ids is not None:
                if not ids or not set(ids) <= {c["id"] for c in cols}:
                    raise BridgeError(404, "not_found")
                cols = [c for c in cols if c["id"] in ids]
            result = []
            for col in cols:
                for r in dav.query(col["href"], a, b):
                    for item in events.expand(r["data"], a, b):
                        result.append(
                            {
                                **item,
                                **self.fields(kind, col, r),
                                "calendar_name": col["name"],
                            }
                        )
                        if len(result) > 5000:
                            raise BridgeError(413, "narrow_range")
            return {"events": sorted(result, key=lambda r: r["start_seoul"])}
        if op == "contacts_get":
            col = self.target(p, kind, args.get("addressbook_id", "default"))
            r = dav.get(col["href"], self.unpack(kind, col, args["id"]))
            return {**contacts.read_contact(r["data"]), **self.fields(kind, col, r)}
        limit = args.get("limit", 50)
        query = contacts.search_text(args["query"])
        if not 1 <= limit <= 200 or not query:
            raise BridgeError(400, "invalid_search")
        cols = (
            [self.target(p, kind, args["addressbook_id"])]
            if "addressbook_id" in args
            else self.collections(p, kind)
        )
        matches = []
        remaining = contacts.CANDIDATE_LIMIT
        truncated = False
        for col in cols:
            if not remaining or len(matches) == limit:
                truncated = True
                break
            candidates = dav.search(col["href"], query, remaining)
            truncated |= candidates.truncated
            remaining -= len(candidates)
            for r in candidates:
                card = contacts.read_contact(r["data"])
                if not contacts.matches(card, query):
                    continue
                if len(matches) == limit:
                    return {"contacts": matches, "truncated": True}
                matches.append({**card, **self.fields(kind, col, r)})
        return {"contacts": matches, "truncated": truncated}

    def plan_dav(self, p, op, args, uid):
        args = args.copy()
        cal = op.startswith("calendar")
        kind = "calendar" if cal else "contacts"
        key = "calendar_id" if cal else "addressbook_id"
        dav = self.dav[kind]
        col = self.target(p, kind, args.pop(key, "default"))
        if col["read_only"]:
            raise BridgeError(403, "read_only")
        href = col["href"]
        creating = "create" in op
        etag = args.pop("etag", None)
        preview = {"target": col["name"]}
        approval = False
        if creating:
            url = href.rstrip("/") + "/" + uid + (".ics" if cal else ".vcf")
            if cal:
                data, approval = events.plan_creation(args, uid)
                if approval:
                    preview["warning"] = "종료일이나 횟수 제한이 없는 반복 일정입니다."
            else:
                data = contacts.create_contact(args, uid)
        else:
            url = self.unpack(kind, col, args.pop("id"))
            if not args.keys() - {"scope", "occurrence_start"}:
                raise BridgeError(400, "no_changes")
            old = dav.get(href, url)
            if not etag or old["etag"] != etag:
                raise BridgeError(412, "precondition_failed")
            if cal:
                info = events.event_info(old["data"])
                preview["title"] = info["title"]
                scope = args.get(
                    "scope", "single" if "occurrence_start" in args else "series"
                )
                approval = (
                    bool(args.get("recurrence"))
                    or info["attendees"]
                    or (info["recurring"] and scope != "single")
                )
                if info["attendees"]:
                    preview["warning"] = "참석자에게 변경 알림이 전송될 수 있습니다."
                if info["recurring"]:
                    preview["scope"] = scope
                data = events.update_event(old["data"], args)
            else:
                preview["name"] = contacts.read_contact(old["data"])["name"]
                data = contacts.update_contact(old["data"], args)
        preview["changes"] = args

        def execute(_row):
            r = dav.put(href, url, data, etag)
            return "done", {
                **self.fields(kind, col, r),
                ("calendar_name" if cal else "addressbook_name"): col["name"],
            }

        return Plan(preview, execute, approval, invalidate=True)

    def account(self, p, alias):
        if alias not in self.mail or not p.permits("mail", alias):
            err = BridgeError(404, "unknown_account")
            err.accounts = sorted(a for a in self.mail if p.permits("mail", a))
            raise err
        return self.mail[alias]

    def message(self, alias, row):
        row = row.copy()
        handle = self.vault.seal(
            "message", alias, row.pop("box"), row.pop("validity"), row.pop("uid")
        )
        return {**row, "id": handle}

    def ref(self, alias, handle):
        acct, box, validity, uid = self.vault.unseal("message", handle)
        if alias != acct:
            raise BridgeError(404, "not_found")
        return box, validity, uid

    def read_mail(self, p, op, args):
        if op == "mail_accounts":
            caps = sorted(c for c in p.scopes if c.startswith("mail:"))
            if not caps:
                raise BridgeError(403, "insufficient_scope")
            return {
                "accounts": [
                    {"nickname": a, "capabilities": caps}
                    for a in self.mail
                    if p.permits("mail", a)
                ]
            }
        alias = args["account"]
        account = self.account(p, alias)
        if op == "mail_mailboxes":
            return {
                "mailboxes": [
                    {"id": self.vault.seal("box", alias, r["box"]), "name": r["name"]}
                    for r in account.mailboxes()
                ]
            }
        if op == "mail_get":
            return self.message(alias, account.get(*self.ref(alias, args["id"])))
        box = args.get("mailbox", "INBOX")
        if box != "INBOX":
            a, box = self.vault.unseal("box", box)
            if a != alias:
                raise BridgeError(404, "not_found")
        rows = account.search(
            box, args.get("query", ""), args.get("unread", False), args.get("limit", 30)
        )
        return {"messages": [self.message(alias, r) for r in rows]}

    def plan_mail(self, p, op, args):
        args = args.copy()
        alias = args.pop("account")
        account = self.account(p, alias)
        preview = {"account": alias}
        if op == "mail_mark_read":
            ref = self.ref(alias, args["id"])

            def mark(_row):
                account.mark_read(*ref)
                return "done", {"read": True}

            return Plan({**preview, "id": args["id"], "read": True}, mark)
        if op == "mail_forward":
            ref = self.ref(alias, args.pop("id"))

            def source():
                return account.get(*ref)

            original = source()
            preview["omitted_attachments"] = original["has_attachments"]
            if original["has_attachments"]:
                preview["warning"] = "첨부 및 내장 이미지는 전달되지 않습니다."
            args["subject"] = "Fwd: " + original["subject"]
            args["text"] = (
                args.get("text", "")
                + "\n\n--- Forwarded message ---\n"
                + "From: "
                + original["sender"]
                + "\nDate: "
                + str(original["date"])
                + "\n"
                + "To: "
                + ", ".join(original["to"])
                + "\nCc: "
                + ", ".join(original["cc"])
                + "\n"
                + "Subject: "
                + original["subject"]
                + "\n\n"
                + original["text"]
            )
        if not args["to"]:
            raise BridgeError(400, "invalid_recipients")
        account.validate(args)
        preview.update(args)

        def execute(row):
            if op == "mail_forward" and source() != original:
                raise BridgeError(412, "message_changed")
            return account.send(args, row["message_id"]), {}

        return Plan(preview, execute, True, alias)
