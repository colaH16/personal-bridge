"""One policy and approval state machine shared by all transports."""

from datetime import datetime, UTC
import secrets
import threading
import time
from uuid import UUID
from pydantic import ValidationError
from .contracts import OPS, tools, require_creation_calendar
from .security import canonical
from .store import view
from .errors import BridgeError


def as_uuid(value):
    try:
        return UUID(value)
    except ValueError:
        raise BridgeError(404, "not_found") from None


class Bridge:
    tools = staticmethod(tools)

    def __init__(self, providers, store, notify):
        self.providers = providers
        self.vault = providers.vault
        self.store = store
        self.notify = notify
        self.pending = {}
        self.cache = {}
        self.lock = threading.RLock()

    def sweep(self):
        self.store.cleanup()
        with self.lock:
            now = datetime.now(UTC)
            self.pending = {k: v for k, v in self.pending.items() if v[0] > now}
            self.cache = {
                k: v for k, v in self.cache.items() if time.monotonic() - v[0] < 900
            }

    def read(self, p, op, args):
        key = self.vault.fingerprint(
            "cache", p.name, sorted(p.scopes), p.access, op, args
        )
        for _ in range(2):
            rev = self.store.revision()
            with self.lock:
                hit = self.cache.get(key)
                if hit and hit[1] != rev:
                    hit = None
                if hit and time.monotonic() - hit[0] < 60:
                    return hit[2]
            try:
                result = self.providers.read_dav(p, op, args)
            except BridgeError as e:
                if (
                    e.status not in (502, 503, 504)
                    or not hit
                    or time.monotonic() - hit[0] >= 900
                ):
                    raise
                if self.store.revision() == rev:
                    return {**hit[2], "stale": True}
                continue
            if self.store.revision() != rev:
                continue
            result.update(fetched_at=datetime.now(UTC).isoformat(), stale=False)
            size = len(canonical(result))
            if size > 1048576:
                raise BridgeError(413, "narrow_search")
            with self.lock:
                while self.cache and (
                    len(self.cache) >= 256
                    or sum(entry[3] for entry in self.cache.values()) + size
                    > 16 * 1024**2
                ):
                    self.cache.pop(next(iter(self.cache)))
                self.cache[key] = (time.monotonic(), rev, result, size)
            return result
        raise BridgeError(503, "view_changed")

    def call(self, p, name, arguments):
        op = OPS.get(name)
        if op is None:
            raise BridgeError(404, "unknown_operation")
        p.require(*op.scopes)
        if name == "calendar_create_event":
            require_creation_calendar(
                arguments.get("calendar_id") if isinstance(arguments, dict) else None
            )
        try:
            args = op.model.model_validate(arguments).model_dump(exclude_unset=True)
        except (ValidationError, ValueError):
            raise BridgeError(400, "invalid_arguments") from None
        if name == "request_status":
            return self.store.status(
                self.vault.fingerprint("subject", p.name, sorted(p.scopes), p.access),
                as_uuid(args["request_id"]),
            )
        if "dry_run" not in op.model.model_fields:
            return (
                self.providers.read_mail(p, name, args)
                if name.startswith("mail_")
                else self.read(p, name, args)
            )
        dry = args.pop("dry_run", False)
        if name == "mail_mark_read":
            plan = self.providers.plan_mail(p, name, args)
            if dry:
                return {"preview": plan.preview, "approval_required": False}
            return plan.execute(None)[1]
        id_key = args.pop("idempotency_key", None)
        if id_key is not None and (not id_key.strip() or len(id_key) > 256):
            raise BridgeError(400, "invalid_key")
        for k in ("calendar_id", "addressbook_id"):
            if args.get(k) == "default":
                args.pop(k)
        fp = self.vault.fingerprint("payload", name, args)
        key = self.vault.fingerprint(
            "key", p.name, name, args.get("account"), id_key or fp
        )
        subject = self.vault.fingerprint("subject", p.name, sorted(p.scopes), p.access)
        if not dry and id_key is not None:
            prev = self.store.lookup(subject, name, key, fp)
            if prev:
                return prev
        if name.startswith("mail_"):
            plan = self.providers.plan_mail(p, name, args)
        else:
            plan = self.providers.plan_dav(p, name, args, key)
        if dry:
            return {"preview": plan.preview, "approval_required": plan.approval}
        if len(canonical(plan.preview)) > 1024**2:
            raise BridgeError(413, "preview_too_large")
        p.require(*op.scopes)
        count = (
            sum(len(args.get(k, [])) for k in ("to", "cc", "bcc"))
            if plan.account
            else None
        )
        with self.lock:
            if plan.approval and len(self.pending) >= 32:
                raise BridgeError(503, "approval_queue_full")
            row, new = self.store.reserve(
                subject,
                name,
                key,
                fp,
                approval=plan.approval,
                account=plan.account,
                count=count,
            )
            if not new:
                return view(row)
            if plan.approval:
                self.pending[row["id"]] = (
                    row["expires_at"],
                    plan,
                    p,
                    secrets.token_hex(32),
                    fp,
                )
        if not plan.approval:
            return self._execute(row, plan)
        try:
            self.notify()
        except Exception:
            # Do not lose or duplicate the request if the notification was unavailable.
            return {**view(row), "notification": "unconfirmed"}
        return view(row)

    def _execute(self, row, plan):
        try:
            state, result = plan.execute(row)
        except BridgeError as e:
            self.store.finish(
                row["id"],
                "unknown" if e.status >= 500 else "failed",
                invalidate=plan.invalidate,
            )
            raise
        except Exception:
            self.store.finish(row["id"], "unknown", invalidate=plan.invalidate)
            raise BridgeError(502, "outcome_unresolved") from None
        return self.store.finish(row["id"], state, result, invalidate=plan.invalidate)

    def inbox(self):
        items = []
        for row in self.store.inbox():
            if row["state"] == "pending":
                with self.lock:
                    pending = self.pending.get(row["id"])
                if not pending:
                    continue
                _, plan, p, nonce, _ = pending
                preview = {"client": p.name, **plan.preview}
            else:
                nonce = row["fingerprint"]
                preview = {
                    "operation": row["operation"],
                    "account": row["account"],
                    "message_id": row["message_id"],
                }
            items.append(
                {
                    "id": str(row["id"]),
                    "action": row["operation"],
                    "preview": preview,
                    "created_at": row["created_at"].isoformat(),
                    "expires_at": row["expires_at"].isoformat(),
                    "fingerprint": nonce,
                    "state": row["state"],
                }
            )
        return items

    def decide(self, request_id, decision, fingerprint):
        rid = as_uuid(request_id)
        if decision in ("confirmed_sent", "confirmed_failed"):
            return view(self.store.transition(rid, fingerprint, decision))
        with self.lock:
            item = self.pending.get(rid)
            if not item or not secrets.compare_digest(item[3], fingerprint):
                raise BridgeError(409, "request_not_actionable")
            _, plan, p, _, fp = item
            if decision == "approve":
                p.require()
            data = self.store.status(
                self.vault.fingerprint("subject", p.name, sorted(p.scopes), p.access),
                rid,
            )
            if data["state"] != "pending":
                raise BridgeError(409, "request_not_actionable")
            row = self.store.transition(rid, fp, decision)
            del self.pending[rid]
        if decision == "reject":
            return view(row)
        return self._execute(row, plan)
