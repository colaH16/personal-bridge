"""Cross-worker admission control. All deadlines use the database clock."""

import uuid
from contextlib import contextmanager
from importlib.resources import files
import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from .errors import BridgeError

PUBLIC_RESULT = {"calendar_id", "addressbook_id", "id", "etag", "read"}


def view(r):
    return {
        "request_id": str(r["id"]),
        "state": r["state"],
        "expires_at": r["expires_at"].isoformat(),
        **(r.get("result") or {}),
    }


class Store:
    def __init__(self, dsn):
        self.dsn = dsn

    @contextmanager
    def transaction(self):
        try:
            with psycopg.connect(
                self.dsn,
                connect_timeout=4,
                row_factory=dict_row,
                options="-c statement_timeout=5000 -c lock_timeout=3000",
            ) as db:
                yield db
        except psycopg.Error:
            raise BridgeError(503, "state_unavailable") from None

    def migrate(self):
        with self.transaction() as db:
            db.execute(files("bridge").joinpath("schema.sql").read_text())

    def revision(self):
        with self.transaction() as db:
            return db.execute(
                "SELECT revision FROM bridge_generation WHERE singleton"
            ).fetchone()["revision"]

    def lookup(self, subject, op, dedup, fp):
        with self.transaction() as db:
            r = db.execute(
                "SELECT * FROM bridge_requests WHERE dedup=%s AND subject=%s AND operation=%s",
                (dedup, subject, op),
            ).fetchone()
            if r and r["fingerprint"] != fp:
                raise BridgeError(409, "key_reused")
            return view(r) if r else None

    def reserve(self, subject, op, dedup, fp, *, approval, account=None, count=None):
        rid = uuid.uuid4()
        with self.transaction() as db:
            # PATCH validates the live ETag before reserve. Only coalesce
            # outstanding edits; completed or rejected plans can be revisited.
            if op in ("calendar_update_event", "contacts_update"):
                db.execute(
                    """UPDATE bridge_requests SET dedup='prior/' || id::text
                    WHERE dedup=%s AND state NOT IN ('pending','running','unknown')""",
                    (dedup,),
                )
            r = db.execute(
                """INSERT INTO bridge_requests
                (id,subject,operation,dedup,fingerprint,state,account,recipients,message_id,expires_at,lease_until)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,now()+interval '10 minutes',now()+interval '10 minutes')
                ON CONFLICT(dedup) DO NOTHING RETURNING *""",
                (
                    rid,
                    subject,
                    op,
                    dedup,
                    fp,
                    "pending" if approval else "running",
                    account,
                    count,
                    f"<{rid.hex}@personal-bridge.invalid>" if account else None,
                ),
            ).fetchone()
            if r:
                return r, True
            r = db.execute(
                "SELECT * FROM bridge_requests WHERE dedup=%s", (dedup,)
            ).fetchone()
            if (
                not r
                or r["fingerprint"] != fp
                or r["subject"] != subject
                or r["operation"] != op
            ):
                raise BridgeError(409, "key_reused")
            return r, False

    def status(self, subject, rid):
        with self.transaction() as db:
            r = db.execute(
                "SELECT * FROM bridge_requests WHERE id=%s AND subject=%s",
                (rid, subject),
            ).fetchone()
            if not r:
                raise BridgeError(404, "not_found")
            return view(r)

    def inbox(self):
        with self.transaction() as db:
            return db.execute("""SELECT * FROM bridge_requests
                WHERE state IN ('pending','unknown') AND expires_at>now()
                ORDER BY created_at DESC LIMIT 200""").fetchall()

    def transition(self, rid, fp, decision):
        transitions = {
            "approve": ("pending", "running"),
            "reject": ("pending", "rejected"),
            "confirmed_sent": ("unknown", "confirmed_sent"),
            "confirmed_failed": ("unknown", "confirmed_failed"),
        }
        if decision not in transitions:
            raise BridgeError(400, "invalid_decision")
        src, dst = transitions[decision]
        with self.transaction() as db:
            r = db.execute(
                """UPDATE bridge_requests SET state=%s,lease_until=now()+interval '10 minutes',
                   expires_at=now()+interval '30 days'
                   WHERE id=%s AND fingerprint=%s AND state=%s AND expires_at>clock_timestamp() RETURNING *""",
                (dst, rid, fp, src),
            ).fetchone()
            if not r:
                raise BridgeError(409, "request_not_actionable")
            return r

    def finish(self, rid, state, result=None, *, invalidate=False):
        # Never persist provider payloads or names.
        safe = {k: v for k, v in (result or {}).items() if k in PUBLIC_RESULT}
        with self.transaction() as db:
            r = db.execute(
                """UPDATE bridge_requests SET state=%s,result=%s,
                 expires_at=now()+make_interval(days=>%s)
                 WHERE id=%s AND state='running' RETURNING *""",
                (state, Jsonb(safe), 90 if state == "unknown" else 30, rid),
            ).fetchone()
            if not r:
                raise BridgeError(409, "outcome_unresolved")
            if r["account"]:
                db.execute(
                    "INSERT INTO bridge_audit(account,recipients,outcome) VALUES (%s,%s,%s)",
                    (r["account"], r["recipients"], state),
                )
            if invalidate:
                db.execute(
                    "UPDATE bridge_generation SET revision=revision+1 WHERE singleton"
                )
            return {**view(r), **(result or {})}

    def cleanup(self):
        with self.transaction() as db:
            db.execute(
                "UPDATE bridge_requests SET state='expired',expires_at=now()+interval '30 days' WHERE state='pending' AND expires_at<=now()"
            )
            # A lost worker may already have handed off the operation. Never replay it.
            lost = db.execute("""UPDATE bridge_requests SET state='unknown',expires_at=now()+interval '90 days'
                WHERE state='running' AND lease_until<=now() RETURNING account,recipients""").fetchall()
            if lost:
                db.execute(
                    "UPDATE bridge_generation SET revision=revision+1 WHERE singleton"
                )
                for r in lost:
                    if r["account"]:
                        db.execute(
                            "INSERT INTO bridge_audit(account,recipients,outcome) VALUES (%s,%s,'unknown')",
                            (r["account"], r["recipients"]),
                        )
            db.execute(
                "DELETE FROM bridge_requests WHERE expires_at<=now() AND state NOT IN ('pending','running')"
            )
            db.execute(
                "DELETE FROM bridge_audit WHERE occurred_at<=now()-interval '30 days'"
            )


if __name__ == "__main__":
    import os

    Store(os.environ["DATABASE_URL"]).migrate()
