"""Single input contract for generated REST routes and MCP tools."""

from dataclasses import dataclass
from unicodedata import category, normalize
from typing import Literal
from pydantic import BaseModel, ConfigDict, create_model

from .errors import BridgeError, CALENDAR_REQUIRED


def require_creation_calendar(value: object) -> None:
    """Reject absent IDs and the reserved default marker before any side effects."""
    if isinstance(value, str):
        visible = "".join(
            c for c in normalize("NFKC", value) if category(c) != "Cf"
        ).strip()
        if visible and visible.casefold() != "default":
            return
    raise BridgeError(400, CALENDAR_REQUIRED)


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, allow_inf_nan=False)


class Phone(Strict):
    label: str
    number: str


class Email(Strict):
    label: str
    address: str


@dataclass(frozen=True)
class Operation:
    name: str
    verb: str
    path: str
    scopes: tuple[str, ...]
    model: type[BaseModel]
    description: str


OPS = {}


def define(name, verb, path, scope, description, required=None, optional=None):
    fields = {k: (t, ...) for k, t in (required or {}).items()}
    fields.update({k: (t, None) for k, t in (optional or {}).items()})
    model = create_model(name, __base__=Strict, **fields)
    OPS[name] = Operation(
        name, verb, "/api/v1" + path, tuple(scope.split()), model, description
    )


dry = {"dry_run": bool}
cal = {"calendar_id": str}
book = {"addressbook_id": str}
event = {"title": str, "start": str, "end": str}
event_options = {
    "timezone": str,
    "all_day": bool,
    "location": str,
    "notes": str,
    "recurrence": str,
    "reminders": list[int],
}
contact = {
    "family_name": str,
    "given_name": str,
    "phones": list[Phone],
    "emails": list[Email],
    "organization": str,
    "title": str,
    "notes": str,
    "birthday": str,
}
acc = {"account": str}
msg = {**acc, "id": str}
rcpts = {"cc": list[str], "bcc": list[str]}
key = {"idempotency_key": str}
patch = {"id": str, "etag": str}
define(
    "calendar_list_calendars",
    "GET",
    "/calendars",
    "calendar:read",
    "List allowed calendars.",
)
define(
    "calendar_list_events",
    "GET",
    "/events",
    "calendar:read",
    "Read events overlapping a half-open RFC3339 range of up to 62 days.",
    {"from": str, "to": str},
    {"calendars": list[str]},
)
define(
    "calendar_create_event",
    "POST",
    "/calendars/{calendar_id}/events",
    "calendar:write",
    "Create an event. Ask for a specific calendar and pass its ID from calendar_list_calendars. No default. Recurrence without COUNT or UNTIL requires web approval.",
    {**event, **key, **cal},
    {**event_options, **dry},
)
define(
    "calendar_update_event",
    "PATCH",
    "/calendars/{calendar_id}/events/{id}",
    "calendar:write",
    "Patch an event with ETag. Supply original occurrence_start for single or this_and_future.",
    patch,
    {
        **cal,
        **event,
        **event_options,
        **dry,
        "occurrence_start": str,
        "scope": Literal["single", "series", "this_and_future"],
    },
)
define(
    "contacts_addressbooks",
    "GET",
    "/contacts/addressbooks",
    "contacts:read",
    "List allowed address books.",
)
define(
    "contacts_search",
    "POST",
    "/contacts/search",
    "contacts:read",
    "Find contacts by search text.",
    {"query": str},
    {**book, "limit": int},
)
define(
    "contacts_get",
    "GET",
    "/contacts/addressbooks/{addressbook_id}/contacts/{id}",
    "contacts:read",
    "Read a contact and its ETag.",
    {"id": str},
    book,
)
define(
    "contacts_create",
    "POST",
    "/contacts/addressbooks/{addressbook_id}/contacts",
    "contacts:write",
    "Create a contact.",
    {**key, "name": str},
    {**book, **contact, **dry},
)
define(
    "contacts_update",
    "PATCH",
    "/contacts/addressbooks/{addressbook_id}/contacts/{id}",
    "contacts:write",
    "Patch a contact with ETag. Supplied phone/email arrays replace those fields.",
    patch,
    {**book, "name": str, **contact, **dry},
)
base = "/mail/accounts"
prefix = base + "/{account}"
define(
    "mail_accounts",
    "GET",
    base,
    "",
    "List mail account aliases and permitted capabilities.",
)
define(
    "mail_mailboxes",
    "GET",
    prefix + "/mailboxes",
    "mail:read",
    "List folders with opaque identifiers.",
    acc,
)
define(
    "mail_search",
    "POST",
    prefix + "/messages/search",
    "mail:read",
    "Search without marking read.",
    acc,
    {"query": str, "mailbox": str, "unread": bool, "limit": int},
)
define(
    "mail_get",
    "GET",
    prefix + "/messages/{id}",
    "mail:read",
    "Read a message without changing flags.",
    msg,
)
define(
    "mail_mark_read",
    "POST",
    prefix + "/messages/{id}/read",
    "mail:mark-read",
    "Mark only this message as read after briefing it.",
    msg,
    dry,
)
define(
    "mail_send",
    "POST",
    prefix + "/send",
    "mail:send",
    "Request human approval to send a new message.",
    {**key, **acc, "to": list[str], "subject": str, "text": str},
    {**rcpts, **dry, "html": str, "in_reply_to": str, "references": list[str]},
)
define(
    "mail_forward",
    "POST",
    prefix + "/messages/{id}/forward",
    "mail:read mail:send",
    "Request approval to forward the text of an existing message, without attachments.",
    {**msg, **key, "to": list[str]},
    {**rcpts, **dry, "text": str},
)
define(
    "request_status",
    "GET",
    "/requests/{request_id}",
    "",
    "Check a request owned by this client.",
    {"request_id": str},
)


# Metadata for clients only. New tools must opt in to read-only classification.
_READS = frozenset(
    {
        "calendar_list_calendars",
        "calendar_list_events",
        "contacts_addressbooks",
        "contacts_search",
        "contacts_get",
        "mail_accounts",
        "mail_mailboxes",
        "mail_search",
        "mail_get",
        "request_status",
    }
)


def _annotations(name: str) -> dict[str, bool]:
    read = name in _READS
    return {
        "readOnlyHint": read,
        # Updates may overwrite fields. Creates, sends and marking read are additive.
        "destructiveHint": not read
        and name
        not in {
            "calendar_create_event",
            "contacts_create",
            "mail_send",
            "mail_forward",
            "mail_mark_read",
        },
        # Deduplication records for other writes have a finite lifetime.
        "idempotentHint": read or name == "mail_mark_read",
        "openWorldHint": name not in {"mail_accounts", "request_status"},
    }


def tools(principal):
    return [
        {
            "name": op.name,
            "description": op.description,
            "inputSchema": op.model.model_json_schema(),
            "annotations": _annotations(op.name),
        }
        for op in OPS.values()
        if principal.scopes.issuperset(op.scopes)
        and (
            op.name != "mail_accounts"
            or any(s.startswith("mail:") for s in principal.scopes)
        )
    ]
