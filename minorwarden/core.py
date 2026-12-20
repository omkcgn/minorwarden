# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Application logic. Filter, web interface, CLI and worker only use these functions."""
import base64
import hashlib
import json
import logging
import os
import re
import secrets
from dataclasses import dataclass
from email import policy as epolicy
from email.parser import BytesHeaderParser
from email.utils import make_msgid

from . import disclaimer, policy, transport
from .db import audit, count, now, setting, tx
from .i18n import _, _d, default, fmt_time
from .mime import MimeError, clean_address, header_text, normalise, single_from
from .transport import PermFail, TempFail

log = logging.getLogger("minorwarden")

REASONS = {
    "unknown_recipient": "Recipient is not approved",
    "sender_mismatch": "Sender address does not belong to the account",
    "no_disclaimer": "Notice cannot be added (signed, encrypted or malformed)",
    "unknown_sender": "Sender is not approved",
    "unverified_sender": "The sender's identity is not sufficiently proven",
    "ambiguous_from": "Sender is missing or ambiguous",
    "not_scanned": "Message could not be scanned for malware",
    "malware": "Refused by the spam and virus filter",
}
DENIED = "denied"
HOLD_OUT = """Outgoing message for the account {name} ({account}) is waiting for your approval.

Sender:     {sender}
Recipients: {recipients}
Subject:    {subject}
Time:       {time}
Reason:     {reason}
Expires:    {expires}

Review and decide:
{url}"""
HOLD_IN = HOLD_OUT.replace("Outgoing", "Incoming", 1)


class Refused(Exception):
    """The action is not permitted; the text is meant for people."""


class Forbidden(Refused):
    pass


@dataclass
class Actor:
    name: str
    admin: bool = False
    user_ids: frozenset = frozenset()

    def need(self, user_id):
        if not self.admin and user_id not in self.user_ids:
            raise Forbidden(_("No permission for this account"))


SYSTEM = Actor("system", True)


# ---------------------------------------------------------------- Helpers
def get_user(con, username):
    return con.execute("SELECT * FROM users WHERE username=?", (username,)).fetchone()


def addresses(con, user):
    return {user["username"].lower()} | {
        r[0].lower() for r in con.execute("SELECT address FROM user_addresses WHERE user_id=?", (user["id"],))}


def _headers(raw):
    return BytesHeaderParser(policy=epolicy.compat32).parsebytes(raw[:raw.find(b"\n\n") + 2] if b"\n\n" in raw else raw)


def _hash(text):
    return hashlib.sha256(text.encode("utf-8", "surrogateescape")).hexdigest()


def _path(cfg, mid):
    if not re.fullmatch(r"[A-Z2-7]{26}", mid):
        raise Refused(_("Message not found"))
    return os.path.join(cfg.spool, mid + ".eml")


def _store(cfg, raw):
    mid = base64.b32encode(secrets.token_bytes(16)).decode().rstrip("=")
    path = _path(cfg, mid)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(raw)
        fh.flush()
        os.fsync(fh.fileno())
    dfd = os.open(cfg.spool, os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)
    return mid


def remove_body(cfg, mid):
    try:
        os.unlink(_path(cfg, mid))
    except FileNotFoundError:
        pass


def read_body(cfg, row):
    try:
        with open(_path(cfg, row["id"]), "rb") as fh:
            raw = fh.read()
    except FileNotFoundError:
        raise Refused(_("The message no longer exists")) from None
    if hashlib.sha256(raw).hexdigest() != row["sha256"]:
        raise Refused(_("The stored message was altered and will not be delivered"))
    return raw


def queue_mail(con, channel, rcpt, subject, body):
    con.execute("INSERT INTO outbox(channel,rcpt,subject,body,created_at,next_try) VALUES(?,?,?,?,?,?)",
                (channel, rcpt, subject, body, now(), now()))


def tell_child(con, user, subject, body):
    queue_mail(con, "lmtp", user["username"], subject, body)


def tell_parents(con, user, subject, body):
    for r in con.execute("SELECT address FROM notify_addresses WHERE user_id=?", (user["id"],)):
        queue_mail(con, "smtp", r[0], subject, body)


# ---------------------------------------------------------------- Acceptance
def _hold(cfg, con, user, direction, dedup, raw, env_sender, from_addr, subject, reasons, rcpts, auth=None):
    ttl = user["out_ttl_hours" if direction == "out" else "in_ttl_hours"] * 3600
    mid = _store(cfg, raw)
    try:
        with tx(con):
            con.execute(
                "INSERT INTO messages(id,direction,user_id,state,dedup,env_sender,from_addr,subject,reasons,"
                "auth,size,sha256,created_at,expires_at) VALUES(?,?,?,'pending',?,?,?,?,?,?,?,?,?,?)",
                (mid, direction, user["id"], dedup, env_sender, from_addr, subject, json.dumps(reasons),
                 json.dumps(auth or {}), len(raw), hashlib.sha256(raw).hexdigest(), now(), now() + ttl))
            con.executemany("INSERT INTO message_rcpts VALUES(?,?,?)", [(mid, a, v) for a, v in rcpts])
            listed = ", ".join(a for a, _ in rcpts)
            why = "; ".join(REASONS[r] for r in reasons)
            audit(con, "system", "held", "ok", user["username"], direction,
                  from_addr or env_sender, listed, why)
            title = subject or _d("(no subject)")
            if user["notify_mode"] in ("instant", "both"):
                tell_parents(con, user, _d("Outgoing message is waiting for approval" if direction == "out" else
                                           "Incoming message is waiting for approval"), _d(
                    HOLD_OUT if direction == "out" else HOLD_IN, name=user["label"] or user["username"],
                    account=user["username"], sender=from_addr or env_sender or _d("(unknown)"), recipients=listed,
                    subject=title, time=fmt_time(now(), default()), reason="; ".join(_d(REASONS[r]) for r in reasons),
                    expires=fmt_time(now() + ttl, default()), url=f"{cfg.base_url}/message/{mid}"))
            if direction == "out":
                tell_child(con, user, _d("Your message is waiting for approval"), _d(
                    "Your message \"{subject}\" to {recipients} has not been sent yet.\nYour parents have to "
                    "approve it first. You do not need to do anything else.", subject=title, recipients=listed))
            elif user["child_notice_in"]:
                tell_child(con, user, _d("A message to you is being checked"),
                           _d("A new message to you will be looked at by your parents first."))
    except BaseException:
        remove_body(cfg, mid)
        raise
    log.info("held direction=%s user=%s id=%s reasons=%s", direction, user["username"], mid, ",".join(reasons))
    return mid


def _seen(con, dedup):
    return con.execute("SELECT 1 FROM messages WHERE dedup=?", (dedup,)).fetchone() or \
        con.execute("SELECT 1 FROM dispatches WHERE dedup=? AND state='sent'", (dedup,)).fetchone()


def _blocked(con, user, direction, dedup, env_sender, from_addr, subject, rcpts, detail, raw):
    """Blocked: store nothing, only write the log."""
    with tx(con):
        con.execute(
            "INSERT INTO messages(id,direction,user_id,state,dedup,env_sender,from_addr,subject,reasons,size,"
            "sha256,created_at,expires_at,decided_at,decided_by) VALUES(?,?,?,'blocked',?,?,?,?,?,?,'',?,?,?,'system')",
            (base64.b32encode(secrets.token_bytes(16)).decode().rstrip("="), direction, user["id"], dedup,
             env_sender, from_addr, subject, json.dumps([DENIED]), len(raw), now(), now(), now()))
        audit(con, "system", "blocked", "not delivered", user["username"], direction,
              from_addr or env_sender, ", ".join(rcpts), detail)
        if direction == "out":
            tell_child(con, user, _d("Your message was not sent"), _d(
                "Your message \"{subject}\" was not sent because at least one recipient is blocked: {recipients}.\n"
                "Please talk to your parents about it.", subject=subject or _d("(no subject)"), recipients=detail))
        if setting(con, "notify_admin_on_block") == "1":
            tell_parents(con, user, _d("Message was not delivered because of a block"), _d(
                "Account: {account}\nSender: {sender}\nRecipients: {recipients}\nSubject: {subject}\nTime: {time}",
                account=user["username"], sender=from_addr or env_sender, recipients=", ".join(rcpts), subject=subject,
                time=fmt_time(now(), default())))


def _finalise_out(con, user, raw, with_disclaimer):
    raw = disclaimer.prepare(raw, user["disclaimer"]) if with_disclaimer else disclaimer.strip_only(raw)
    msgid = str(_headers(raw).get("Message-ID", "")).strip()
    if not msgid:
        msgid = make_msgid(domain=user["username"].rsplit("@", 1)[-1])
        raw = b"Message-ID: " + msgid.encode() + b"\n" + raw
    return raw, msgid


def _send_out(cfg, con, user, dedup, env_sender, from_addr, rcpts, raw, with_disclaimer=True):
    raw, msgid = _finalise_out(con, user, raw, with_disclaimer)
    with tx(con):
        con.execute("INSERT INTO dispatches VALUES(?,?,?,?,'sending',?) ON CONFLICT(dedup) DO UPDATE SET at=excluded.at",
                    (dedup, user["id"], _hash(msgid), from_addr, now()))
    reply = transport.smtp_send(cfg, env_sender, rcpts, raw)
    with tx(con):
        con.execute("UPDATE dispatches SET state='sent' WHERE dedup=?", (dedup,))
    return reply


def process_outgoing(cfg, con, sasl_user, env_sender, rcpts, queue_id, raw):
    """Message from a protected account identified by its SMTP login."""
    user = get_user(con, sasl_user)
    if not sasl_user or not user:
        raise TempFail(f"no Minorwarden account for SMTP login {sasl_user!r}")
    raw = normalise(raw)
    rcpts = list(dict.fromkeys(r.strip().lower() for r in rcpts))
    if not rcpts:
        raise TempFail(_("No recipients given"))
    dedup = _hash("\0".join(["out", user["username"], queue_id, *sorted(rcpts)])) + hashlib.sha256(raw).hexdigest()[:16]
    if _seen(con, dedup):
        return "duplicate"
    msg = _headers(raw)
    from_addr, subject = single_from(msg) or "", header_text(msg, "Subject")
    if not user["enabled"]:  # disabled, but Postfix does not know yet
        _send_out(cfg, con, user, dedup, env_sender, from_addr, rcpts, raw, False)
        return "passed"
    verdicts = [(r, policy.check(con, user, r, "send")) for r in rcpts]
    denied = [r for r, v in verdicts if v == policy.DENY]
    if denied:
        _blocked(con, user, "out", dedup, env_sender, from_addr, subject, rcpts, ", ".join(denied), raw)
        return "blocked"
    own, reasons = addresses(con, user), []
    if any(v != policy.ALLOW for _, v in verdicts):
        reasons.append("unknown_recipient")
    if from_addr not in own or (env_sender and env_sender.lower() not in own):
        reasons.append("sender_mismatch")
    try:
        disclaimer.prepare(raw, user["disclaimer"])
    except Exception as e:  # any failure leads to holding, never to sending
        if not isinstance(e, MimeError):
            log.exception("disclaimer: unexpected error")
        with tx(con):
            count(con, "disclaimer_failed")
        log.warning("disclaimer failed user=%s queue=%s: %s", user["username"], queue_id, e)
        reasons.append("no_disclaimer")
    if reasons:
        _hold(cfg, con, user, "out", dedup, raw, env_sender, from_addr, subject, reasons, verdicts)
        return "held"
    try:
        _send_out(cfg, con, user, dedup, env_sender, from_addr, rcpts, raw)
    except PermFail as e:
        with tx(con):
            con.execute("UPDATE dispatches SET state='sent' WHERE dedup=?", (dedup,))
            audit(con, "system", "Send", "refused by the mail server", user["username"], "out",
                  from_addr, ", ".join(rcpts), str(e))
            tell_child(con, user, _d("Your message could not be sent"), _d(
                "Your message \"{subject}\" was refused by the mail server:\n{error}", subject=subject, error=e))
        return "refused"
    return "sent"


def _local_proof(con, meta, from_addr, msg):
    """Proof for local senders: SMTP login or a submission by Minorwarden itself."""
    if meta.get("sasl_user"):
        ok = meta["sasl_user"].lower() == from_addr
        return ok, "signed in locally" if ok else "local login does not match the sender"
    if meta.get("client_ip") in ("127.0.0.1", "::1"):
        row = con.execute("SELECT 1 FROM dispatches WHERE msgid_hash=? AND from_addr=? AND at>?",
                          (_hash(str(msg.get("Message-ID", "")).strip()), from_addr, now() - 7 * 86400)).fetchone()
        if row:
            return True, "local account checked by Minorwarden"
    return None, ""


def _own_bounce(con, user, meta, raw):
    """Locally generated bounce for a message that Minorwarden has sent."""
    if meta.get("sender") or meta.get("sasl_user") or meta.get("client_ip") not in ("", "127.0.0.1", "unknown"):
        return False
    if _headers(raw).get_content_type() != "multipart/report":
        return False
    ids = re.findall(rb"(?im)^Message-ID:\s*(<[^>\s]+>)", raw)
    return any(con.execute("SELECT 1 FROM dispatches WHERE msgid_hash=? AND user_id=?",
                           (_hash(i.decode("utf-8", "surrogateescape")), user["id"])).fetchone() for i in ids)


def process_incoming(cfg, con, meta, raw):
    """Message to a protected mailbox; one call per recipient."""
    rcpt = meta["recipient"].lower()
    user = get_user(con, rcpt)
    if not user:
        raise TempFail(f"no Minorwarden account for mailbox {rcpt}")
    raw = normalise(raw)
    dedup = _hash("\0".join(["in", user["username"], meta["queue_id"]])) + hashlib.sha256(raw).hexdigest()[:16]
    if _seen(con, dedup):
        return "duplicate"

    def deliver():
        transport.lmtp_deliver(cfg, meta["sender"], user["username"], raw)
        with tx(con):
            con.execute("INSERT OR REPLACE INTO dispatches VALUES(?,?,'','','sent',?)", (dedup, user["id"], now()))
        return "delivered"

    if not user["enabled"] or _own_bounce(con, user, meta, raw):
        return deliver()
    msg = _headers(raw)
    from_addr, subject = single_from(msg) or "", header_text(msg, "Subject")
    seen_as = [a for a in {from_addr, meta["sender"].lower()} if a]
    if any(policy.check(con, user, a, "recv") == policy.DENY for a in seen_as):
        _blocked(con, user, "in", dedup, meta["sender"], from_addr, subject, [rcpt], "Sender blocked", raw)
        return "blocked"
    reasons, auth = [], {"checked": True}
    try:
        scan = transport.scan(cfg, raw, meta)
    except TempFail as e:
        log.warning("scan failed queue=%s: %s", meta["queue_id"], e)
        scan = None
    if scan is None or "CLAM_VIRUS_FAIL" in scan["symbols"] or len(raw) > cfg.scan_limit:
        reasons.append("not_scanned")
    if scan and (scan.get("action") == "reject" or "CLAM_VIRUS" in scan["symbols"]):
        reasons.append("malware")
    verdict = policy.APPROVAL
    if not from_addr:
        reasons.append("ambiguous_from")
    else:
        ok, text = _local_proof(con, meta, from_addr, msg)
        if ok is None:
            ok, text = policy.authenticated(scan or {}, from_addr, meta["sender"])
        auth.update(ok=ok, text=text)
        verdict = policy.check(con, user, from_addr, "recv")
        if verdict != policy.ALLOW:
            reasons.append("unknown_sender")
        if not ok:
            reasons.append("unverified_sender")
    if scan:
        auth.update(action=scan.get("action"), score=scan.get("score"), symbols=sorted(
            s for s in scan["symbols"] if re.match(r"(R_SPF|R_DKIM|DMARC|ARC_|CLAM|PHISH)", s)))
    auth.update(client_ip=meta.get("client_ip", ""), reply_to=header_text(msg, "Reply-To"),
                display=header_text(msg, "From"))
    if not reasons:
        try:
            return deliver()
        except PermFail as e:
            raise TempFail(str(e)) from e
    _hold(cfg, con, user, "in", dedup, raw, meta["sender"], from_addr, subject, reasons, [(rcpt, verdict)], auth)
    return "held"


# ---------------------------------------------------------------- Decisions
def get_message(con, actor, mid):
    row = con.execute("SELECT m.*, u.username, u.label FROM messages m JOIN users u ON u.id=m.user_id "
                      "WHERE m.id=?", (mid,)).fetchone()
    if not row or (not actor.admin and row["user_id"] not in actor.user_ids):
        raise Forbidden(_("Message not found"))
    return row


def message_rcpts(con, mid):
    return con.execute("SELECT * FROM message_rcpts WHERE message_id=?", (mid,)).fetchall()


def _claim(con, actor, mid, direction, state):
    """Exactly one call wins; all others get a clear message."""
    row = get_message(con, actor, mid)
    if direction and row["direction"] != direction:
        raise Refused(_("Wrong message direction"))
    if row["state"] == "pending" and row["expires_at"] <= now():
        raise Refused(_("The deadline has passed; the message will be deleted"))
    cur = con.execute("UPDATE messages SET state=?, decided_at=?, decided_by=? WHERE id=? AND state='pending' "
                      "AND expires_at>?", (state, now(), actor.name, mid, now()))
    if cur.rowcount != 1:
        raise Refused(_("This message has already been handled"))
    return row


def _unclaim(con, mid, error):
    with tx(con):
        con.execute("UPDATE messages SET state='pending', decided_at=NULL, decided_by=NULL, last_error=? "
                    "WHERE id=? AND state='releasing'", (error, mid))
        count(con, "release_failed")


def _finish(cfg, con, actor, row, action, result, rcpts, detail, grants):
    with tx(con):
        con.execute("UPDATE messages SET state='released', last_error='' WHERE id=?", (row["id"],))
        audit(con, actor.name, action, result, row["username"], row["direction"],
              row["from_addr"] or row["env_sender"], ", ".join(rcpts), detail)
    remove_body(cfg, row["id"])
    if grants:  # separate: an error here must not undo the delivery that already took place
        try:
            with tx(con):
                user = con.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
                for email, fields in grants.items():
                    _write_contact(con, actor, user, email, fields)
        except Refused as e:
            raise Refused(_("The message was delivered, but the contact was not saved: {error}", error=e)) from e


def approve_outgoing(cfg, con, actor, mid, allow_send=(), allow_both=(), reply_days=0, without_disclaimer=False):
    rcpts = [r["address"] for r in message_rcpts(con, mid)]
    allow_send, allow_both = {a.lower() for a in allow_send}, {a.lower() for a in allow_both}
    if not (allow_send | allow_both) <= set(rcpts):
        raise Refused(_("Only recipients of this message can be approved"))
    reply_days = _days(reply_days)
    row = get_message(con, actor, mid)
    user = con.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
    denied = [r for r in rcpts if policy.check(con, user, r, "send") == policy.DENY]
    if denied:
        raise Refused(_("Blocked in the meantime: {list}. Please remove the block first.", list=", ".join(denied)))
    if reply_days or allow_both:
        d = [r for r in (rcpts if reply_days else allow_both) if policy.check(con, user, r, "recv") == policy.DENY]
        if d:
            raise Refused(_("Blocked for receiving: {list}. Please remove the block first.", list=", ".join(d)))
    unmodifiable = "no_disclaimer" in json.loads(row["reasons"])
    if unmodifiable and not without_disclaimer:
        raise Refused(_("The notice cannot be added. Sending without the notice must be confirmed explicitly."))
    raw = read_body(cfg, row)
    with tx(con):
        _claim(con, actor, mid, "out", "releasing")
    try:
        _send_out(cfg, con, user, row["dedup"], row["env_sender"], row["from_addr"], rcpts, raw, not unmodifiable)
    except BaseException as e:
        _unclaim(con, mid, str(e)[:300])
        log.error("release failed id=%s: %s", mid, e)
        if isinstance(e, (TempFail, PermFail, MimeError)):
            raise Refused(_("Sending failed, the message is still waiting: {error}", error=e)) from e
        raise
    grants = {}
    for a in rcpts:
        f = {}
        if a in allow_send | allow_both:
            f.update(send_perm="ALLOW", active=1)
        if a in allow_both:
            f.update(recv_perm="ALLOW")
        elif reply_days:
            f.update(recv_until=now() + reply_days * 86400, active=1)
        if f:
            grants[a] = f
    detail = "sent without the notice" if unmodifiable else ""
    _finish(cfg, con, actor, row, "Sending approved", "sent", rcpts, detail, grants)


def approve_incoming(cfg, con, actor, mid, grant="once", days=0):
    """grant: once | receive | both | temporary"""
    if grant not in ("once", "receive", "both", "temporary"):
        raise Refused(_("Unknown type of approval"))
    row = get_message(con, actor, mid)
    user = con.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
    if "malware" in json.loads(row["reasons"]):
        raise Refused(_("Messages refused by the spam and virus filter cannot be delivered"))
    for a in {row["from_addr"], row["env_sender"].lower()} - {""}:
        if policy.check(con, user, a, "recv") == policy.DENY:
            raise Refused(_("The sender is blocked. Please remove the block first."))
    if grant != "once" and not row["from_addr"]:
        raise Refused(_("Without an unambiguous sender, the message can only be delivered once"))
    if grant == "both" and policy.check(con, user, row["from_addr"], "send") == policy.DENY:
        raise Refused(_("The contact is blocked for sending. Please remove the block first."))
    days = _days(days)
    if grant == "temporary" and not days:
        raise Refused(_("Please enter a duration"))
    raw = read_body(cfg, row)
    with tx(con):
        _claim(con, actor, mid, "in", "releasing")
    try:
        transport.lmtp_deliver(cfg, row["env_sender"], user["username"], raw)
    except BaseException as e:
        _unclaim(con, mid, str(e)[:300])
        log.error("release failed id=%s: %s", mid, e)
        if isinstance(e, (TempFail, PermFail)):
            raise Refused(_("Delivery failed, the message is still waiting: {error}", error=e)) from e
        raise
    fields = {"receive": {"recv_perm": "ALLOW", "active": 1},
              "both": {"recv_perm": "ALLOW", "send_perm": "ALLOW", "active": 1},
              "temporary": {"recv_until": now() + days * 86400, "active": 1}}.get(grant)
    _finish(cfg, con, actor, row, "Delivery approved", "delivered", [user["username"]], "",
            {row["from_addr"]: fields} if fields else {})


def reject(cfg, con, actor, mid, delete=False, block=None):
    """Reject (the child is told about its own messages), delete, or block the sender."""
    with tx(con):
        row = _claim(con, actor, mid, "in" if block else None, "deleted" if delete else "rejected")
        user = con.execute("SELECT * FROM users WHERE id=?", (row["user_id"],)).fetchone()
        rcpts = ", ".join(r["address"] for r in message_rcpts(con, mid))
        audit(con, actor.name, "deleted" if delete else "rejected", "ok", row["username"], row["direction"],
              row["from_addr"] or row["env_sender"], rcpts)
        if block:
            target = row["from_addr"] or row["env_sender"].lower()
            if not target:
                raise Refused(_("There is no sender to block"))
            fields = {"recv_perm": "DENY", "recv_until": None, "active": 1}
            if block == "both":
                fields.update(send_perm="DENY", send_until=None)
            _write_contact(con, actor, user, target, fields)
        if row["direction"] == "out" and not delete:
            tell_child(con, user, _d("Your message was not approved"), _d(
                "Your message \"{subject}\" to {recipients} was not approved and has not been sent.\nPlease talk to "
                "your parents about it.", subject=row["subject"] or _d("(no subject)"), recipients=rcpts))
    remove_body(cfg, mid)


# ---------------------------------------------------------------- Contacts
CONTACT_FIELDS = ("first_name", "last_name", "display_name", "organisation", "category_id", "notes",
                  "send_perm", "recv_perm", "send_until", "recv_until", "active")
PERMS = ("ALLOW", "APPROVAL_REQUIRED", "DENY")


def _days(value):
    try:
        days = int(value or 0)
    except (TypeError, ValueError):
        raise Refused(_("Invalid duration")) from None
    if not 0 <= days <= 3650:
        raise Refused(_("Invalid duration"))
    return days


def _write_contact(con, actor, user, email, fields):
    actor.need(user["id"])
    try:
        email = clean_address(email, allow_domain=True)
    except ValueError as e:
        raise Refused(str(e)) from None
    for k, v in fields.items():
        if k not in CONTACT_FIELDS:
            raise Refused(_("Unknown field"))
        if k.endswith("_perm") and v not in PERMS:
            raise Refused(_("Invalid permission"))
        if isinstance(v, str) and len(v) > 2000:
            raise Refused(_("Text is too long"))
    if email.startswith("@") and not user["allow_domains"] and (
            "ALLOW" in (fields.get("send_perm"), fields.get("recv_perm"))
            or fields.get("send_until") or fields.get("recv_until")):
        raise Refused(_("Domain-wide permissions are disabled for this account"))
    old = con.execute("SELECT * FROM contacts WHERE user_id=? AND email=?", (user["id"], email)).fetchone()
    if old:
        sets = ", ".join(f"{k}=?" for k in fields)
        con.execute(f"UPDATE contacts SET {sets + ', ' if sets else ''}updated_at=?, updated_by=? WHERE id=?",
                    (*fields.values(), now(), actor.name, old["id"]))
        cid = old["id"]
    else:
        cols = ["user_id", "email", "created_at", "created_by", "updated_at", "updated_by", *fields]
        cid = con.execute(f"INSERT INTO contacts({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                          (user["id"], email, now(), actor.name, now(), actor.name, *fields.values())).lastrowid
    new = con.execute("SELECT * FROM contacts WHERE id=?", (cid,)).fetchone()
    show = lambda r, k: fmt_time(r[k], "en") if k.endswith("_until") and r and r[k] else (r[k] if r else "-")
    changes = [f"{k}: {show(old, k)} -> {show(new, k)}" for k in
               ("send_perm", "recv_perm", "send_until", "recv_until", "active") if not old or old[k] != new[k]]
    if changes or not old:
        audit(con, actor.name, "Contact changed" if old else "Contact created", "ok", user["username"],
              recipients=email, detail="; ".join(changes))
    return cid


def save_contact(con, actor, user, email, **fields):
    with tx(con):
        return _write_contact(con, actor, user, email, fields)


def delete_contact(con, actor, user, contact_id):
    actor.need(user["id"])
    with tx(con):
        row = con.execute("SELECT * FROM contacts WHERE id=? AND user_id=?", (contact_id, user["id"])).fetchone()
        if not row:
            raise Refused(_("Contact not found"))
        con.execute("DELETE FROM contacts WHERE id=?", (contact_id,))
        audit(con, actor.name, "Contact removed", "ok", user["username"], recipients=row["email"])


# ---------------------------------------------------------------- Accounts
def trigger_sync(cfg):
    with open(cfg.trigger, "w", encoding="ascii") as fh:
        fh.write(str(now()))


def save_user(cfg, con, actor, username, **fields):
    """Creates or changes a protected account. Only administrators may change the protection."""
    try:
        username = clean_address(username)
        addr = [clean_address(a) for a in fields.pop("addresses", []) if a.strip()] if "addresses" in fields else None
        notify = [clean_address(a) for a in fields.pop("notify", []) if a.strip()] if "notify" in fields else None
    except ValueError as e:
        raise Refused(str(e)) from None
    allowed = {"label", "enabled", "disclaimer", "out_ttl_hours", "in_ttl_hours", "reminder_hours",
               "notify_mode", "child_notice_in", "allow_domains"}
    if set(fields) - allowed:
        raise Refused(_("Unknown field"))
    for key in ("out_ttl_hours", "in_ttl_hours"):
        if key in fields and not 1 <= int(fields[key]) <= 2160:
            raise Refused(_("The deadline must be between 1 and 2160 hours"))
    if "disclaimer" in fields and not fields["disclaimer"].strip():
        raise Refused(_("The notice text must not be empty"))
    old = get_user(con, username)
    if old:
        actor.need(old["id"])
    if not actor.admin and (not old or addr is not None or
                            ("enabled" in fields and bool(fields["enabled"]) != bool(old["enabled"]))):
        raise Forbidden(_("Only administrators may create accounts or change the protection"))
    with tx(con):
        if not old:
            fields.setdefault("disclaimer", _d(disclaimer.DEFAULT_NOTICE))
            cols = ["username", "created_at", *fields]
            con.execute(f"INSERT INTO users({','.join(cols)}) VALUES({','.join('?' * len(cols))})",
                        (username, now(), *fields.values()))
        elif fields:
            con.execute(f"UPDATE users SET {', '.join(k + '=?' for k in fields)} WHERE id=?",
                        (*fields.values(), old["id"]))
        user = get_user(con, username)
        if addr is not None:
            con.execute("DELETE FROM user_addresses WHERE user_id=?", (user["id"],))
            for a in set(addr) - {username}:
                if con.execute("SELECT 1 FROM user_addresses WHERE address=?", (a,)).fetchone() or get_user(con, a):
                    raise Refused(_("{address} already belongs to another protected account", address=a))
                con.execute("INSERT INTO user_addresses VALUES(?,?)", (user["id"], a))
        if notify is not None:
            con.execute("DELETE FROM notify_addresses WHERE user_id=?", (user["id"],))
            con.executemany("INSERT INTO notify_addresses VALUES(?,?)", [(user["id"], a) for a in set(notify)])
        clash = con.execute("SELECT n.address FROM notify_addresses n WHERE n.address IN "
                            "(SELECT username FROM users UNION SELECT address FROM user_addresses)").fetchone()
        if clash:
            raise Refused(_("{address} is a protected account and cannot receive parent notifications",
                            address=clash[0]))
        if user["enabled"] and not con.execute("SELECT 1 FROM notify_addresses WHERE user_id=?",
                                               (user["id"],)).fetchone():
            raise Refused(_("At least one notification address is needed before protection can be enabled"))
        changed = sorted(k for k in fields if not old or old[k] != user[k])
        audit(con, actor.name, "Account changed" if old else "Account created", "ok", username,
              detail=", ".join(f"{k}={user[k]}" if k != "disclaimer" else "disclaimer" for k in changed))
    trigger_sync(cfg)
    return user


def effective(contact, direction):
    """For display: effective permission including temporary ones."""
    return policy._effective(contact, direction, now())
