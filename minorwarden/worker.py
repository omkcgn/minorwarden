# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Background service: notifications, deadlines, summaries, cleanup."""
import logging
import os
import signal
import threading
from email.message import EmailMessage
from email.utils import formatdate, make_msgid

from . import config, core, db, transport
from .db import audit, count, now, setting, tx
from .filter import setup_log
from .i18n import _d, default, fmt_time

log = logging.getLogger("minorwarden")
MAX_TRIES = 12


def build(cfg, rcpt, subject, body):
    m = EmailMessage()
    m["From"] = f"Minorwarden <{cfg.notify_from}>"
    m["To"] = rcpt
    m["Subject"] = subject
    m["Date"] = formatdate(localtime=True)
    m["Message-ID"] = make_msgid(domain=cfg.notify_from.rsplit("@", 1)[-1])
    m["Auto-Submitted"] = "auto-generated"
    m["X-Auto-Response-Suppress"] = "All"
    m.set_content(body)
    return m.as_bytes()


def send_outbox(cfg, con):
    for r in con.execute("SELECT * FROM outbox WHERE next_try<=? AND tries<? ORDER BY id LIMIT 50",
                         (now(), MAX_TRIES)).fetchall():
        raw = build(cfg, r["rcpt"], r["subject"], r["body"])
        try:  # an empty envelope sender prevents notification loops
            if r["channel"] == "lmtp":
                transport.lmtp_deliver(cfg, "", r["rcpt"], raw)
            else:
                transport.smtp_send(cfg, "", [r["rcpt"]], raw)
        except (transport.TempFail, transport.PermFail) as e:
            log.error("notification failed rcpt=%s: %s", r["rcpt"], e)
            with tx(con):
                count(con, "notification_failed")
                con.execute("UPDATE outbox SET tries=tries+1, next_try=?, last_error=? WHERE id=?",
                            (now() + min(60 * 2 ** r["tries"], 21600), str(e)[:300], r["id"]))
            continue
        with tx(con):
            con.execute("DELETE FROM outbox WHERE id=?", (r["id"],))


def expire(cfg, con):
    for r in con.execute("SELECT m.*, u.username FROM messages m JOIN users u ON u.id=m.user_id "
                         "WHERE m.state='pending' AND m.expires_at<=?", (now(),)).fetchall():
        rcpts = ", ".join(x["address"] for x in core.message_rcpts(con, r["id"]))
        with tx(con):
            if con.execute("UPDATE messages SET state='expired', decided_at=?, decided_by='system' "
                           "WHERE id=? AND state='pending'", (now(), r["id"])).rowcount != 1:
                continue
            audit(con, "system", "Deadline passed", "deleted", r["username"], r["direction"],
                  r["from_addr"] or r["env_sender"], rcpts)
            if r["direction"] == "out":
                core.tell_child(con, {"username": r["username"]}, _d("Your message was not sent"), _d(
                    "Your message \"{subject}\" to {recipients} was not approved in time and has been deleted.",
                    subject=r["subject"] or _d("(no subject)"), recipients=rcpts))
        core.remove_body(cfg, r["id"])


def remind(cfg, con):
    for r in con.execute("SELECT m.*, u.username, u.label FROM messages m JOIN users u ON u.id=m.user_id WHERE "
                         "m.state='pending' AND m.reminded=0 AND u.reminder_hours>0 AND "
                         "m.expires_at<=?+u.reminder_hours*3600", (now(),)).fetchall():
        with tx(con):
            con.execute("UPDATE messages SET reminded=1 WHERE id=?", (r["id"],))
            core.tell_parents(con, {"id": r["user_id"]}, _d("Reminder: approval deadline is near"), _d(
                "Account: {account}\nSubject: {subject}\nExpires: {expires}\n\n{url}", account=r["username"], subject=r["subject"],
                expires=fmt_time(r["expires_at"], default()), url=f"{cfg.base_url}/message/{r['id']}"))


def digest(cfg, con):
    import datetime
    today = datetime.datetime.now()
    due = today.replace(hour=int(setting(con, "digest_hour")), minute=0, second=0, microsecond=0)
    if today < due:
        return
    for u in con.execute("SELECT * FROM users WHERE notify_mode IN ('digest','both') AND last_digest<?",
                         (int(due.timestamp()),)).fetchall():
        rows = con.execute("SELECT * FROM messages WHERE user_id=? AND state='pending' ORDER BY expires_at",
                           (u["id"],)).fetchall()
        with tx(con):
            con.execute("UPDATE users SET last_digest=? WHERE id=?", (now(), u["id"]))
            if rows:
                lines = [_d("- {direction}, {time}, {sender}: {subject} (expires {expires})",
                            direction=_d("Outgoing" if r["direction"] == "out" else "Incoming"),
                            time=fmt_time(r["created_at"], default()), sender=r["from_addr"] or r["env_sender"],
                            subject=r["subject"] or _d("(no subject)"), expires=fmt_time(r["expires_at"], default())) for r in rows]
                core.tell_parents(con, u, _d("Daily summary: {n} waiting messages", n=len(rows)),
                                  _d("Account: {account}", account=u["username"]) + "\n\n" + "\n".join(lines) + f"\n\n{cfg.base_url}/")


def clean(cfg, con):
    with tx(con):
        # An interrupted approval is never repeated automatically.
        n = con.execute("UPDATE messages SET state='pending', decided_at=NULL, decided_by=NULL, last_error="
                        "'The approval was interrupted. Please check whether the message has already arrived.' "
                        "WHERE state='releasing' AND decided_at<?", (now() - 900,)).rowcount
        if n:
            count(con, "release_failed")
        for d in ("send", "recv"):
            for r in con.execute(f"SELECT c.id, c.email, u.username FROM contacts c JOIN users u ON u.id=c.user_id "
                                 f"WHERE c.{d}_until IS NOT NULL AND c.{d}_until<=?", (now(),)).fetchall():
                con.execute(f"UPDATE contacts SET {d}_until=NULL, updated_at=?, updated_by='system' WHERE id=?",
                            (now(), r["id"]))
                audit(con, "system", "Temporary permission ended", "ok", r["username"],
                      "out" if d == "send" else "in", recipients=r["email"])
        old = now() - int(setting(con, "log_retention_days")) * 86400
        con.execute("DELETE FROM messages WHERE state NOT IN ('pending','releasing') AND decided_at<?", (old,))
        con.execute("DELETE FROM audit WHERE at<?", (old,))
        con.execute("DELETE FROM dispatches WHERE at<?", (now() - 30 * 86400,))
        con.execute("DELETE FROM login_failures WHERE at<?", (now() - 86400,))
        con.execute("DELETE FROM web_sessions WHERE created_at<?", (now() - 86400,))
        con.execute("DELETE FROM outbox WHERE tries>=? AND created_at<?", (MAX_TRIES, now() - 14 * 86400))
    live = {r[0] for r in con.execute("SELECT id FROM messages WHERE state IN ('pending','releasing')")}
    for f in os.listdir(cfg.spool):
        path = os.path.join(cfg.spool, f)
        if f.removesuffix(".eml") not in live and os.stat(path).st_mtime < now() - 3600:
            os.unlink(path)


def run_once(cfg, con):
    for job in (send_outbox, expire, remind, digest, clean):
        try:
            job(cfg, con)
        except Exception:
            log.exception("worker job %s failed", job.__name__)
            with tx(con):
                count(con, "cleanup_failed" if job in (expire, clean) else "worker_failed")
    with tx(con):
        con.execute("INSERT INTO settings VALUES('worker_seen',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    (str(now()),))


def main():
    cfg = config.load()
    setup_log(cfg, "worker")
    stop = threading.Event()
    for s in (signal.SIGTERM, signal.SIGINT):
        signal.signal(s, lambda *_: stop.set())
    log.info("worker started")
    while not stop.is_set():
        try:
            con = db.connect(cfg)
            try:
                run_once(cfg, con)
            finally:
                con.close()
        except Exception:
            log.exception("worker cycle failed")
        stop.wait(15)


if __name__ == "__main__":
    main()
