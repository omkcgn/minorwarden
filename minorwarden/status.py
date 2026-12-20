# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""System status for dashboard, CLI and monitoring."""
import json
import os
import socket

from .db import now
from .i18n import _

SYNC = {
    "never": "The Postfix sync has not run yet",
    "bad_name": "Invalid account name skipped",
    "no_mailbox": "{user} is not an active mailbox; protection not set up",
    "alias_ignored": "Minorwarden ignores the mail server's forwarding for {user}",
    "failed": "Sync failed, existing protection stays in place: {error}",
}


def collect(cfg, con, actor=None):
    where, args = "", []
    if actor and not actor.admin:
        ids = sorted(actor.user_ids) or [-1]
        where, args = f" AND user_id IN ({','.join('?' * len(ids))})", ids
    q = lambda sql: con.execute(sql, args).fetchone()[0]
    problems = []
    try:
        with open(cfg.sync_status, encoding="utf-8") as fh:
            sync = json.load(fh)
        found = [_(SYNC[code], **kw) for code, kw in sync["errors"] + sync["warnings"]]
    except (OSError, ValueError, KeyError, TypeError):  # missing or written by another version
        sync = {"active": [], "errors": [], "warnings": []}
        found = [_(SYNC["never"])]
    problems += found
    wanted = {r[0].lower() for r in con.execute("SELECT username FROM users WHERE enabled=1")}
    for u in sorted(wanted - set(sync["active"])):
        problems.append(_("Protection for {user} is not yet effective in Postfix", user=u))
    seen = con.execute("SELECT value FROM settings WHERE key='worker_seen'").fetchone()
    if not seen or int(seen[0]) < now() - 180:
        problems.append(_("Background service is not responding"))
    for name, target in (("Dovecot", cfg.lmtp_socket), ("Postfix", (cfg.smtp_host, cfg.smtp_port))):
        s = socket.socket(socket.AF_UNIX if isinstance(target, str) else socket.AF_INET)
        s.settimeout(3)
        try:
            s.connect(target)
        except OSError:
            problems.append(_("Minorwarden cannot reach {name}", name=name))
        finally:
            s.close()
    counters = {r["name"]: (r["value"], r["last_at"]) for r in con.execute("SELECT * FROM counters")}
    labels = {"disclaimer_failed": "Notice could not be added", "release_failed": "Approval failed",
              "notification_failed": "Notification failed", "cleanup_failed": "Cleanup failed",
              "worker_failed": "Background task failed"}
    for k in ("release_failed", "notification_failed", "cleanup_failed", "worker_failed"):
        if k in counters and counters[k][1] > now() - 3600:
            problems.append(_("{problem} (within the last hour)", problem=_(labels[k])))
    st = os.statvfs(cfg.state_dir)
    if st.f_bavail * st.f_frsize < 1 << 30:
        problems.append(_("Less than 1 GB of disk space left"))
    oldest = q("SELECT min(created_at) FROM messages WHERE state='pending'" + where)
    return {"users": q("SELECT count(*) FROM users WHERE enabled=1" + where.replace("user_id", "id")),
            "pending_in": q("SELECT count(*) FROM messages WHERE state='pending' AND direction='in'" + where),
            "pending_out": q("SELECT count(*) FROM messages WHERE state='pending' AND direction='out'" + where),
            "allowed": q(f"SELECT count(*) FROM contacts WHERE active=1 AND (send_perm='ALLOW' OR recv_perm='ALLOW' "
                         f"OR send_until>{now()} OR recv_until>{now()})" + where),
            "oldest_age": now() - oldest if oldest else 0,
            "counters": {k: v[0] for k, v in counters.items()},
            "active": sync["active"], "problems": problems}
