# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Test environment: temporary data directory, simulated transports, no real mail."""
import contextlib
import logging
import os
import shutil
import tempfile
import unittest
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from unittest import mock

from werkzeug.wrappers import Response

from minorwarden import config, core, db, i18n, transport, worker

if not hasattr(Response, "text"):  # Werkzeug 2.0 (Ubuntu 22.04)
    Response.text = property(lambda r: r.get_data(as_text=True))

KID, KID2, MUM = "child@test.example", "child2@test.example", "mum@parents.example"
OK_SCAN = {"action": "no action", "score": 0, "symbols": {"DMARC_POLICY_ALLOW": {"options": ["x", "none"]}}}


def eml(frm=KID, to="gran@family.example", subject="Hello", text="Good day", **headers):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = frm, to, subject, headers.pop("msgid", "<m1@x.example>")
    for k, v in headers.items():
        m[k.replace("_", "-")] = v
    if text is not None:
        m.set_content(text)
    return m


def parsed(raw):
    return BytesParser(policy=policy.default).parsebytes(raw)


class Base(unittest.TestCase):
    def setUp(self):
        logging.getLogger("minorwarden").handlers[:] = [logging.NullHandler()]
        logging.getLogger("minorwarden").propagate = False
        self.dir = tempfile.mkdtemp(prefix="mgtest-")
        self.addCleanup(shutil.rmtree, self.dir)
        self.cfg = config.Config(state_dir=self.dir, sync_status=self.dir + "/status.json", cookie_secure=False, language="en",
                                 base_url="https://mg.example", notify_from="minorwarden@test.example")
        i18n.set_default("en")
        i18n.use(None)
        db.init(self.cfg)
        self.con = db.connect(self.cfg)
        self.addCleanup(self.con.close)
        self.actor = core.Actor("admin", True)
        for k in (KID, KID2):
            core.save_user(self.cfg, self.con, self.actor, k, notify=[MUM], enabled=1)
        self.user, self.user2 = core.get_user(self.con, KID), core.get_user(self.con, KID2)
        self.smtp, self.lmtp, self.q = [], [], 0
        self.scan_result = OK_SCAN
        for name, fn in (("smtp_send", self._smtp), ("lmtp_deliver", self._lmtp), ("scan", self._scan)):
            p = mock.patch.object(transport, name, fn)
            p.start()
            self.addCleanup(p.stop)
        self.fail_smtp = self.fail_lmtp = None

    def _smtp(self, cfg, sender, rcpts, raw):
        if self.fail_smtp:
            raise self.fail_smtp
        self.smtp.append((sender, rcpts, raw))

    def _lmtp(self, cfg, sender, rcpt, raw):
        if self.fail_lmtp:
            raise self.fail_lmtp
        self.lmtp.append((sender, rcpt, raw))

    def _scan(self, cfg, raw, meta):
        if isinstance(self.scan_result, Exception):
            raise self.scan_result
        return self.scan_result

    def allow(self, email, user=None, **f):
        core.save_contact(self.con, self.actor, user or self.user, email, **(f or {"send_perm": "ALLOW", "recv_perm": "ALLOW"}))

    def out(self, msg=None, rcpts=("gran@family.example",), sender=KID, login=KID, q=None):
        self.q += 1
        raw = msg if isinstance(msg, bytes) else (msg or eml()).as_bytes()
        return core.process_outgoing(self.cfg, self.con, login, sender, list(rcpts), q or f"Q{self.q}", raw)

    def inc(self, frm="friend@school.example", sender=None, rcpt=KID, q=None, msg=None, **meta):
        self.q += 1
        raw = msg if isinstance(msg, bytes) else (msg or eml(frm, rcpt)).as_bytes()
        m = {"recipient": rcpt, "sender": frm if sender is None else sender, "sasl_user": "", "queue_id": q or f"Q{self.q}",
             "client_ip": "203.0.113.5", "helo": "h", "hostname": "", **meta}
        return core.process_incoming(self.cfg, self.con, m, raw)

    def pending(self, d=None):
        return self.con.execute("SELECT * FROM messages WHERE state='pending' AND (? IS NULL OR direction=?) "
                                "ORDER BY rowid", (d, d)).fetchall()

    def state(self, mid):
        return self.con.execute("SELECT state FROM messages WHERE id=?", (mid,)).fetchone()[0]

    def files(self):
        return os.listdir(self.cfg.spool)

    def outbox(self, channel=None):
        return self.con.execute("SELECT * FROM outbox WHERE ? IS NULL OR channel=?", (channel, channel)).fetchall()

    @contextlib.contextmanager
    def later(self, seconds):
        real = db.now
        with contextlib.ExitStack() as st:
            for mod in (db, core, worker, __import__("minorwarden.policy", fromlist=["x"])):
                st.enter_context(mock.patch.object(mod, "now", lambda: real() + seconds))
            yield
