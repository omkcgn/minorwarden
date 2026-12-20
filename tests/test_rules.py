# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
import json
import threading

from minorwarden import core, csvio, db, policy, worker
from minorwarden.transport import PermFail, TempFail, without_verdicts

from .base import KID, KID2, MUM, Base, eml, parsed

MARK = "Notice from the legal guardians"


class Outgoing(Base):
    def test_known_recipient_sent_with_disclaimer(self):
        self.allow("gran@family.example")
        self.assertEqual(self.out(), "sent")
        self.assertIn(MARK, parsed(self.smtp[0][2]).get_content())
        self.assertEqual(self.files(), [])  # nothing is stored in addition

    def test_unknown_recipient_held(self):
        self.assertEqual(self.out(), "held")
        self.assertEqual(self.smtp, [])
        mail = self.outbox("smtp")[0]
        self.assertEqual(mail["rcpt"], MUM)
        self.assertIn("/message/" + self.pending()[0]["id"], mail["body"])
        self.assertNotIn("Good day", mail["body"])
        self.assertEqual(self.outbox("lmtp")[0]["rcpt"], KID)

    def test_several_known(self):
        self.allow("a@x.example"); self.allow("b@x.example")
        self.out(rcpts=["a@x.example", "b@x.example"])
        self.assertEqual(self.smtp[0][1], ["a@x.example", "b@x.example"])

    def test_mixed_holds_everything(self):
        self.allow("a@x.example")
        self.assertEqual(self.out(rcpts=["a@x.example", "new@x.example"]), "held")
        self.assertEqual(self.smtp, [])

    def test_unknown_bcc(self):
        self.allow("gran@family.example")
        self.assertEqual(self.out(eml(), rcpts=["gran@family.example", "geheim@x.example"]), "held")
        self.assertIn("geheim@x.example", self.outbox("smtp")[0]["body"])

    def test_denied_recipient_blocks_all(self):
        self.allow("a@x.example"); self.allow("boese@x.example", send_perm="DENY")
        self.assertEqual(self.out(rcpts=["a@x.example", "boese@x.example"]), "blocked")
        self.assertEqual((self.smtp, self.files()), ([], []))

    def test_approve_once(self):
        self.out(); mid = self.pending()[0]["id"]
        core.approve_outgoing(self.cfg, self.con, self.actor, mid)
        self.assertEqual((len(self.smtp), self.state(mid), self.files()), (1, "released", []))
        self.assertIn(MARK, parsed(self.smtp[0][2]).get_content())
        self.assertEqual(self.out(eml(msgid="<2@x>")), "held")

    def test_approve_permanent(self):
        self.out()
        core.approve_outgoing(self.cfg, self.con, self.actor, self.pending()[0]["id"], allow_send=["gran@family.example"])
        self.assertEqual(self.out(eml(msgid="<2@x>")), "sent")
        self.assertEqual(self.inc("gran@family.example"), "held")  # permission to send does not permit receiving

    def test_approve_only_message_recipients(self):
        self.out()
        with self.assertRaises(core.Refused):
            core.approve_outgoing(self.cfg, self.con, self.actor, self.pending()[0]["id"], allow_send=["stranger@x.example"])

    def test_replies_window(self):
        self.out()
        core.approve_outgoing(self.cfg, self.con, self.actor, self.pending()[0]["id"], reply_days=7)
        self.assertEqual(self.inc("gran@family.example"), "delivered")
        self.assertEqual(self.out(eml(msgid="<2@x>")), "held")  # sending still needs approval
        with self.later(8 * 86400):
            self.assertEqual(self.inc("gran@family.example"), "held")

    def test_approve_both(self):
        self.out()
        core.approve_outgoing(self.cfg, self.con, self.actor, self.pending()[0]["id"], allow_both=["gran@family.example"])
        self.assertEqual((self.inc("gran@family.example"), self.out(eml(msgid="<2@x>"))), ("delivered", "sent"))

    def test_reject_informs_child(self):
        self.out(); mid = self.pending()[0]["id"]
        core.reject(self.cfg, self.con, self.actor, mid)
        self.assertEqual((self.state(mid), self.files(), self.smtp), ("rejected", [], []))
        self.assertIn("not approved", self.outbox("lmtp")[-1]["body"])

    def test_alternative_sender_held(self):
        self.allow("gran@family.example")
        for msg, sender in ((eml("mum@parents.example"), KID), (eml(), "stranger@x.example"),
                            (eml().as_bytes().replace(b"From: ", b"From: x@y.example\nFrom: ", 1), KID)):
            self.assertEqual(self.out(msg, sender=sender), "held")
        self.assertIn("sender_mismatch", self.pending()[0]["reasons"])

    def test_own_alias_allowed(self):
        self.allow("gran@family.example")
        core.save_user(self.cfg, self.con, self.actor, KID, addresses=["spitzname@test.example"])
        self.assertEqual(self.out(eml("spitzname@test.example"), sender="spitzname@test.example"), "sent")

    def test_double_approval_race(self):
        self.out(); mid = self.pending()[0]["id"]
        results, gate = [], threading.Barrier(6)

        def go():
            con = db.connect(self.cfg)
            gate.wait()
            try:
                core.approve_outgoing(self.cfg, con, self.actor, mid); results.append("ok")
            except core.Refused:
                results.append("refused")
            con.close()
        ts = [threading.Thread(target=go) for _ in range(6)]
        [t.start() for t in ts]; [t.join() for t in ts]
        self.assertEqual((results.count("ok"), len(self.smtp)), (1, 1))

    def test_release_failure_keeps_message(self):
        self.out(); mid = self.pending()[0]["id"]
        for err in (TempFail("gone"), PermFail("554 nein")):
            self.fail_smtp = err
            with self.assertRaises(core.Refused):
                core.approve_outgoing(self.cfg, self.con, self.actor, mid, allow_send=["gran@family.example"])
            self.assertEqual((self.state(mid), len(self.files())), ("pending", 1))
        self.assertEqual(policy.check(self.con, self.user, "gran@family.example", "send"), "APPROVAL_REQUIRED")
        self.fail_smtp = None
        core.approve_outgoing(self.cfg, self.con, self.actor, mid)
        self.assertEqual(len(self.smtp), 1)

    def test_missing_or_tampered_file(self):
        self.out(); m = self.pending()[0]
        path = core._path(self.cfg, m["id"])
        with open(path, "ab") as fh:
            fh.write(b"x")
        with self.assertRaises(core.Refused):
            core.approve_outgoing(self.cfg, self.con, self.actor, m["id"])
        core.remove_body(self.cfg, m["id"])
        with self.assertRaises(core.Refused):
            core.approve_outgoing(self.cfg, self.con, self.actor, m["id"])
        self.assertEqual(self.smtp, [])

    def test_retry_is_idempotent(self):
        self.assertEqual((self.out(q="A"), self.out(q="A")), ("held", "duplicate"))
        self.allow("gran@family.example")
        self.assertEqual((self.out(q="B"), self.out(q="B"), len(self.smtp)), ("sent", "duplicate", 1))

    def test_unknown_login_or_tempfail(self):
        for login in ("", "stranger@test.example"):
            with self.assertRaises(TempFail):
                self.out(login=login)
        self.allow("gran@family.example"); self.fail_smtp = TempFail("x")
        with self.assertRaises(TempFail):
            self.out()

    def test_temporary_send(self):
        self.allow("gran@family.example", send_until=db.now() + 3600)
        self.assertEqual(self.out(), "sent")
        with self.later(7200):
            self.assertEqual(self.out(eml(msgid="<2@x>")), "held")
            worker.clean(self.cfg, self.con)
        self.assertIsNone(self.con.execute("SELECT send_until FROM contacts").fetchone()[0])

    def test_lifted_by_nobody(self):
        """A block added after holding prevents the approval."""
        self.out(); self.allow("gran@family.example", send_perm="DENY")
        with self.assertRaises(core.Refused):
            core.approve_outgoing(self.cfg, self.con, self.actor, self.pending()[0]["id"])


class Incoming(Base):
    def test_allowed_sender(self):
        self.allow("friend@school.example")
        self.assertEqual(self.inc(), "delivered")
        self.assertEqual((self.lmtp[0][1], self.outbox(), self.files()), (KID, [], []))

    def test_unknown_sender_held_no_reply(self):
        self.assertEqual(self.inc(), "held")
        self.assertEqual({r["rcpt"] for r in self.outbox()}, {MUM})  # neither sender nor child

    def test_child_notice_optional(self):
        core.save_user(self.cfg, self.con, self.actor, KID, child_notice_in=1)
        self.inc()
        self.assertEqual(self.outbox("lmtp")[0]["rcpt"], KID)

    def test_blocked_sender(self):
        self.allow("friend@school.example", recv_perm="DENY")
        self.assertEqual(self.inc(), "blocked")
        self.assertEqual(self.inc("andere@x.example", sender="friend@school.example"), "blocked")
        self.assertEqual((self.lmtp, self.outbox(), self.files()), ([], [], []))

    def test_spoofed_sender(self):
        self.allow("friend@school.example")
        for sym in ({}, {"R_SPF_ALLOW": {"options": ["+mx"]}}, {"R_DKIM_ALLOW": {"options": ["boese.example:s=a"]}},
                    {"DMARC_POLICY_SOFTFAIL": {}, "R_DKIM_ALLOW": {"options": ["school.example:s=a"]}}):
            self.scan_result = {"action": "no action", "symbols": sym}
            self.assertEqual(self.inc(sender="x@boese.example"), "held", sym)
        self.assertIn("unverified_sender", self.pending()[0]["reasons"])

    def test_no_dmarc_but_aligned(self):
        self.allow("friend@school.example")
        for sym, sender in (({"R_DKIM_ALLOW": {"options": ["school.example:s=a"]}}, "bounce@liste.example"),
                            ({"R_SPF_ALLOW": {"options": ["+mx"]}}, "friend@school.example")):
            self.scan_result = {"action": "no action", "symbols": {"DMARC_NA": {}, **sym}}
            self.assertEqual(self.inc(sender=sender), "delivered")

    def test_forged_headers_ignored(self):
        self.allow("friend@school.example")
        self.scan_result = {"action": "no action", "symbols": {}}
        m = eml("friend@school.example", KID, Authentication_Results="mx; dmarc=pass",
                X_Spamd_Result="default: False; DMARC_POLICY_ALLOW(-0.5)[school.example]", Reply_To="x@boese.example")
        self.assertEqual(self.inc(msg=m), "held")

    def test_malware(self):
        self.allow("friend@school.example")
        self.scan_result = {"action": "reject", "symbols": {"CLAM_VIRUS": {}, "DMARC_POLICY_ALLOW": {}}}
        self.assertEqual(self.inc(), "held")
        with self.assertRaises(core.Refused):
            core.approve_incoming(self.cfg, self.con, self.actor, self.pending()[0]["id"])
        self.assertEqual(self.lmtp, [])

    def test_second_scan_ignores_first_verdict(self):
        raw = (b"X-Spam: Yes\r\nx-spamd-result: default: True [11/15]\r\n\tSYMBOL(1.0)\r\nFrom: a@b.example\r\n"
               b"X-Spamming: bleibt\r\nSubject: X\r\n\r\nX-Spam: Yes im Text\r\n")
        self.assertEqual(without_verdicts(raw), b"From: a@b.example\nX-Spamming: bleibt\nSubject: X\n\nX-Spam: Yes im Text\n")
        self.assertEqual(without_verdicts(b"X-Spam: Yes\n\nText"), b"\n\nText")

    def test_scanner_down(self):
        self.allow("friend@school.example")
        for r in (TempFail("x"), {"action": "no action", "symbols": {"CLAM_VIRUS_FAIL": {}, "DMARC_POLICY_ALLOW": {}}}):
            self.scan_result = r
            self.assertEqual(self.inc(), "held")

    def test_ambiguous_from(self):
        base = eml("friend@school.example", KID).as_bytes()
        self.allow("friend@school.example")
        for raw in (base.replace(b"From: ", b"From: a@b.example\nFrom: ", 1),
                    base.replace(b"From: friend@school.example", b"From: friend@school.example, x@y.example"),
                    base.replace(b"From: friend@school.example", b"From: <friend@school.example> <x@y.example>"),
                    base.replace(b"From: friend@school.example\n", b"")):
            self.assertEqual(self.inc(msg=raw), "held")
            self.assertIn("ambiguous_from", self.pending()[-1]["reasons"])
        raw = base.replace(b"From: friend@school.example", b'From: "friend@school.example" <x@boese.example>')
        self.assertEqual(self.inc(msg=raw), "held")

    def approve(self, **kw):
        self.inc(); mid = self.pending()[0]["id"]
        core.approve_incoming(self.cfg, self.con, self.actor, mid, **kw)
        return mid

    def test_approve_variants(self):
        self.approve()
        self.assertEqual((len(self.lmtp), self.inc()), (1, "held"))
        core.reject(self.cfg, self.con, self.actor, self.pending()[0]["id"], delete=True)
        self.approve(grant="temporary", days=2)
        self.assertEqual(self.inc(), "delivered")
        with self.later(3 * 86400):
            self.assertEqual(self.inc(), "held")
            core.reject(self.cfg, self.con, self.actor, self.pending()[0]["id"])
            self.approve(grant="receive")
            self.assertEqual(self.inc(), "delivered")
            self.assertEqual(self.out(rcpts=["friend@school.example"]), "held")

    def test_approve_both(self):
        self.approve(grant="both")
        self.assertEqual((self.inc(), self.out(rcpts=["friend@school.example"])), ("delivered", "sent"))

    def test_original_bytes_preserved(self):
        m = eml("friend@school.example", KID); m.add_attachment(bytes(range(256)), maintype="application", subtype="x", filename="ü.bin")
        raw = m.as_bytes()
        self.inc(msg=raw)
        core.approve_incoming(self.cfg, self.con, self.actor, self.pending()[0]["id"])
        self.assertEqual(self.lmtp[0][2], raw)

    def test_block_sender(self):
        self.inc()
        core.reject(self.cfg, self.con, self.actor, self.pending()[0]["id"], block="both")
        self.assertEqual((self.inc(), self.out(rcpts=["friend@school.example"])), ("blocked", "blocked"))

    def test_deny_beats_temporary(self):
        self.allow("friend@school.example", recv_perm="DENY", recv_until=db.now() + 9999)
        self.assertEqual(self.inc(), "blocked")

    def test_duplicate_delivery(self):
        self.allow("friend@school.example")
        self.assertEqual((self.inc(q="A"), self.inc(q="A"), len(self.lmtp)), ("delivered", "duplicate", 1))

    def test_per_recipient(self):
        self.allow("friend@school.example")
        self.assertEqual((self.inc(q="A", rcpt=KID), self.inc(q="A", rcpt=KID2)), ("delivered", "held"))

    def test_two_protected_users(self):
        """Both rule sets apply one after the other; the identity is proven locally."""
        self.scan_result = {"action": "no action", "symbols": {}}
        self.assertEqual(self.out(rcpts=[KID2]), "held")
        self.allow(KID2); self.assertEqual(self.out(rcpts=[KID2]), "sent")
        raw = self.smtp[0][2]
        local = dict(frm=KID, rcpt=KID2, msg=raw, client_ip="127.0.0.1")
        self.assertEqual(self.inc(**local), "held")
        self.allow(KID, self.user2)
        self.assertEqual(self.inc(**local), "delivered")
        self.assertEqual(self.inc(**{**local, "client_ip": "203.0.113.5"}), "held")  # same ID from outside

    def test_local_login(self):
        self.scan_result = {"action": "no action", "symbols": {}}
        self.allow("vater@test.example")
        self.assertEqual(self.inc("vater@test.example", sasl_user="vater@test.example"), "delivered")
        self.assertEqual(self.inc("vater@test.example", sasl_user="jemand@test.example"), "held")

    def test_own_bounce(self):
        self.allow("gran@family.example"); self.out()
        mk = lambda mid: (b"From: MAILER-DAEMON@mx\nTo: k\nContent-Type: multipart/report; boundary=b\n\n--b\n\nx\n--b\n"
                          b"Content-Type: message/rfc822\n\nMessage-ID: " + mid + b"\n\nx\n--b--\n")
        self.assertEqual(self.inc(msg=mk(b"<m1@x.example>"), sender="", client_ip=""), "delivered")
        self.assertEqual(self.inc(msg=mk(b"<stranger@x>"), sender="", client_ip=""), "held")
        self.assertEqual(self.inc(msg=mk(b"<m1@x.example>"), sender=""), "held")

    def test_failure_is_temporary(self):
        self.allow("friend@school.example")
        for e in (TempFail("x"), PermFail("550")):
            self.fail_lmtp = e
            with self.assertRaises(TempFail):
                self.inc()


class Lifecycle(Base):
    def test_expiry(self):
        self.out(); self.inc()
        a, b = (m["id"] for m in self.pending())
        with self.later(73 * 3600):
            with self.assertRaises(core.Refused):
                core.approve_outgoing(self.cfg, self.con, self.actor, a)
            worker.expire(self.cfg, self.con)
        self.assertEqual((self.state(a), self.state(b), len(self.files())), ("expired", "pending", 1))
        with self.later(15 * 86400):
            worker.expire(self.cfg, self.con)
        self.assertEqual((self.state(b), self.files(), self.smtp, self.lmtp), ("expired", [], [], []))
        self.assertEqual(len([r for r in self.outbox("lmtp") if "deleted" in r["body"]]), 1)
        self.assertEqual(self.con.execute("SELECT count(*) FROM audit WHERE action='Deadline passed'").fetchone()[0], 2)

    def test_outbox_retry_and_null_sender(self):
        self.out(); self.fail_smtp = TempFail("x")
        worker.send_outbox(self.cfg, self.con)
        self.assertEqual(self.outbox("smtp")[0]["tries"], 1)
        self.assertEqual(self.lmtp[0][:2], ("", KID))
        self.fail_smtp = None
        with self.later(3600):
            worker.send_outbox(self.cfg, self.con)
        self.assertEqual((self.smtp[0][0], self.outbox()), ("", []))
        self.assertEqual(parsed(self.smtp[0][2])["Auto-Submitted"], "auto-generated")

    def test_digest_and_reminder(self):
        core.save_user(self.cfg, self.con, self.actor, KID, notify_mode="digest", reminder_hours=24)
        self.con.execute("UPDATE settings SET value='0' WHERE key='digest_hour'")
        self.out(); self.assertEqual(self.outbox("smtp"), [])
        worker.digest(self.cfg, self.con); worker.digest(self.cfg, self.con)
        self.assertEqual(len(self.outbox("smtp")), 1)
        with self.later(50 * 3600):
            worker.remind(self.cfg, self.con); worker.remind(self.cfg, self.con)
        self.assertEqual(len(self.outbox("smtp")), 2)

    def test_interrupted_release(self):
        self.out(); mid = self.pending()[0]["id"]
        self.con.execute("UPDATE messages SET state='releasing', decided_at=? WHERE id=?", (db.now() - 1000, mid))
        worker.clean(self.cfg, self.con)
        self.assertEqual((self.state(mid), self.smtp), ("pending", []))

    def test_restart_keeps_queue(self):
        self.out(); mid = self.pending()[0]["id"]; self.con.close()
        self.con = db.connect(self.cfg); self.addCleanup(self.con.close)
        core.approve_outgoing(self.cfg, self.con, self.actor, mid)
        self.assertEqual(len(self.smtp), 1)

    def test_account_rules(self):
        for kw in (dict(notify=[KID2]), dict(addresses=[KID2]), dict(disclaimer=" "), dict(out_ttl_hours=0), dict(notify=[])):
            with self.assertRaises(core.Refused, msg=str(kw)):
                core.save_user(self.cfg, self.con, self.actor, KID, **kw)
        with self.assertRaises(core.Forbidden):
            core.save_user(self.cfg, self.con, core.Actor("g", False, frozenset([self.user["id"]])), KID, enabled=0)

    def test_domain_rules(self):
        with self.assertRaises(core.Refused):
            self.allow("@school.example")
        self.allow("@boese.example", send_perm="DENY"); self.allow("gut@boese.example")
        self.assertEqual(policy.check(self.con, self.user, "gut@boese.example", "send"), "DENY")
        core.save_user(self.cfg, self.con, self.actor, KID, allow_domains=1)
        u = core.get_user(self.con, KID); self.allow("@school.example", u)
        self.assertEqual(policy.check(self.con, u, "wer@school.example", "send"), "ALLOW")
        self.assertEqual(policy.check(self.con, u, "wer@sub.school.example", "send"), "APPROVAL_REQUIRED")

    def test_csv(self):
        self.allow("a@x.example", display_name="=1+1", send_perm="ALLOW")
        text = csvio.export(self.con, self.user)
        self.assertIn("'=1+1", text)
        self.assertEqual(csvio.load(self.con, self.actor, self.user2, text), 1)
        r = self.con.execute("SELECT * FROM contacts WHERE user_id=?", (self.user2["id"],)).fetchone()
        self.assertEqual((r["display_name"], r["send_perm"], r["recv_perm"]), ("=1+1", "ALLOW", "APPROVAL_REQUIRED"))
        with self.assertRaises(core.Refused):
            csvio.load(self.con, self.actor, self.user2, "email;send\nneu@x.example;ALLOW\nkaputt;ALLOW\n")
        self.assertIsNone(self.con.execute("SELECT 1 FROM contacts WHERE email='new@x.example'").fetchone())
