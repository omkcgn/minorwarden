# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""English source, complete translations with the same placeholders."""
import ast
import glob
import json
import os
import re
import string

from minorwarden import auth, core, db, disclaimer, i18n, status, web, worker

from .base import KID, Base, eml

ROOT = os.path.join(os.path.dirname(__file__), "..", "minorwarden")
# Texts stored in the database that are translated only when shown
STORED = ["DMARC failed", "DMARC valid", "DKIM valid (domain matches)", "SPF valid (domain matches)",
          "no matching SPF/DKIM/DMARC result", "signed in locally", "local login does not match the sender",
          "local account checked by Minorwarden", "sent without the notice", "Sender blocked",
          "The approval was interrupted. Please check whether the message has already arrived.",
          *(f"Login: {c}" for c in ("passwd", "enable", "disable", "assign", "unassign"))]
GERMAN = re.compile(r"[äöüßÄÖÜ]|\b(und|der|die|das|nicht|kein|wird|wurde|ist|eine?|oder|mit|für|fuer|bitte|Nachricht|Konto|Empfang|Versand|Frist)\b")


def literals(node):
    """All text constants of an expression, including both branches of a if b else c."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return [node.value]
    if isinstance(node, ast.IfExp):
        return literals(node.body) + literals(node.orelse)
    if isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "get":  # default of dict.get
        return literals(node.args[-1])
    return []


def used():
    out = set(STORED) | {core.HOLD_IN, core.HOLD_OUT, *core.REASONS.values(), *status.SYNC.values(), *db.CATEGORIES,
                         disclaimer.DEFAULT_NOTICE, "%Y-%m-%d %H:%M", *web.PERM_LABEL.values(), *web.STATE_LABEL.values(), *(t for _, t in web.DURATIONS)}
    for f in glob.glob(ROOT + "/*.py"):
        with open(f, encoding="utf-8") as fh:
            tree = ast.parse(fh.read())
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Name):
                if n.func.id in ("_", "_d") and n.args:
                    out |= set(literals(n.args[0]))
                at = {"audit": 2, "_finish": 4}.get(n.func.id)  # action and result
                if at:
                    out |= {t for a in n.args[at:at + 2] for t in literals(a)}
            elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "audit":
                out |= {t for a in n.args[2:4] for t in literals(a)}
            elif isinstance(n, ast.Assign) and getattr(n.targets[0], "id", "") == "labels":
                out |= {v.value for v in n.value.values}
            elif isinstance(n, ast.For) and getattr(getattr(n.target, "elts", [None])[-1], "id", "") == "text":
                out |= {e.elts[1].value for e in n.iter.elts}
    for f in glob.glob(ROOT + "/templates/*.html"):
        with open(f, encoding="utf-8") as fh:
            out |= set((a or b for a, b in re.findall(r"\b_h?\((?:'([^']+)'|\"([^\"]+)\")", fh.read())))
    return out - {"ok"}


def fields(text):
    return sorted(f for _, f, _, _ in string.Formatter().parse(text) if f is not None)


class Catalogue(Base):
    def test_complete(self):
        want = used()
        self.assertGreater(len(want), 250)
        for lang in set(i18n.LANGUAGES) - {"en"}:
            have = set(i18n.CATALOG[lang])
            self.assertEqual(sorted(want - have), [], f"{lang}: translation missing")
            self.assertEqual(sorted(have - want), [], f"{lang}: no longer used")

    def test_placeholders_and_markup(self):
        for lang in i18n.LANGUAGES:
            for en, other in i18n.CATALOG[lang].items():
                self.assertEqual(fields(en), fields(other), en)
                self.assertEqual(re.findall(r"</?b>", en), re.findall(r"</?b>", other), en)
                self.assertNotRegex(en, GERMAN)
                self.assertTrue(other.strip(), en)

    def test_default_notices(self):
        self.assertNotIn("BGB", disclaimer.DEFAULT_NOTICE)
        self.assertIn("§ 106 BGB", i18n.CATALOG["de"][disclaimer.DEFAULT_NOTICE])

    def test_source_is_english(self):
        top, found = os.path.join(ROOT, ".."), []
        for base, dirs, files in os.walk(top):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "locale")]
            for name in files:
                path = os.path.relpath(os.path.join(base, name), top)
                if path.startswith("tests/test_") or path.endswith((".de.md", ".pyc", "LICENSE")):
                    continue  # tests contain umlauts on purpose
                with open(os.path.join(top, path), encoding="utf-8") as fh:
                    for n, line in enumerate(fh, 1):
                        m = None if ".de.md" in line else GERMAN.search(line)
                        if m:
                            found.append(f"{path}:{n}: {line.strip()}")
        self.assertEqual(found, [])

    def test_unknown_language_refused(self):
        with self.assertRaises(ValueError):
            i18n.set_default("xx")


class English(Base):
    """Render all pages and notifications in English and look for German left-overs."""

    def setUp(self):
        super().setUp()
        self.addCleanup(i18n.use, None)

    def assertEnglish(self, text, where):
        text = re.sub(r"<[^>]*>|\{\{.*?\}\}", " ", re.sub(r'(placeholder|aria-label|title)="([^"]*)"', r">\2<", text))
        m = GERMAN.search(text)
        self.assertIsNone(m, f"{where}: …{text[max(0, m.start() - 40):m.end() + 40]}…" if m else "")

    def test_new_database_in_english(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            cfg = type(self.cfg)(state_dir=d)
            db.init(cfg)
            con = db.connect(cfg)
            names = {r[0] for r in con.execute("SELECT name FROM categories")}
            u = core.save_user(cfg, con, self.actor, "child@test.example", notify=["mum@parents.example"])
            con.close()
        self.assertIn("Family", names)
        self.assertEqual(u["disclaimer"], disclaimer.DEFAULT_NOTICE)

    def test_mails_in_english(self):
        self.con.execute("UPDATE users SET child_notice_in=1, notify_mode='both', reminder_hours=2160")
        self.con.execute("INSERT INTO settings VALUES('notify_admin_on_block','1') ON CONFLICT(key) DO UPDATE SET value='1'")
        self.con.execute("INSERT INTO settings VALUES('digest_hour','0') ON CONFLICT(key) DO UPDATE SET value='0'")
        self.allow("bad@x.example", send_perm="DENY", recv_perm="DENY")
        m = lambda **k: eml(subject="Hello", text="Hi", **k)
        self.out(m()); self.inc(msg=m(frm="pal@x.example", to=KID)); self.out(m(), rcpts=["bad@x.example"])
        core.reject(self.cfg, self.con, self.actor, self.pending("out")[0]["id"])
        self.out(m())
        worker.remind(self.cfg, self.con); worker.digest(self.cfg, self.con)
        with self.later(400 * 86400):
            worker.expire(self.cfg, self.con)
        box = self.outbox()
        self.assertGreater(len(box), 9)
        for r in box:
            self.assertEnglish(r["subject"] + "\n" + r["body"], r["subject"])
        self.assertIn("/message/", "".join(r["body"] for r in box))

    def test_german_by_configuration(self):
        i18n.set_default("de")
        self.addCleanup(i18n.set_default, "en")
        self.out(eml(subject=""))
        mail = self.outbox("smtp")[0]
        self.assertEqual(mail["subject"], "Ausgehende Nachricht wartet auf Freigabe")
        self.assertRegex(mail["body"], r"Betreff:   \(ohne Betreff\)\nZeitpunkt: \d\d\.\d\d\.\d{4} ")
        self.assertEqual(i18n.show("Recipient is not approved; Sender blocked; x"), "Empfänger ist nicht freigegeben; Absender gesperrt; x")

    def test_pages_follow_the_browser(self):
        self.allow("gran@x.example", send_until=db.now() + 86400)
        self.allow("bad@x.example", send_perm="DENY", recv_perm="DENY")
        self.con.execute("UPDATE users SET disclaimer='Notice'")
        self.con.execute("DELETE FROM categories")
        msg = eml(frm="pal@x.example", to=KID, subject="Hello", text="Hi")
        msg.add_attachment(b"x", maintype="application", subtype="x", filename="a.bin")
        self.inc(msg=msg); self.out(eml(subject="Hello", text="Hi")); self.out(eml(subject="Hello"), rcpts=["bad@x.example"])
        secret, _ = auth.create_account(self.con, "mum", "Mum", "admin", "a-long-password")
        c = web.create_app(self.cfg).test_client()
        en, de = {"Accept-Language": "en-GB,en;q=0.9"}, {"Accept-Language": "de-AT,de;q=0.9,en;q=0.5"}
        self.assertEnglish(c.get("/login", headers=en).text, "/login")
        self.assertIn("Passwort", c.get("/login", headers=de).text)
        self.assertIn("Password", c.get("/login", headers={"Accept-Language": "fr"}).text)  # configured language
        code = auth.totp(secret, __import__("time").time().__int__() // 30)
        self.assertIn("Sign-in failed", c.post("/login", headers=en, data={"login": "mum", "password": "x", "code": "1"}).text)
        self.assertEqual(c.post("/login", headers=en, data={"login": "mum", "password": "a-long-password", "code": code}).status_code, 303)
        pages = ["/", "/incoming", "/outgoing", f"/contacts/{self.user['id']}", f"/contacts/{self.user['id']}/new",
                 f"/contacts/{self.user['id']}/1", "/blocklist", "/settings", "/account/new", f"/account/{self.user['id']}",
                 "/log", "/nowhere", *(f"/message/{m['id']}" for m in self.con.execute("SELECT id FROM messages"))]
        for p in pages:
            r = c.get(p, headers=en)
            self.assertIn(r.status_code, (200, 404), p)
            self.assertIn('<html lang="en">', r.text)
            self.assertEnglish(r.text, p)
            self.assertIn('<html lang="de">', c.get(p, headers=de).text)

    def test_untrusted_address_stays_escaped(self):
        app = web.create_app(self.cfg)
        with app.test_request_context():
            h = app.jinja_env.globals["_h"]("Zustellen und {address} dauerhaft für den <b>Empfang</b> erlauben", address="<i>{x}")
        self.assertIn("&lt;i&gt;{x}", h)
        self.assertIn("<b>", h)
