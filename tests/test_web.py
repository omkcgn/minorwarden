# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
import re
import time

from minorwarden import auth, core, web

from .base import KID, Base, eml

web.setup_log = lambda *_: None  # keep tests out of the system log
PW = "a very long password"


class Web(Base):
    def setUp(self):
        super().setUp()
        self.app = web.create_app(self.cfg)
        self.secrets = {}
        for login, role in (("boss", "admin"), ("mum", "guardian"), ("stranger", "guardian")):
            self.secrets[login] = auth.create_account(self.con, login, login, role, PW)[0]
        self.con.execute("INSERT INTO guardians SELECT a.id, u.id FROM accounts a, users u WHERE a.login='mum' AND u.username=?", (KID,))

    def client(self, login=None):
        c = self.app.test_client()
        if login:
            self.con.execute("UPDATE accounts SET totp_last=0")
            r = c.post("/login", data={"login": login, "password": PW, "code": auth.totp(self.secrets[login], int(time.time()) // 30)})
            self.assertEqual(r.status_code, 303)
            cookie = r.headers["Set-Cookie"]
            self.assertIn("HttpOnly", cookie); self.assertIn("SameSite=Strict", cookie)
            c.csrf = re.search(r'name="csrf" value="([^"]+)"', c.get("/").text).group(1)
        return c

    def held(self, **kw):
        self.out(**kw)
        return self.pending()[-1]["id"]

    def test_source_link(self):
        self.assertNotIn("Source code", self.client().get("/login").text)
        self.cfg.source_url = 'https://git.example/x?a="><b>'
        page = web.create_app(self.cfg).test_client().get("/login").text
        self.assertIn("AGPL-3.0", page); self.assertIn("https://git.example/x?a=&#34;&gt;&lt;b&gt;", page)

    def test_anonymous(self):
        c, mid = self.client(), self.held()
        for url in ("/", "/incoming", "/contacts/1", f"/message/{mid}", f"/message/{mid}/html", "/log", "/contacts/1/export.csv"):
            self.assertEqual(c.get(url).status_code, 302, url)
        self.assertEqual(c.post(f"/message/{mid}/decide", data={"action": "approve"}).status_code, 403)
        self.assertEqual(self.smtp, [])

    def test_login_failures(self):
        c = self.client()
        code = lambda: auth.totp(self.secrets["mum"], int(time.time()) // 30)
        self.assertEqual(c.post("/login", data={"login": "mum", "password": PW, "code": "000000"}).status_code, 401)
        self.assertEqual(c.post("/login", data={"login": KID, "password": PW, "code": code()}).status_code, 401)
        good = {"login": "mum", "password": PW, "code": code()}
        self.assertEqual(c.post("/login", data=good).status_code, 303)
        self.assertEqual(self.client().post("/login", data=good).status_code, 401)  # code is valid only once
        self.con.executemany("INSERT INTO login_failures VALUES('login:mum',?)", [(int(time.time()),)] * 8)
        self.con.execute("UPDATE accounts SET totp_last=0")
        self.assertIn("Too many", c.post("/login", data={**good, "code": code()}).text)

    def test_guardian_sees_only_own(self):
        mid, c = self.held(), self.client("stranger")
        for url in (f"/message/{mid}", f"/message/{mid}/html", f"/contacts/{self.user['id']}", f"/account/{self.user['id']}"):
            self.assertEqual(c.get(url).status_code, 404, url)
        r = c.post(f"/message/{mid}/decide", data={"action": "approve", "csrf": c.csrf})
        self.assertEqual((r.status_code, self.smtp), (404, []))
        self.assertNotIn(mid, c.get("/outgoing").text)

    def test_csrf_get_and_bad_ids(self):
        mid, c = self.held(), self.client("mum")
        url = f"/message/{mid}/decide"
        self.assertEqual(c.get(url).status_code, 405)
        for data in ({"action": "approve"}, {"action": "approve", "csrf": "wrong"}):
            self.assertEqual(c.post(url, data=data).status_code, 403)
        for bad in ("A" * 26, mid[:-1] + ("B" if mid[-1] != "B" else "C"), "..%2f..%2fminorwarden.db", "1 OR 1=1"):
            self.assertEqual(c.post(f"/message/{bad}/decide", data={"action": "approve", "csrf": c.csrf}).status_code, 404, bad)
        self.assertEqual(self.smtp, [])

    def test_approve_and_repeat(self):
        mid, c = self.held(), self.client("mum")
        self.assertIn("unknown", c.get(f"/message/{mid}").text)
        data = {"action": "approve", "grant": "send", "rcpt": "gran@family.example", "csrf": c.csrf}
        self.assertEqual(c.post(f"/message/{mid}/decide", data=data).status_code, 303)
        self.assertEqual(c.post(f"/message/{mid}/decide", data=data).status_code, 400)
        self.assertEqual((len(self.smtp), self.out(eml(msgid="<2@x>"))), (1, "sent"))
        bad = self.held(rcpts=["new@x.example"])
        self.assertEqual(c.post(f"/message/{bad}/decide", data={**data, "rcpt": "stranger@x.example"}).status_code, 400)

    def test_html_preview_is_inert(self):
        m = eml("friend@school.example", KID, subject="<script>alert(1)</script>", text=None)
        m.set_content('<script>alert(1)</script><img src="https://t.example/p.gif" onerror=x()><p onclick=x() style="background:url(https://t.example)">'
                      'Text</p><a href="javascript:x()">Link</a><meta http-equiv=refresh content="0;https://t.example"><iframe src=//t.example></iframe>', subtype="html")
        self.inc(msg=m); mid, c = self.pending()[0]["id"], self.client("mum")
        page = c.get(f"/message/{mid}")
        self.assertNotIn("<script", page.text); self.assertIn("default-src 'none'", page.headers["Content-Security-Policy"])
        r = c.get(f"/message/{mid}/html")
        self.assertIn("sandbox", r.headers["Content-Security-Policy"])
        for bad in ("<script", "<img", "onclick", "style=", "<a", "http-equiv", "<iframe", "alert("):
            self.assertNotIn(bad, r.text)
        self.assertIn("<p>Text</p>", r.text)

    def test_attachment_download(self):
        m = eml("friend@school.example", KID); m.add_attachment(b"<script>", maintype="text", subtype="html", filename='a"../ü;.html')
        self.inc(msg=m.as_bytes()); mid, c = self.pending()[0]["id"], self.client("mum")
        idx = re.search(r"/attachment/(\d+)", c.get(f"/message/{mid}").text).group(1)
        r = c.get(f"/message/{mid}/attachment/{idx}")
        self.assertEqual((r.data, r.mimetype), (b"<script>", "application/octet-stream"))
        self.assertTrue(r.headers["Content-Disposition"].startswith("attachment"))

    def test_contacts(self):
        c, uid = self.client("mum"), self.user["id"]
        form = {"csrf": c.csrf, "email": "Aunt@X.example", "display_name": "<b>Aunt</b>", "send_perm": "ALLOW", "recv_perm": "DENY", "active": "1"}
        self.assertEqual(c.post(f"/contacts/{uid}/new", data=form).status_code, 303)
        t = c.get(f"/contacts/{uid}?q=aunt").text
        self.assertIn("aunt@x.example", t); self.assertNotIn("<b>Aunt</b>", t)
        self.assertIn("No contacts", c.get(f"/contacts/{uid}?q=%25' OR 1=1 --").text)
        self.assertIn("aunt@x.example", c.get("/blocklist").text)
        self.assertEqual(c.post(f"/contacts/{uid}/new", data={**form, "email": "b@x.example", "send_perm": "SUPER"}).status_code, 400)
        cid = self.con.execute("SELECT id FROM contacts").fetchone()[0]
        self.assertEqual(c.get(f"/contacts/{self.user2['id']}/{cid}").status_code, 404)

    def test_roles(self):
        g, a = self.client("mum"), self.client("boss")
        self.assertEqual(g.get("/account/new").status_code, 403)
        self.assertEqual(g.post("/settings", data={"csrf": g.csrf, "reply_days": "9"}).status_code, 403)
        base = {"notify": "mum@parents.example", "notify_mode": "both", "out_ttl_hours": "48", "in_ttl_hours": "100", "disclaimer": "Own text"}
        self.assertEqual(g.post(f"/account/{self.user['id']}", data={**base, "csrf": g.csrf}).status_code, 303)
        u = core.get_user(self.con, KID)
        self.assertEqual((u["enabled"], u["out_ttl_hours"], u["disclaimer"]), (1, 48, "Own text"))
        for url in ("/", "/incoming", "/outgoing", "/contacts", "/blocklist", "/settings", "/log", "/account/new", f"/contacts/{u['id']}/new"):
            self.assertIn(a.get(url, follow_redirects=True).status_code, (200,), url)
        self.con.execute("UPDATE accounts SET active=0 WHERE login='mum'")
        self.assertEqual(g.get("/").status_code, 302)

    def test_db_down(self):
        c = self.client("mum"); real, self.cfg.state_dir = self.cfg.state_dir, "/nonexistent"
        self.assertEqual(c.get("/").status_code, 503); self.cfg.state_dir = real
