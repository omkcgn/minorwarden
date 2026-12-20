# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
import base64
import unittest
from email.message import EmailMessage

from minorwarden.disclaimer import DEFAULT_NOTICE, prepare, strip_only
from minorwarden.i18n import CATALOG
from minorwarden.mime import MimeError, normalise

from .base import Base, eml, parsed

DEFAULT_DISCLAIMER = CATALOG["de"][DEFAULT_NOTICE]  # the German notice: contains umlauts
MARK = DEFAULT_DISCLAIMER.rsplit("\n", 1)[-1]


def go(m):
    raw = m if isinstance(m, bytes) else m.as_bytes()
    out = prepare(normalise(raw), DEFAULT_DISCLAIMER)
    return out, parsed(out)


class Disclaimer(unittest.TestCase):
    def test_plain(self):
        _, p = go(eml(text="Grüße aus München 🎈 日本語"))
        self.assertIn("Grüße aus München 🎈 日本語", p.get_content()); self.assertIn("gemäß\n§ 106", p.get_content())

    def test_charsets(self):
        for cs in ("iso-8859-1", "windows-1252", "utf-8"):
            for cte in ("8bit", "quoted-printable", "base64"):
                m = EmailMessage(); m["From"] = "a@b.example"; m.set_content("Äpfel für Größe", charset=cs, cte=cte)
                self.assertIn("Äpfel für Größe", go(m)[1].get_content()); self.assertIn(MARK, go(m)[1].get_content())
        raw = b"From: a@b.example\nSubject: \xc3\xbc raw\n\n" + "raw ü".encode()
        out, p = go(raw)
        self.assertIn(b"Subject: \xc3\xbc raw\n", out); self.assertIn("raw ü", p.get_content())

    def test_html(self):
        m = eml(text=None); m.set_content("<html><body><p>Hello</p></body></html>", subtype="html")
        h = go(m)[1].get_content()
        self.assertLess(h.index("§ 106"), h.index("</body>")); self.assertGreater(h.index("§ 106"), h.index("Hello"))

    def test_html_hiding_refused(self):
        for evil in ("<p>x</p><!-- ", "<p>x</p><style>", "<body>x<script>", "<textarea>", "x<svg>"):
            m = eml(text=None); m.set_content(evil, subtype="html")
            with self.assertRaises(MimeError, msg=evil):
                go(m)

    def test_multipart_attachments_identical(self):
        m = eml(text="Text"); m.add_alternative("<b>Html</b>", subtype="html")
        m.add_attachment(bytes(range(256)) * 40, maintype="application", subtype="pdf", filename="Report ä.pdf")
        inner = eml(text="Anhang-Mail " + MARK); m.add_attachment(inner)
        raw = m.as_bytes(); out, p = go(raw)
        self.assertIn(MARK, p.get_body(("plain",)).get_content()); self.assertIn("§ 106", p.get_body(("html",)).get_content())
        a, b = list(parsed(raw).iter_attachments()), list(p.iter_attachments())
        self.assertEqual([x.as_bytes() for x in a], [x.as_bytes() for x in b])

    def test_reply_with_quoted_notice_gets_new_one(self):
        first = go(eml(text="Eins"))[1].get_content()
        second = go(eml(text="Reply\n" + "".join("> " + l + "\n" for l in first.splitlines())))[1].get_content()
        self.assertEqual(second.count(MARK), 2)
        self.assertEqual(go(eml(text="weitergeleitet\n" + first))[1].get_content().count(MARK), 2)

    def test_attachment_only(self):
        m = EmailMessage(); m["From"] = "a@b.example"; m.set_content(b"%PDF", maintype="application", subtype="pdf", filename="a.pdf")
        _, p = go(m)
        self.assertEqual(p.get_content_type(), "multipart/mixed"); self.assertIn(MARK, p.get_body(("plain",)).get_content())
        self.assertEqual(next(p.iter_attachments()).get_content(), b"%PDF")
        self.assertIn(MARK, go(b"From: a@b.example\nSubject: leer\n\n")[1].get_content())

    def test_signed_and_encrypted_refused(self):
        sig = (b'From: a@b.example\nContent-Type: multipart/signed; boundary=b; protocol="application/pgp-signature"\n\n'
               b"--b\n\nx\n--b\nContent-Type: application/pgp-signature\n\ny\n--b--\n")
        nested = b"From: a@b.example\nContent-Type: multipart/mixed; boundary=o\n\n--o\n" + sig.split(b"\n", 1)[1] + b"\n--o--\n"
        pgp = eml(text="-----BEGIN PGP MESSAGE-----\nabc\n-----END PGP MESSAGE-----").as_bytes()
        b64 = (b"From: a@b.example\nContent-Transfer-Encoding: base64\n\n" + base64.b64encode(b"-----BEGIN PGP SIGNED MESSAGE-----\nx"))
        for raw in (sig, nested, pgp, b64, sig.replace(b"multipart/signed", b"multipart/encrypted"),
                    b"From: a@b.example\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\n\nMII="):
            with self.assertRaises(MimeError):
                go(raw)

    def test_broken_refused(self):
        for raw in (b"Content-Type: multipart/mixed\n\nx", b"Content-Type: multipart/mixed; boundary=b\n\nkein Teil",
                    b"Content-Type: multipart/mixed; boundary=b\n\n--b\n\nx\n", b"Content-Type: text/plain; charset=gibtsnicht\n\nx",
                    b"Content-Type: text/plain\nContent-Type: text/html\n\nx", b"Content-Type: text/plain; charset=utf-8\n\n\xff\xfe",
                    b"Content-Type: multipart/alternative; boundary=b\n\n--b\n\nx\n--b\nContent-Type: text/x-amp-html\n\ny\n--b--\n"):
            with self.assertRaises(MimeError, msg=raw):
                go(raw)

    def test_internal_headers_removed(self):
        raw = b"DKIM-Signature: v=1;\n\tb=x\nX-Spamd-Result: y\nFrom: a@b.example\n\nText"
        for out in (go(raw)[0], strip_only(raw)):
            self.assertNotIn(b"DKIM-Signature", out); self.assertNotIn(b"X-Spamd", out); self.assertIn(b"From: a@b.example", out)
        self.assertTrue(strip_only(raw).endswith(b"\n\nText"))


class NoDisclaimerFlow(Base):
    def test_signed_is_held_and_needs_confirmation(self):
        from minorwarden import core
        self.allow("gran@family.example")
        raw = eml(text="-----BEGIN PGP MESSAGE-----\nabc").as_bytes()
        self.assertEqual(self.out(raw), "held"); mid = self.pending()[0]["id"]
        with self.assertRaises(core.Refused):
            core.approve_outgoing(self.cfg, self.con, self.actor, mid)
        core.approve_outgoing(self.cfg, self.con, self.actor, mid, without_disclaimer=True)
        self.assertNotIn(MARK.encode(), self.smtp[0][2])
        self.assertIn("without the notice", self.con.execute("SELECT detail FROM audit WHERE action='Sending approved'").fetchone()[0])
