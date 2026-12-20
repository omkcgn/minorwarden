# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Acceptance test after the installation, only with two mailboxes created for this purpose (same password).

Run as root: live.py <smtp-host> <imap-host> <protected> <free> <password-file>
The first account becomes protected; its contacts and messages are changed.
"""
import imaplib, re, smtplib, ssl, subprocess, sys, time, uuid
from email import message_from_bytes, policy
from email.message import EmailMessage
if len(sys.argv) != 6:
    sys.exit(__doc__)
SMTP, IMAP, KID, FREE, PWF = sys.argv[1:]
PW = open(PWF).read().strip(); C = ssl.create_default_context(); bad = 0
NOTE = re.compile("106|Notice from the legal guardians")  # German or English default

def check(name, ok):
    global bad; bad += not ok; print("OK    " if ok else "FAILED", name, flush=True)
def mg(*a, ok=True):
    r = subprocess.run(["minorwarden", *a], capture_output=True, text=True, timeout=25)
    if ok and r.returncode: print("  minorwarden", a, r.returncode, (r.stdout + r.stderr)[-300:])
    return r.stdout + r.stderr
def send(frm, to, tag, port=587, hdr=None, cc=None, html=False, files=False):
    m = EmailMessage(); m["From"] = hdr or frm; m["To"] = to[0]; m["Subject"] = tag; m["Message-ID"] = f"<{uuid.uuid4()}@minorwarden.invalid>"
    m.set_content(f"Hello {tag}\n")
    if html: m.add_alternative(f"<html><body><p>Hello {tag}</p></body></html>", subtype="html")
    if files: m.add_attachment(bytes(range(256)) * 20, maintype="application", subtype="octet-stream", filename="a.bin")
    try:
        s = smtplib.SMTP_SSL(SMTP, 465, timeout=15, context=C) if port == 465 else smtplib.SMTP(SMTP, port, timeout=15)
    except OSError as e: return f"not available: {e}"[:160]
    try:
        if port != 465: s.starttls(context=C)
        s.login(KID if frm == KID or hdr else FREE, PW); s.send_message(m, frm, to); return "ok"
    except smtplib.SMTPException as e: return f"refused {e}"[:160]
    finally: s.close()
def fetch(user, tag, wait=12):
    end = time.time() + wait
    while True:
        i = imaplib.IMAP4_SSL(IMAP, 993, ssl_context=C); i.login(user, PW); res = []
        for box in ("INBOX", "Spam"):
            if i.select(box, readonly=True)[0] != "OK": continue
            for n in i.search(None, "SUBJECT", f'"{tag}"')[1][0].split():
                res.append(message_from_bytes(i.fetch(n, "(BODY.PEEK[])")[1][0][1], policy=policy.default))
        i.logout()
        res = [m for m in res if m["Subject"] == tag]
        if res or time.time() > end: return res
        time.sleep(1)
def pending(tag):
    for _ in range(12):
        for l in mg("pending", "list").splitlines():
            if tag in l: return l.split()[0]
        time.sleep(1)
def body(m, kind="plain"): p = m.get_body((kind,)); return p.get_content() if p else ""

def settled(on):
    """Waits until the overview shows the wanted state of the test account in Postfix."""
    for _ in range(40):
        row = next((l for l in mg("user", "list").splitlines() if l.startswith(KID + " ")), "")
        if bool(re.search(r"\s(ja|yes)\s", row)) == on: return True
        time.sleep(.5)
    return False
mg("user", "disable", KID, ok=False); mg("contacts", "remove", KID, FREE, ok=False); settled(False)
T = uuid.uuid4().hex[:6]; t = lambda n: f"MG-{T}-{n}"
send(FREE, [KID], t("pre1")); send(KID, [FREE], t("pre2"))
a, b = fetch(KID, t("pre1")), fetch(FREE, t("pre2"))
check("Before protection: both directions at once, without notice", len(a) == len(b) == 1 and not NOTE.search(body(b[0])))
mg("user", "add", KID, "--label", "Test account", "--notify", FREE, ok=False); mg("user", "enable", KID)
active = settled(True); send(FREE, [KID], t("atonce"))  # right after the status says "active"
check("Incoming mail protected as soon as the status says \"active\"", bool(pending(t("atonce"))) and not fetch(KID, t("atonce"), 0))
check("Protection effective in Postfix", active)
sent = []
for n, p in (("out587", 587), ("out465", 465), ("out25", 25)):  # not every server offers login on all ports
    res = send(KID, [FREE], t(n), p, html=True, files=True); print("    port", p, res)
    if res == "ok": sent.append(n)
send(KID, [FREE], t("rej"))
send(KID, [FREE], t("alias"), hdr=f"Other <{FREE}>"); send(FREE, [KID], t("in1"))
ids = {n: pending(t(n)) for n in (*sent, "rej", "in1", "alias")}
check("Sending to unknown recipients held on every port with login", "out587" in sent and all(ids[n] for n in sent))
check("Mail from unknown senders held", bool(ids["in1"]))
check("A foreign sender address does not help", not fetch(FREE, t("alias"), 2))
check("None of it delivered", not any(fetch(FREE, t(n), 0) for n in sent) and not fetch(KID, t("in1"), 0))
mg("outgoing", "approve", ids["out587"]); r = fetch(FREE, t("out587"))
check("Approval: delivered exactly once", len(r) == 1)
if r:
    m = r[0]; att = [p.get_payload(decode=True) for p in m.iter_attachments()]
    check("Notice in text and HTML, attachment unchanged", NOTE.search(body(m)) and NOTE.search(body(m, "html")) and att == [bytes(range(256)) * 20])
    check("DKIM signature present, exactly one", len(m.get_all("DKIM-Signature") or []) == 1)
check("Second approval refused", len(fetch(FREE, t("out587"), 0)) == 1 and bool(mg("outgoing", "approve", ids["out587"], ok=False)) and len(fetch(FREE, t("out587"), 2)) == 1)
mg("outgoing", "reject", ids["rej"]); check("Rejection: not delivered", not fetch(FREE, t("rej"), 2))
mg("incoming", "approve", ids["in1"], "--allow-sender-both"); check("Incoming message approved: delivered", len(fetch(KID, t("in1"))) == 1)
send(FREE, [KID], t("in2")); send(KID, [FREE], t("out2"))
check("Contact allowed permanently: receiving at once", len(fetch(KID, t("in2"))) == 1)
r = fetch(FREE, t("out2")); check("Contact allowed permanently: sending at once, with notice", len(r) == 1 and bool(NOTE.search(body(r[0]))))
mg("contacts", "block", KID, FREE, "--direction", "both"); send(FREE, [KID], t("in3")); send(KID, [FREE], t("out3"))
check("Blocked contact: both directions prevented", not fetch(KID, t("in3"), 5) and not fetch(FREE, t("out3"), 1))
send(FREE, [FREE], t("free")); r = fetch(FREE, t("free")); check("Unprotected account unchanged, without notice", len(r) == 1 and not NOTE.search(body(r[0])))
i = imaplib.IMAP4_SSL(IMAP, 993, ssl_context=C); i.login(FREE, PW); i.select("INBOX", readonly=True)
n = i.search(None, "FROM", '"Minorwarden"')[1][0].split(); i.logout(); print("    Notifications received by the parents:", len(n)); check("Parents notified", len(n) > 0)
for l in mg("pending", "list").splitlines():
    if T in l: mg("incoming" if re.search("Eingang|Incoming", l) else "outgoing", "reject", l.split()[0])
print(f"{bad} failed"); sys.exit(bool(bad))
