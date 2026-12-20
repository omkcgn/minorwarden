#!/usr/bin/python3
# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Integration test with real Postfix and Dovecot in an isolated throwaway instance (run as root).

Touches neither configuration nor queue nor mailboxes of the production system; nothing goes to the internet.
Only the existing rspamd (127.0.0.1:11332/11333, with ClamAV) is shared. DKIM is only checked with E2E_DKIM_DOMAIN
(needs opendkim), E2E_NO_AV=1 skips the virus test, greylisting in rspamd
must be off (local.d/greylist.conf: enabled = false;), the mail user is E2E_MAIL_USER (default vmail),
the language E2E_LANG (en or de).
"""
import glob
import json
import os
import pwd
import re
import shutil
import smtplib
import socketserver
import subprocess
import sys
import tempfile
import threading
import time
from email import policy
from email.message import EmailMessage
from email.parser import BytesParser
from email.utils import formatdate

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from minorwarden import disclaimer, i18n  # noqa: E402

DKIM = os.environ.get("E2E_DKIM_DOMAIN")  # domain this host's rspamd signs for, with its key in DNS
D = DKIM or "minorwarden.invalid"  # the accounts exist in the test instance only
VUSER = pwd.getpwnam(os.environ.get("E2E_MAIL_USER", "vmail"))
KID, KID2, DAD = f"mgt-child@{D}", f"mgt-child2@{D}", f"mgt-free@{D}"
GRAN, MUM, GM = "gran@external.invalid", "mum@parents.invalid", "pwtest.friend@gmail.com"
LANG = os.environ.get("E2E_LANG", "en")
i18n.set_default(LANG)
MARK = i18n._d(disclaimer.DEFAULT_NOTICE).split("\n", 1)[0]
T = tempfile.mkdtemp(prefix="mwe2e-", dir="/tmp")
os.chmod(T, 0o755)
SINK, results = [], []
ENV = {**os.environ, "MAIL_CONFIG": f"{T}/pf", "MINORWARDEN_CONFIG": f"{T}/mg.conf", "PYTHONPATH": f"{T}/app",
       "MW_MAPS": f"{T}/pf/minorwarden", "MW_DOVECOT": f"{T}/minorwarden-users", "MW_STATUS": f"{T}/status.json",
       "MW_EXPORT": json.dumps(["runuser", "-u", "nobody", "--", "/usr/bin/python3", "-m", "minorwarden.cli", "export-maps"])}


def sh(*cmd, check=True, **kw):
    r = subprocess.run(cmd, capture_output=True, text=True, env=ENV, timeout=15, **kw)
    if check and r.returncode:
        raise RuntimeError(f"{cmd}: {r.stdout}{r.stderr}")
    return r


def daemon(*cmd):
    """Start services without inherited pipes, otherwise the caller waits forever."""
    with open(f"{T}/start.log", "a") as fh:
        subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=fh, stderr=fh, env=ENV, timeout=15)


def write(path, text, mode=0o644):
    with open(f"{T}/{path}", "w") as fh:
        fh.write(text)
    os.chmod(f"{T}/{path}", mode)


class Sink(socketserver.StreamRequestHandler):
    def handle(self):
        say = lambda b: (self.wfile.write(b + b"\r\n"), self.wfile.flush())
        say(b"220 sink ESMTP")
        frm, to = "", []
        while line := self.rfile.readline():
            u = line.upper()
            if u.startswith(b"EHLO"):
                say(b"250-sink\r\n250 8BITMIME")
            elif u.startswith(b"MAIL"):
                frm, to = re.search(rb"<(.*?)>", line)[1].decode(), []; say(b"250 ok")
            elif u.startswith(b"RCPT"):
                to.append(re.search(rb"<(.*?)>", line)[1].decode()); say(b"250 ok")
            elif u.startswith(b"DATA"):
                say(b"354 go"); data = b""
                while (l := self.rfile.readline()) != b".\r\n":
                    data += l[1:] if l.startswith(b"..") else l
                SINK.append((frm, to, data)); say(b"250 ok")
            elif u.startswith(b"QUIT"):
                say(b"221 bye"); return
            else:
                say(b"250 ok")


def setup():
    for d in ("pf/minorwarden", "q", "data", "mail", "state", "dv", "sieve"):
        os.makedirs(f"{T}/{d}")
    shutil.copytree(f"{ROOT}/minorwarden", f"{T}/app/minorwarden")
    shutil.copy(f"{ROOT}/deploy/minorwarden-sync", f"{T}/sync")
    sh("chown", "postfix", f"{T}/data"); sh("chown", f"{VUSER.pw_uid}:{VUSER.pw_gid}", f"{T}/mail", f"{T}/sieve"); sh("chown", "nobody", f"{T}/state")
    write("mg.conf", f"[minorwarden]\nstate_dir={T}/state\nbase_url=https://minorwarden.invalid\nnotify_from=minorwarden@{D}\n"
          f"smtp_port=12525\nlmtp_socket={T}/lmtp-mg\nsync_status={T}/status.json\nlog_stderr=no\nlanguage={LANG}\n")
    # ---- Dovecot
    write("users", "".join(f"{u}:{{PLAIN}}pw::::::\n" for u in (KID, KID2, DAD)))
    write("minorwarden-users", "")
    write("sendmail", f"#!/bin/sh\ncat >/dev/null\necho \"$@\" >> {T}/sieve/redirects\n", 0o755)
    for u in (KID, DAD):
        write(f"sieve/{u}.sieve", 'require "copy"; redirect :copy "redirect@external.invalid";\n')
    sh("chown", "-R", f"{VUSER.pw_uid}:{VUSER.pw_gid}", f"{T}/sieve")
    write("dovecot.conf", f"""
base_dir = {T}/dv
state_dir = {T}/dv
instance_name = mwe2e
log_path = {T}/dovecot.log
protocols = lmtp
ssl = no
disable_plaintext_auth = no
auth_mechanisms = plain login
mail_location = maildir:{T}/mail/%u
mail_uid = {VUSER.pw_uid}
mail_gid = {VUSER.pw_gid}
sendmail_path = {T}/sendmail
passdb {{
  driver = passwd-file
  args = {T}/users
}}
userdb {{
  driver = passwd-file
  args = {T}/users
  default_fields = home={T}/mail/%u/home uid={VUSER.pw_uid} gid={VUSER.pw_gid}
  result_success = continue-ok
}}
userdb {{
  driver = passwd-file
  args = {T}/minorwarden-users
}}
plugin {{
  sieve = file:{T}/sieve/%u.sieve
}}
protocol lmtp {{
  mail_plugins = sieve
  postmaster_address = postmaster@{D}
}}
service auth {{
  unix_listener {T}/auth {{
    mode = 0666
  }}
}}
service lmtp {{
  unix_listener {T}/lmtp {{
    mode = 0666
  }}
  unix_listener {T}/lmtp-mg {{
    mode = 0600
    user = nobody
  }}
}}
service stats {{
  unix_listener stats-writer {{
    mode = 0666
  }}
}}
""")
    # ---- Postfix
    shutil.copy("/etc/postfix/dynamicmaps.cf", f"{T}/pf/"); shutil.copytree("/etc/postfix/dynamicmaps.cf.d", f"{T}/pf/dynamicmaps.cf.d")
    write("pf/boxes", "".join(f"{u} x\n" for u in (KID, KID2, DAD)))
    write("pf/aliases", f"{KID} {KID},secret@external.invalid\nmgt-nick@{D} {KID}\nmgt-list@{D} {KID},{DAD}\n")
    for m in ("sasl", "transport", "alias"):
        write(f"pf/minorwarden/{m}", "#\n")
    M = f"hash:{T}/pf/minorwarden"
    write("pf/main.cf", f"""compatibility_level = 3.6
queue_directory = {T}/q
data_directory = {T}/data
multi_instance_name = postfix-mwe2e
multi_instance_enable = yes
syslog_name = postfix-mwe2e
inet_interfaces = 127.0.0.1
inet_protocols = ipv4
myhostname = mwe2e.invalid
mydestination =
mynetworks = 127.0.0.0/8
relayhost = [127.0.0.1]:12526
smtp_dns_support_level = disabled
virtual_mailbox_domains = {D}
virtual_mailbox_maps = hash:{T}/pf/boxes
virtual_alias_maps = {M}/alias, hash:{T}/pf/aliases
virtual_transport = lmtp:unix:{T}/lmtp
transport_maps = {M}/transport
default_database_type = hash
smtpd_data_restrictions = check_sasl_access {M}/sasl
minorwarden-in_destination_recipient_limit = 1
minorwarden-out_destination_recipient_limit = 10000
smtpd_sasl_auth_enable = yes
smtpd_sasl_type = dovecot
smtpd_sasl_path = {T}/auth
smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination
smtpd_milters = inet:127.0.0.1:11332
non_smtpd_milters = inet:127.0.0.1:11332
milter_default_action = accept
milter_protocol = 6
minimal_backoff_time = 3s
queue_run_delay = 3s
""")
    for m in ("boxes", "aliases", "minorwarden/sasl", "minorwarden/transport", "minorwarden/alias"):
        sh("postmap", f"hash:{T}/pf/{m}")
    base = [l for l in subprocess.run(["postconf", "-c", "/etc/postfix", "-M"], capture_output=True, text=True).stdout.splitlines()
            if re.match(r"(pickup|cleanup|qmgr|tlsmgr|rewrite|bounce|defer|trace|verify|flush|proxymap|proxywrite|smtp +unix|relay|showq|error|retry|discard|local|virtual|lmtp|anvil|scache) ", l)]
    lines = [" ".join([*(f := l.split(None, 8))[:4], "n", *f[5:]]) for l in base]
    snippet = open(f"{ROOT}/deploy/master.cf.snippet").read().replace("user=minorwarden", "user=nobody").replace(
        "/usr/local/lib/minorwarden/minorwarden-filter", f"{T}/filter")
    write("filter", f"#!/bin/sh\nexport MINORWARDEN_CONFIG={T}/mg.conf PYTHONPATH={T}/app\nexec /usr/bin/python3 -m minorwarden.filter \"$@\"\n", 0o755)
    # Port 12525 acts as port 25; XCLIENT lets the test imitate external sender IPs
    write("pf/master.cf", "\n".join(lines) + "\n127.0.0.1:12525 inet n - n - - smtpd\n"
          "127.0.0.1:12587 inet n - n - - smtpd -o smtpd_authorized_xclient_hosts=127.0.0.1\n"
          + "\n".join(l for l in snippet.splitlines() if not l.startswith("#")) + "\n")
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 12526), Sink); srv.daemon_threads = True
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    daemon("dovecot", "-c", f"{T}/dovecot.conf"); daemon("postfix", "start")
    mg("init")
    for u in (KID, KID2):
        mg("user", "add", u, "--label", "Test", "--notify", MUM); mg("user", "enable", u)
    sync(); time.sleep(1)


def mg(*a, check=True):
    return sh("runuser", "-u", "nobody", "--", "/usr/bin/python3", "-m", "minorwarden.cli", *a, check=check)


def sync(check=True):
    return sh("/usr/bin/python3", f"{T}/sync", check=check)


def send(frm, to, subject, text="Crème brûlée!", login=None, header_from=None, port=12525, ip=None, html=None, att=None, helo="mail-wm1-f41.google.com"):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Date"] = header_from or frm, to[0], subject, formatdate(localtime=True)
    m["Message-ID"] = f"<{time.time_ns()}@mwe2e.invalid>"
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    if att:
        m.add_attachment(att, maintype="application", subtype="octet-stream", filename="file.bin")
    with smtplib.SMTP("127.0.0.1", 12587 if ip else port, timeout=30) as s:
        if ip:
            s.ehlo(); assert s.docmd("XCLIENT", f"ADDR={ip} NAME={helo} HELO={helo}")[0] == 220; s.ehlo_resp = None; s.helo_resp = None
        if login:
            s.login(login, "pw")
        s.sendmail(frm, to, m.as_bytes(), mail_options=["BODY=8BITMIME"])


def wait(fn, secs=12):
    end = time.time() + secs
    while time.time() < end:
        if r := fn():
            return r
        time.sleep(0.15)
    return fn()


def sink(subject):
    return [x for x in SINK if parse(x[2])["Subject"] == subject]


def parse(raw):
    return BytesParser(policy=policy.default).parsebytes(raw)


def box(user, subject):
    out = []
    for f in glob.glob(f"{T}/mail/{user}/new/*"):
        with open(f, "rb") as fh:
            raw = fh.read()
        if parse(raw)["Subject"] == subject:
            out.append(raw)
    return out


def held(subject):
    r = [l.split() for l in mg("pending", "list").stdout.splitlines() if subject in l]
    return r[0][0] if r else None


def dkim_ok(raw):
    if not DKIM:
        return True  # cannot be checked without E2E_DKIM_DOMAIN
    write("odk.conf", "Mode v\n"); open(f"{T}/v.eml", "wb").write(raw)
    n = len(re.findall(rb"(?im)^DKIM-Signature:", raw))
    return n == 1 and "succeeded" in (lambda r: r.stdout + r.stderr)(sh("opendkim", "-x", f"{T}/odk.conf", "-t", f"{T}/v.eml", check=False))


def test(name, ok):
    results.append((name, bool(ok)))
    print(("OK     " if ok else "FAILED ") + name, flush=True)


def run():
    text = lambda raw: parse(raw).get_body(("plain",)).get_content()
    send(DAD, [GRAN], "t1", login=DAD)
    r = wait(lambda: sink("t1"))
    test("1 Unprotected account: at once, without notice", r and MARK not in text(r[0][2]) and dkim_ok(r[0][2]))
    mg("contacts", "add", KID, GRAN, "--send", "allow")
    send(KID, [GRAN], "t2", login=KID, html="<p>Crème brûlée!</p>", att=bytes(range(256)))
    r = wait(lambda: sink("t2"))
    p = r and parse(r[0][2])
    test("2 Known recipient: notice in text and HTML, attachment unchanged",
         r and MARK in text(r[0][2]) and MARK in p.get_body(("html",)).get_content() and next(p.iter_attachments()).get_content() == bytes(range(256)))
    if DKIM: test("22 DKIM valid after adding the notice, exactly one signature", r and dkim_ok(r[0][2]))
    send(KID, [GRAN, "bcc@external.invalid"], "t6", login=KID)
    mid = wait(lambda: held("t6"))
    test("5/6 Known + unknown BCC: everything held", mid and not sink("t6"))
    send(KID, [GRAN], "t16", login=KID, header_from=f"other@{D}")
    send(f"other@{D}", [GRAN], "t16b", login=KID)
    test("16 Alternative sender (header/envelope) held", wait(lambda: held("t16")) and wait(lambda: held("t16b ") or held("t16b")) and not sink("t16") and not sink("t16b"))
    mg("pending", "approve", mid, "--allow-replies", "7d")
    r = wait(lambda: sink("t6"))
    test("7 Approval by CLI: one delivery to all recipients", len(r) == 1 and len(r[0][1]) == 2 and MARK in text(r[0][2]) and dkim_ok(r[0][2]))
    test("20 Double approval refused", mg("pending", "approve", mid, check=False).returncode == 1 and len(sink("t6")) == 1)

    send(GM, [KID, DAD], "e14", ip="209.85.128.41")
    test("E14 Several local recipients: free account receives, the child's mail waits", wait(lambda: box(DAD, "e14")) and wait(lambda: held("e14")) and not box(KID, "e14"))
    mg("incoming", "approve", held("e14"), "--allow-sender")
    test("E9 Permanent permission: delivered to the inbox", len(wait(lambda: box(KID, "e14"))) == 1)
    send(GM, [f"mgt-nick@{D}"], "e1", ip="209.85.128.41")
    test("E1/E15 Allowed sender (real SPF/DMARC check) through an alias", wait(lambda: box(KID, "e1")))
    send(GM, [f"mgt-list@{D}"], "e16", ip="209.85.128.41")
    test("E16/E17 List: both exactly once", wait(lambda: box(KID, "e16") and box(DAD, "e16")) and len(box(KID, "e16")) == len(box(DAD, "e16")) == 1)
    test("Forwarding to an external address has no effect", not [x for x in SINK if "secret@external.invalid" in x[1]])
    # Valid SPF for the envelope, but a foreign From header: passes the spam filter, not Minorwarden
    mg("contacts", "add", KID, "teacher@school.invalid", "--receive", "allow")
    send(GM, [KID], "e4", ip="209.85.128.41", header_from="Teacher <teacher@school.invalid>")
    test("E4 Forged allowed sender held", wait(lambda: held("e4")) and not box(KID, "e4"))
    try:
        send(GM, [KID], "e7", ip="209.85.128.41", att=("X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*").encode()); ok = False
    except smtplib.SMTPResponseException as e:
        ok = e.smtp_code == 554
    if not os.environ.get("E2E_NO_AV"):  # requires ClamAV in rspamd
        test("E7 Malware from an allowed contact refused", ok)
    mg("contacts", "block", KID, GM, "--direction", "receive")
    send(GM, [KID], "e3", ip="209.85.128.41")
    test("E3 Blocked sender: dropped, logged, no reply", wait(lambda: i18n._("blocked") in mg("log").stdout) and not box(KID, "e3") and not held("e3") and not [x for x in SINK if GM in x[1]])
    with open(f"{T}/sieve/redirects") as fh:
        n = fh.read().count("redirect@external.invalid")
    test("Sieve redirect: no effect for the child, unchanged for the free account",
         n == len(glob.glob(f"{T}/mail/{DAD}/new/*")) > 0 and box(KID, "e1"))
    mg("contacts", "add", KID, KID2, "--send", "allow")
    send(KID, [KID2], "e25", login=KID)
    ok = wait(lambda: held("e25")) and not box(KID2, "e25")
    mg("contacts", "add", KID2, KID, "--receive", "allow")
    send(KID, [KID2], "e25b", login=KID)
    test("E25 Two protected accounts: both rule sets apply", ok and wait(lambda: box(KID2, "e25b")) and not held("e25b"))

    code = "from minorwarden import config,db,worker;c=config.load();worker.run_once(c,db.connect(c))"
    sh("runuser", "-u", "nobody", "--", "/usr/bin/python3", "-c", code)
    n = wait(lambda: [x for x in SINK if x[1] == [MUM]])
    test("Notification: parents informed, empty envelope, no content", n and all(x[0] == "" and "Crème" not in text(x[2]) for x in n))
    test("System notice reaches the child despite the incoming control", wait(lambda: box(KID, i18n._("Your message is waiting for approval"))))

    os.rename(f"{T}/mg.conf", f"{T}/mg.away")
    send(KID, [GRAN], "t17", login=KID); send(GM, [KID, DAD], "e22", ip="209.85.128.41"); send(DAD, [GRAN], "t17p", login=DAD)
    ok = wait(lambda: sink("t17p") and box(DAD, "e22")); time.sleep(1.5)
    q = sh("postqueue", "-p").stdout
    test("17/E22 Filter failure: protected mail waits, other mail keeps flowing", ok and not sink("t17") and not box(KID, "e22") and q.count("temporarily unavailable") >= 2 and "Minorwarden" not in q)
    os.rename(f"{T}/mg.away", f"{T}/mg.conf")
    os.rename(f"{T}/state/minorwarden.db", f"{T}/state/away")
    sh("postqueue", "-f"); time.sleep(2)
    test("18 Database failure: still nothing sent unchecked", not sink("t17"))
    r = sync(check=False)
    test("Sync during a database failure keeps the protection", r.returncode == 1 and KID in json.load(open(f"{T}/status.json"))["active"])
    os.rename(f"{T}/state/away", f"{T}/state/minorwarden.db")
    before = mg("pending", "list").stdout
    sh("postfix", "stop", check=False); sh("doveadm", "-c", f"{T}/dovecot.conf", "stop"); time.sleep(1)
    daemon("dovecot", "-c", f"{T}/dovecot.conf"); daemon("postfix", "start"); time.sleep(1); sh("postqueue", "-f")
    test("19 Restart: message is processed correctly afterwards", len(wait(lambda: sink("t17"), 20)) == 1 and MARK in text(sink("t17")[0][2]))
    test("19 Restart: waiting messages are kept", all(l.split()[0] in mg("pending", "list").stdout for l in before.splitlines()[1:]))
    mg("user", "disable", KID); sync(); time.sleep(0.5)
    send(KID, ["new@external.invalid"], "off", login=KID)
    r = wait(lambda: sink("off"))
    test("Protection disabled: account works as before", r and MARK not in text(r[0][2]) and dkim_ok(r[0][2]))


if __name__ == "__main__":
    try:
        setup(); run()
    except Exception as e:
        import traceback; traceback.print_exc(); results.append((str(e), False))
    finally:
        sh("postfix", "stop", check=False); sh("doveadm", "-c", f"{T}/dovecot.conf", "stop", check=False)
        bad = [n for n, ok in results if not ok]
        print(f"\n{len(results) - len(bad)} of {len(results)} passed")
        if bad and "--keep" in sys.argv:
            print("Working directory:", T)
        else:
            shutil.rmtree(T, ignore_errors=True)
        sys.exit(1 if bad else 0)
