# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Command line. When started as root, it switches to the user minorwarden at once."""
import argparse
import getpass
import json
import os
import pwd
import re
import sys

from . import auth, config, core, csvio, db, status
from .core import Actor, Refused
from .i18n import _, show

PERM = {"allow": "ALLOW", "approval": "APPROVAL_REQUIRED", "deny": "DENY"}


def days(v):
    m = re.fullmatch(r"(\d+)([dh]?)", v)
    if not m or (m[2] == "h" and int(m[1]) % 24):
        raise argparse.ArgumentTypeError(_("Duration such as 7d or 48h (whole days)"))
    return int(m[1]) // (24 if m[2] == "h" else 1)


def table(rows, head):
    rows = [[re.sub(r"[\x00-\x1f\x7f]", " ", str(c)) for c in r] for r in rows]
    w = [max(len(r[i]) for r in [head, *rows]) for i in range(len(head))]
    for r in [head, *rows]:
        print("  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip())


def parser():
    p = argparse.ArgumentParser(prog="minorwarden", description=_("Minorwarden administration"))
    sub = p.add_subparsers(dest="area", required=True)
    s = sub.add_parser("status", help=_("System status"))
    s.add_argument("--check", action="store_true", help=_("Monitoring: exit code 0 = ok, 2 = problem"))
    s.add_argument("--json", action="store_true")
    sub.add_parser("init", help=_("Create the database"))
    sub.add_parser("export-maps", help=_("(internal) data for the Postfix sync"))
    g = sub.add_parser("user", help=_("Protected accounts")).add_subparsers(dest="cmd", required=True)
    g.add_parser("list")
    for name in ("add", "set"):
        a = g.add_parser(name)
        a.add_argument("user"); a.add_argument("--label"); a.add_argument("--address", action="append")
        a.add_argument("--notify", action="append"); a.add_argument("--notify-mode", choices=["instant", "digest", "both"])
        a.add_argument("--out-ttl", type=int); a.add_argument("--in-ttl", type=int)
        a.add_argument("--disclaimer-file"); a.add_argument("--allow-domains", choices=["on", "off"])
    for name in ("enable", "disable"):
        g.add_parser(name).add_argument("user")
    g = sub.add_parser("account", help=_("Logins for parents/administrators")).add_subparsers(dest="cmd", required=True)
    g.add_parser("list")
    a = g.add_parser("add"); a.add_argument("login"); a.add_argument("--name", default="")
    a.add_argument("--role", choices=["admin", "guardian"], default="guardian")
    for name in ("passwd", "disable", "enable"):
        g.add_parser(name).add_argument("login")
    for name in ("assign", "unassign"):
        a = g.add_parser(name); a.add_argument("login"); a.add_argument("user")
    for area in ("contacts", "allowlist"):
        g = sub.add_parser(area, help=_("Contacts") if area == "contacts" else _("Shorthand for permissions to send")
                           ).add_subparsers(dest="cmd", required=True)
        g.add_parser("list").add_argument("user")
        for name in ("add", "update", "allow", "block", "remove") if area == "contacts" else ("add", "remove"):
            a = g.add_parser(name); a.add_argument("user"); a.add_argument("email")
            if area == "contacts" and name in ("add", "update"):
                a.add_argument("--send", choices=PERM); a.add_argument("--receive", choices=PERM)
                a.add_argument("--name"); a.add_argument("--category"); a.add_argument("--notes")
            if name in ("allow", "block"):
                a.add_argument("--direction", choices=["send", "receive", "both"], default="both")
            if name == "allow":
                a.add_argument("--expires", type=days)
        if area == "contacts":
            g.add_parser("export").add_argument("user")
            a = g.add_parser("import"); a.add_argument("user"); a.add_argument("file", help=_("- for standard input"))
    for area in ("pending", "incoming", "outgoing"):
        g = sub.add_parser(area, help=_("Waiting messages")).add_subparsers(dest="cmd", required=True)
        g.add_parser("list")
        for name in ("show", "approve", "reject", "delete"):
            a = g.add_parser(name); a.add_argument("id")
            if name == "approve" and area != "incoming":
                a.add_argument("--allow-send", action="append", default=[], metavar=_("ADDRESS"))
                a.add_argument("--allow-both", action="append", default=[], metavar=_("ADDRESS"))
                a.add_argument("--allow-replies", type=days, default=0)
                a.add_argument("--without-disclaimer", action="store_true")
            if name == "approve" and area != "outgoing":
                x = a.add_mutually_exclusive_group()
                x.add_argument("--allow-sender", action="store_true")
                x.add_argument("--allow-sender-both", action="store_true")
                x.add_argument("--allow-sender-for", type=days, default=0)
        if area == "incoming":
            a = g.add_parser("block"); a.add_argument("id")
            a.add_argument("--direction", choices=["receive", "both"], default="receive")
    a = sub.add_parser("log", help=_("Log")); a.add_argument("-n", type=int, default=30)
    return p


def need_user(con, name):
    u = core.get_user(con, name)
    if not u:
        raise Refused(_("Unknown protected account: {name}", name=name))
    return u


def do_user(cfg, con, actor, a):
    if a.cmd == "list":
        active = set(status.collect(cfg, con)["active"])
        table([[u["username"], u["label"], _("on") if u["enabled"] else _("off"),
                _("yes") if u["username"].lower() in active else _("no"), u["notify_mode"],
                f"{u['out_ttl_hours']}h/{u['in_ttl_hours']}h"] for u in con.execute("SELECT * FROM users ORDER BY username")],
              [_("ACCOUNT"), _("NAME"), _("PROTECTION"), _("IN POSTFIX"), _("MODE"), _("DEADLINE OUT/IN")])
        return
    if a.cmd in ("enable", "disable"):
        need_user(con, a.user)
        core.save_user(cfg, con, actor, a.user, enabled=int(a.cmd == "enable"))
    else:
        if (a.cmd == "add") == bool(core.get_user(con, a.user)):
            raise Refused(_("Account already exists") if a.cmd == "add" else _("Account not found"))
        f = {k: v for k, v in {"label": a.label, "addresses": a.address, "notify": a.notify, "notify_mode": a.notify_mode,
                               "out_ttl_hours": a.out_ttl, "in_ttl_hours": a.in_ttl}.items() if v is not None}
        if a.allow_domains:
            f["allow_domains"] = int(a.allow_domains == "on")
        if a.disclaimer_file:
            f["disclaimer"] = a.input
        core.save_user(cfg, con, actor, a.user, **f)
    print("ok")


def ask_password():
    if not sys.stdin.isatty():
        return sys.stdin.readline().rstrip("\n")
    pw = getpass.getpass(_("Password (at least 12 characters): "))
    if pw != getpass.getpass(_("Repeat: ")):
        raise Refused(_("Passwords do not match"))
    return pw


def do_account(cfg, con, actor, a):
    if a.cmd == "list":
        table([[r["login"], r["name"], r["role"], _("yes") if r["active"] else _("no"), r["u"] or ""] for r in con.execute(
            "SELECT a.*, (SELECT group_concat(username, ', ') FROM guardians g JOIN users u ON u.id=g.user_id "
            "WHERE g.account_id=a.id) u FROM accounts a ORDER BY login")], [_("LOGIN"), _("NAME"), _("ROLE"), _("ACTIVE"), _("ACCOUNTS")])
        return
    if a.cmd == "add":
        secret, uri = auth.create_account(con, a.login, a.name, a.role, ask_password())
        print(_("Login created. Enter this in the authenticator app (shown only once):") + f"\n  {secret}\n  {uri}")
        return
    row = con.execute("SELECT * FROM accounts WHERE login=?", (a.login,)).fetchone()
    if not row:
        raise Refused(_("Login not found"))
    pw = auth.hash_password(ask_password()) if a.cmd == "passwd" else None
    with db.tx(con):
        if pw:
            con.execute("UPDATE accounts SET pw_hash=? WHERE id=?", (pw, row["id"]))
        elif a.cmd in ("enable", "disable"):
            con.execute("UPDATE accounts SET active=? WHERE id=?", (int(a.cmd == "enable"), row["id"]))
        elif a.cmd == "assign":
            con.execute("INSERT OR IGNORE INTO guardians VALUES(?,?)", (row["id"], need_user(con, a.user)["id"]))
        else:
            con.execute("DELETE FROM guardians WHERE account_id=? AND user_id=?", (row["id"], need_user(con, a.user)["id"]))
        if a.cmd in ("passwd", "disable"):
            con.execute("DELETE FROM web_sessions WHERE account_id=?", (row["id"],))
        db.audit(con, actor.name, f"Login: {a.cmd}", "ok", getattr(a, "user", ""), detail=a.login)
    print("ok")


def do_contacts(cfg, con, actor, a):
    u = need_user(con, a.user)
    if a.cmd == "list":
        mark = lambda r, d: core.effective(r, d) + (" " + _("until {time}", time=core.fmt_time(r[d + "_until"])) if r[d + "_until"] else "")
        table([[r["id"], r["email"], r["display_name"], r["cat"] or "", mark(r, "send"), mark(r, "recv"),
                _("yes") if r["active"] else _("no")] for r in con.execute(
            "SELECT c.*, k.name cat FROM contacts c LEFT JOIN categories k ON k.id=c.category_id WHERE user_id=? "
            "ORDER BY email", (u["id"],)) if a.area == "contacts" or core.effective(r, "send") == "ALLOW"],
              [_("ID"), _("ADDRESS"), _("NAME"), _("CATEGORY"), _("SEND"), _("RECEIVE"), _("ACTIVE")])
        return
    if a.cmd == "export":
        sys.stdout.write(csvio.export(con, u))
        return
    if a.cmd == "import":
        print(_("{n} contacts imported", n=csvio.load(con, actor, u, a.input)))
        return
    row = con.execute("SELECT * FROM contacts WHERE user_id=? AND email=?", (u["id"], a.email.lower())).fetchone()
    if a.cmd == "remove":
        if not row:
            raise Refused(_("Contact not found"))
        core.delete_contact(con, actor, u, row["id"])
        print("ok")
        return
    f = {}
    if a.area == "allowlist":
        f = {"send_perm": "ALLOW", "active": 1}
    elif a.cmd in ("add", "update"):
        if (a.cmd == "add") == bool(row):
            raise Refused(_("Contact already exists") if row else _("Contact not found"))
        f = {k: v for k, v in {"send_perm": PERM.get(a.send), "recv_perm": PERM.get(a.receive),
                               "display_name": a.name, "notes": a.notes}.items() if v is not None}
        if a.category:
            cat = con.execute("SELECT id FROM categories WHERE name=?", (a.category,)).fetchone()
            if not cat:
                raise Refused(_("Unknown category"))
            f["category_id"] = cat[0]
    else:
        for d in {"send": ["send"], "receive": ["recv"], "both": ["send", "recv"]}[a.direction]:
            if a.cmd == "block":
                f.update({f"{d}_perm": "DENY", f"{d}_until": None})
            else:
                if row and row[f"{d}_perm"] == "DENY":
                    raise Refused(_("The contact is blocked. Remove the block first with “contacts update”."))
                f[f"{d}_until" if a.expires else f"{d}_perm"] = db.now() + a.expires * 86400 if a.expires else "ALLOW"
        f["active"] = 1
    core.save_contact(con, actor, u, a.email, **f)
    print("ok")


def do_messages(cfg, con, actor, a):
    want = {"incoming": "in", "outgoing": "out"}.get(a.area)
    if a.cmd == "list":
        table([[r["id"], _("Incoming") if r["direction"] == "in" else _("Outgoing"), r["username"], r["from_addr"] or r["env_sender"],
                r["r"], r["subject"][:50], core.fmt_time(r["expires_at"])] for r in con.execute(
            "SELECT m.*, u.username, (SELECT group_concat(address, ', ') FROM message_rcpts WHERE message_id=m.id) r "
            "FROM messages m JOIN users u ON u.id=m.user_id WHERE state='pending' AND (? IS NULL OR direction=?) "
            "ORDER BY created_at", (want, want))], [_("ID"), _("DIRECTION"), _("ACCOUNT"), _("SENDER"), _("RECIPIENT"), _("SUBJECT"), _("EXPIRES")])
        return
    m = core.get_message(con, actor, a.id)
    if want and m["direction"] != want:
        raise Refused(_("Wrong message direction"))
    if a.cmd == "show":
        au = json.loads(m["auth"])
        for k, v in ((_("Account"), m["username"]), (_("Status"), m["state"]), (_("Sender"), m["from_addr"]),
                     (_("Envelope"), m["env_sender"]), (_("Subject"), m["subject"]), (_("Size"), f"{m['size']} Bytes"),
                     (_("Received"), core.fmt_time(m["created_at"])), (_("Expires"), core.fmt_time(m["expires_at"])),
                     (_("Reasons"), "; ".join(_(core.REASONS.get(r, "Blocked")) for r in json.loads(m["reasons"]))),
                     (_("Proof of sender"), show(au.get("text", ""))), (_("Reply to"), au.get("reply_to", "")), (_("Last error"), show(m["last_error"]))):
            print(f"{k + ':':16}{v}")
        for r in core.message_rcpts(con, a.id):
            print(f"{_('Recipient') + ':':16}{r['address']} [{r['verdict']}]")
        return
    if a.cmd == "approve" and m["direction"] == "out":
        if getattr(a, "allow_sender", False) or getattr(a, "allow_sender_both", False) or getattr(a, "allow_sender_for", 0):
            raise Refused(_("This option is only valid for incoming messages"))
        core.approve_outgoing(cfg, con, actor, a.id, a.allow_send, a.allow_both, a.allow_replies, a.without_disclaimer)
    elif a.cmd == "approve":
        if getattr(a, "allow_send", None) or getattr(a, "allow_both", None) or getattr(a, "allow_replies", 0):
            raise Refused(_("This option is only valid for outgoing messages"))
        grant = "receive" if a.allow_sender else "both" if a.allow_sender_both else "temporary" if a.allow_sender_for else "once"
        core.approve_incoming(cfg, con, actor, a.id, grant, a.allow_sender_for)
    else:
        core.reject(cfg, con, actor, a.id, delete=a.cmd == "delete", block=a.direction if a.cmd == "block" else None)
    print("ok")


def read_input(a):
    """Read the given file while still running as the caller; the user minorwarden may not be able to open it."""
    name = getattr(a, "disclaimer_file", None) or getattr(a, "file", None)
    if name == "-":
        return sys.stdin.read()
    if name:
        with open(name, encoding="utf-8") as fh:
            return fh.read()
    return None


def drop_privileges():
    if os.geteuid() == 0 and not os.environ.get("MINORWARDEN_CONFIG"):
        pw = pwd.getpwnam("minorwarden")
        os.setgroups([]); os.setgid(pw.pw_gid); os.setuid(pw.pw_uid)
    os.umask(0o077)


def main(argv=None):
    try:
        config.load()  # sets the language of the help texts
    except (OSError, ValueError):
        pass
    a = parser().parse_args(argv)
    try:
        who = os.environ.get("SUDO_USER") or pwd.getpwuid(os.getuid()).pw_name
        a.input = read_input(a)
        drop_privileges()
        cfg = config.load()
        if a.area == "init":
            db.init(cfg)
            print("ok")
            return 0
        con = db.connect(cfg)
        actor = Actor(f"cli:{who}", True)
        if a.area == "export-maps":
            print(json.dumps([r[0].lower() for r in con.execute("SELECT username FROM users WHERE enabled=1")]))
        elif a.area == "status":
            s = status.collect(cfg, con)
            if a.json:
                print(json.dumps(s, ensure_ascii=False))
            elif a.check:
                print(("PROBLEM: " + "; ".join(s["problems"])) if s["problems"] else "OK", f"| incoming={s['pending_in']} "
                      f"outgoing={s['pending_out']} oldest_seconds={s['oldest_age']}")
            else:
                print(_("Protected accounts: {users} (active in Postfix: {active})\nWaiting:            "
                        "{incoming} incoming, {outgoing} outgoing\nAllowed:            {allowed} contacts", users=s["users"], active=len(s["active"]),
                        incoming=s["pending_in"], outgoing=s["pending_out"], allowed=s["allowed"]))
                print("\n".join("PROBLEM: " + p for p in s["problems"]) or _("No problems"))
            return 2 if a.check and s["problems"] else 0
        elif a.area == "log":
            table([[core.fmt_time(r["at"]), r["username"], r["actor"], show(r["action"]), show(r["result"]), r["sender"],
                    r["recipients"], show(r["detail"])] for r in con.execute("SELECT * FROM audit ORDER BY id DESC LIMIT ?", (a.n,))],
                  [_("TIME"), _("ACCOUNT"), _("BY"), _("ACTION"), _("RESULT"), _("SENDER"), _("RECIPIENT"), _("DETAIL")])
        else:
            {"user": do_user, "account": do_account, "contacts": do_contacts, "allowlist": do_contacts}.get(
                a.area, do_messages)(cfg, con, actor, a)
        return 0
    except (Refused, OSError, UnicodeDecodeError, db.sqlite3.Error) as e:
        print(_("Error: {error}", error=e), file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
