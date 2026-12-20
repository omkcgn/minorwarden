# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Sign-in of parents/administrators: scrypt, TOTP (RFC 6238), server-side sessions."""
import base64
import hashlib
import hmac
import logging
import secrets
import struct
import time
import urllib.parse

from .core import Actor, Refused
from .db import audit, now, tx
from .i18n import _

log = logging.getLogger("minorwarden")
IDLE, ABSOLUTE = 1800, 12 * 3600
N, R, P = 2 ** 15, 8, 1


def hash_password(pw):
    if len(pw) < 12:
        raise Refused(_("The password must have at least 12 characters"))
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(pw.encode(), salt=salt, n=N, r=R, p=P, maxmem=64 * 2 ** 20)
    return f"scrypt${N}${R}${P}${salt.hex()}${dk.hex()}"


def check_password(pw, stored):
    _, n, r, p, salt, dk = stored.split("$")
    got = hashlib.scrypt(pw.encode(), salt=bytes.fromhex(salt), n=int(n), r=int(r), p=int(p), maxmem=64 * 2 ** 20)
    return hmac.compare_digest(got.hex(), dk)


_DUMMY = "scrypt$32768$8$1$" + "00" * 16 + "$" + "00" * 64


def totp(secret, step):
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    o = mac[-1] & 15
    return f"{(struct.unpack('>I', mac[o:o + 4])[0] & 0x7fffffff) % 1000000:06d}"


def create_account(con, login, name, role, password):
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    login = login.strip().lower()
    if not login or len(login) > 100 or role not in ("admin", "guardian"):
        raise Refused(_("Invalid login or role"))
    with tx(con):
        if con.execute("SELECT 1 FROM accounts WHERE login=?", (login,)).fetchone():
            raise Refused(_("Login already exists"))
        con.execute("INSERT INTO accounts(login,name,role,pw_hash,totp_secret,created_at) VALUES(?,?,?,?,?,?)",
                    (login, name, role, hash_password(password), secret, now()))
        audit(con, "cli", "Login created", "ok", detail=f"{login} ({role})")
    label = urllib.parse.quote(f"Minorwarden:{login}")
    return secret, f"otpauth://totp/{label}?secret={secret}&issuer=Minorwarden"


def login(con, name, password, code, ip):
    name = name.strip().lower()[:100]
    since = now() - 900
    by_ip, by_name = f"ip:{ip}", f"login:{name}"
    fails = lambda k: con.execute("SELECT count(*) FROM login_failures WHERE key=? AND at>?", (k, since)).fetchone()[0]
    if fails(by_ip) >= 20 or fails(by_name) >= 8:
        log.warning("login throttled login=%r ip=%s", name, ip)
        raise Refused(_("Too many attempts. Please try again in 15 minutes."))
    acc = con.execute("SELECT * FROM accounts WHERE login=? AND active=1", (name,)).fetchone()
    ok = check_password(password[:1000], acc["pw_hash"] if acc else _DUMMY) and acc is not None
    step = 0
    if ok:
        cur = int(time.time()) // 30
        step = next((s for s in (cur, cur - 1, cur + 1) if s > acc["totp_last"] and
                     hmac.compare_digest(totp(acc["totp_secret"], s).encode(),
                                         code.replace(" ", "").encode("utf-8", "replace"))), 0)
    with tx(con):
        if step:  # every one-time code is valid only once
            step = step if con.execute("UPDATE accounts SET totp_last=? WHERE id=? AND totp_last<?",
                                       (step, acc["id"], step)).rowcount else 0
        if not step:
            con.executemany("INSERT INTO login_failures VALUES(?,?)", [(by_ip, now()), (by_name, now())])
            audit(con, name or "-", "Sign-in", "failed", detail=ip)
        else:
            token, csrf = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
            con.execute("DELETE FROM login_failures WHERE key=?", (by_name,))
            con.execute("INSERT INTO web_sessions VALUES(?,?,?,?,?)",
                        (hashlib.sha256(token.encode()).hexdigest(), acc["id"], csrf, now(), now()))
            audit(con, name, "Sign-in", "ok", detail=ip)
    if not step:
        log.warning("login failed login=%r ip=%s", name, ip)
        raise Refused(_("Sign-in failed"))
    return token


def session(con, token):
    """Returns (Actor, csrf, account row) or None. Permissions are read anew for every request."""
    if not token:
        return None
    h = hashlib.sha256(token.encode()).hexdigest()
    row = con.execute("SELECT s.csrf, s.created_at, s.seen_at, a.* FROM web_sessions s JOIN accounts a "
                      "ON a.id=s.account_id WHERE s.token_hash=? AND a.active=1", (h,)).fetchone()
    if not row or row["seen_at"] < now() - IDLE or row[1] < now() - ABSOLUTE:
        return None
    if row["seen_at"] < now() - 60:
        con.execute("UPDATE web_sessions SET seen_at=? WHERE token_hash=?", (now(), h))
    ids = frozenset(r[0] for r in con.execute("SELECT user_id FROM guardians WHERE account_id=?", (row["id"],)))
    return Actor(row["login"], row["role"] == "admin", ids), row["csrf"], row


def logout(con, token):
    con.execute("DELETE FROM web_sessions WHERE token_hash=?", (hashlib.sha256(token.encode()).hexdigest(),))
