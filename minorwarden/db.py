# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""SQLite access and schema. Times are Unix seconds (UTC)."""
import contextlib
import os
import sqlite3
import time

from .i18n import _, _d

CATEGORIES = ["Family", "Friends", "School", "Teachers", "Clubs", "Leisure",
              "Doctors and health", "Trusted people", "Authorities", "Companies",
              "Newsletters", "Other"]

SETTINGS = {"log_retention_days": "90", "digest_hour": "18", "reply_days": "7",
            "notify_admin_on_block": "0"}

SCHEMA = """
CREATE TABLE users(
  id INTEGER PRIMARY KEY,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  label TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 0,
  disclaimer TEXT NOT NULL,
  out_ttl_hours INTEGER NOT NULL DEFAULT 72 CHECK(out_ttl_hours BETWEEN 1 AND 2160),
  in_ttl_hours INTEGER NOT NULL DEFAULT 336 CHECK(in_ttl_hours BETWEEN 1 AND 2160),
  reminder_hours INTEGER NOT NULL DEFAULT 0 CHECK(reminder_hours >= 0),
  notify_mode TEXT NOT NULL DEFAULT 'instant' CHECK(notify_mode IN ('instant','digest','both')),
  child_notice_in INTEGER NOT NULL DEFAULT 0,
  allow_domains INTEGER NOT NULL DEFAULT 0,
  last_digest INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL);
CREATE TABLE user_addresses(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  address TEXT NOT NULL UNIQUE COLLATE NOCASE);
CREATE TABLE notify_addresses(
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  address TEXT NOT NULL COLLATE NOCASE, PRIMARY KEY(user_id, address));
CREATE TABLE accounts(
  id INTEGER PRIMARY KEY,
  login TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name TEXT NOT NULL DEFAULT '',
  role TEXT NOT NULL CHECK(role IN ('admin','guardian')),
  pw_hash TEXT NOT NULL,
  totp_secret TEXT NOT NULL,
  totp_last INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL);
CREATE TABLE guardians(
  account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  PRIMARY KEY(account_id, user_id));
CREATE TABLE web_sessions(
  token_hash TEXT PRIMARY KEY,
  account_id INTEGER NOT NULL REFERENCES accounts(id) ON DELETE CASCADE,
  csrf TEXT NOT NULL, created_at INTEGER NOT NULL, seen_at INTEGER NOT NULL);
CREATE TABLE login_failures(key TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX ix_login ON login_failures(key, at);
CREATE TABLE categories(id INTEGER PRIMARY KEY, name TEXT NOT NULL UNIQUE);
CREATE TABLE contacts(
  id INTEGER PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  email TEXT NOT NULL COLLATE NOCASE,
  first_name TEXT NOT NULL DEFAULT '', last_name TEXT NOT NULL DEFAULT '',
  display_name TEXT NOT NULL DEFAULT '', organisation TEXT NOT NULL DEFAULT '',
  category_id INTEGER REFERENCES categories(id) ON DELETE SET NULL,
  notes TEXT NOT NULL DEFAULT '',
  send_perm TEXT NOT NULL DEFAULT 'APPROVAL_REQUIRED'
    CHECK(send_perm IN ('ALLOW','APPROVAL_REQUIRED','DENY')),
  recv_perm TEXT NOT NULL DEFAULT 'APPROVAL_REQUIRED'
    CHECK(recv_perm IN ('ALLOW','APPROVAL_REQUIRED','DENY')),
  send_until INTEGER, recv_until INTEGER,
  active INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL, created_by TEXT NOT NULL,
  updated_at INTEGER NOT NULL, updated_by TEXT NOT NULL,
  UNIQUE(user_id, email));
CREATE TABLE messages(
  id TEXT PRIMARY KEY,
  direction TEXT NOT NULL CHECK(direction IN ('out','in')),
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  state TEXT NOT NULL CHECK(state IN
    ('pending','releasing','released','rejected','deleted','expired','blocked','failed')),
  dedup TEXT NOT NULL UNIQUE,
  env_sender TEXT NOT NULL, from_addr TEXT NOT NULL, subject TEXT NOT NULL,
  reasons TEXT NOT NULL, auth TEXT NOT NULL DEFAULT '{}',
  size INTEGER NOT NULL, sha256 TEXT NOT NULL,
  created_at INTEGER NOT NULL, expires_at INTEGER NOT NULL,
  decided_at INTEGER, decided_by TEXT, reminded INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '');
CREATE INDEX ix_msg ON messages(state, direction, user_id);
CREATE TABLE message_rcpts(
  message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
  address TEXT NOT NULL, verdict TEXT NOT NULL);
CREATE TABLE dispatches(
  dedup TEXT PRIMARY KEY, user_id INTEGER NOT NULL, msgid_hash TEXT NOT NULL,
  from_addr TEXT NOT NULL, state TEXT NOT NULL, at INTEGER NOT NULL);
CREATE INDEX ix_disp ON dispatches(msgid_hash);
CREATE TABLE outbox(
  id INTEGER PRIMARY KEY, channel TEXT NOT NULL CHECK(channel IN ('smtp','lmtp')),
  rcpt TEXT NOT NULL, subject TEXT NOT NULL, body TEXT NOT NULL,
  created_at INTEGER NOT NULL, next_try INTEGER NOT NULL, tries INTEGER NOT NULL DEFAULT 0,
  last_error TEXT NOT NULL DEFAULT '');
CREATE TABLE audit(
  id INTEGER PRIMARY KEY, at INTEGER NOT NULL, username TEXT NOT NULL DEFAULT '',
  direction TEXT NOT NULL DEFAULT '', sender TEXT NOT NULL DEFAULT '',
  recipients TEXT NOT NULL DEFAULT '', actor TEXT NOT NULL, action TEXT NOT NULL,
  result TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '');
CREATE INDEX ix_audit ON audit(at);
CREATE TABLE counters(name TEXT PRIMARY KEY, value INTEGER NOT NULL, last_at INTEGER NOT NULL);
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
"""


def connect(cfg, create=False):
    if not create and not os.path.exists(cfg.db_path):
        raise sqlite3.OperationalError(_("Database is missing"))
    con = sqlite3.connect(cfg.db_path, timeout=10, isolation_level=None)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA synchronous=FULL")
    return con


def init(cfg):
    os.makedirs(cfg.state_dir, mode=0o700, exist_ok=True)
    os.makedirs(cfg.spool, mode=0o700, exist_ok=True)
    con = connect(cfg, create=True)
    try:
        con.execute("PRAGMA journal_mode=WAL")
        if con.execute("PRAGMA user_version").fetchone()[0] == 0:
            con.executescript("BEGIN IMMEDIATE;" + SCHEMA + "PRAGMA user_version=1; COMMIT;")
            con.executemany("INSERT INTO categories(name) VALUES(?)", [(_d(c),) for c in CATEGORIES])
            con.executemany("INSERT INTO settings VALUES(?,?)", SETTINGS.items())
        os.chmod(cfg.db_path, 0o600)
    finally:
        con.close()


@contextlib.contextmanager
def tx(con):
    """Write transaction; complete rollback on errors."""
    con.execute("BEGIN IMMEDIATE")
    try:
        yield con
    except BaseException:
        con.execute("ROLLBACK")
        raise
    con.execute("COMMIT")


def now():
    return int(time.time())


def setting(con, key):
    row = con.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row[0] if row else SETTINGS[key]


def count(con, name):
    con.execute("INSERT INTO counters VALUES(?,1,?) ON CONFLICT(name) DO UPDATE "
                "SET value=value+1, last_at=excluded.last_at", (name, now()))


def audit(con, actor, action, result, username="", direction="", sender="", recipients="", detail=""):
    con.execute("INSERT INTO audit(at,username,direction,sender,recipients,actor,action,result,detail)"
                " VALUES(?,?,?,?,?,?,?,?,?)",
                (now(), username, direction, sender, recipients, actor, action, result, detail))
