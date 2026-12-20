# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Web interface. Runs unprivileged behind the web server on a Unix socket."""
import hmac
import json
import logging

from markupsafe import Markup
from flask import Flask, Response, abort, g, make_response, redirect, render_template, request, url_for

from werkzeug.wrappers import Response as BaseResponse

from . import __version__
from . import auth, config, core, csvio, db, preview, status
from .filter import setup_log
from .i18n import LANGUAGES, _, _d, current, show, use

log = logging.getLogger("minorwarden")
BaseResponse.autocorrect_location_header = False  # relative redirects, independent of the Host header
PERM_LABEL = {"ALLOW": "Allowed", "APPROVAL_REQUIRED": "Approval required", "DENY": "Blocked"}
STATE_LABEL = {"pending": "waiting", "releasing": "in progress", "released": "approved", "rejected": "rejected",
               "deleted": "deleted", "expired": "expired", "blocked": "blocked", "failed": "failed"}
DURATIONS = [(1, "24 hours"), (2, "48 hours"), (7, "7 days"), (14, "14 days"), (30, "30 days")]


def create_app(cfg=None):
    cfg = cfg or config.load()
    setup_log(cfg, "web")
    app = Flask(__name__)
    app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024
    app.jinja_env.filters["when"] = lambda t: core.fmt_time(t) if t else ""
    app.jinja_env.filters["iso"] = lambda t: csvio._day(t)
    app.jinja_env.globals.update(version=__version__, source_url=cfg.source_url, durations=DURATIONS, _=_, show=show,
                                 _h=lambda text, **kw: Markup(_(text)).format(**kw), language=current,
                                 perm_label=lambda p: _(PERM_LABEL[p]), perms=tuple(PERM_LABEL), state_label=lambda s: _(STATE_LABEL[s]),
                                 effective=core.effective, reason=lambda r: _(core.REASONS.get(r, "Explicitly blocked")))
    cookie = "__Host-minorwarden" if cfg.cookie_secure else "minorwarden"

    @app.before_request
    def before():
        use(request.accept_languages.best_match(LANGUAGES))
        if request.endpoint == "static":
            return None
        g.con = db.connect(cfg)
        s = auth.session(g.con, request.cookies.get(cookie))
        g.actor, g.csrf, g.account = s or (None, "", None)
        if request.endpoint == "login":
            return None
        if not s:
            return redirect(url_for("login")) if request.method == "GET" else abort(403)
        if request.method == "POST" and not hmac.compare_digest(
                request.form.get("csrf", "").encode("utf-8", "replace"), g.csrf.encode()):
            log.warning("csrf mismatch login=%s", g.actor.name)
            abort(403)
        return None

    @app.teardown_request
    def teardown(_):
        con = g.pop("con", None)
        if con:
            con.close()

    @app.after_request
    def headers(r):
        r.headers.setdefault("Content-Security-Policy", "default-src 'none'; style-src 'self'; frame-src 'self'; "
                             "form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
        r.headers["X-Content-Type-Options"] = "nosniff"
        r.headers["Referrer-Policy"] = "no-referrer"
        if request.endpoint != "static":
            r.headers["Cache-Control"] = "no-store"
        return r

    @app.errorhandler(core.Refused)
    def refused(e):
        code = 404 if isinstance(e, core.Forbidden) else 400
        return page("error.html", text=str(e)), code

    @app.errorhandler(db.sqlite3.Error)
    def dberror(e):
        log.error("database error: %s", e)
        return Response(_("The database is not available. No messages are delivered unchecked."), 503,
                        mimetype="text/plain")

    for code, text in ((403, "Access denied"), (404, "Page not found"), (405, "Not allowed"),
                       (413, "File is too large")):
        app.register_error_handler(code, lambda e, c=code, t=text: (page("error.html", text=_(t)), c))

    def page(name, **kw):
        return render_template(name, actor=getattr(g, "actor", None), csrf=getattr(g, "csrf", ""),
                               ok=request.args.get("ok") == "1", **kw)

    def done(endpoint, **kw):
        return redirect(url_for(endpoint, ok=1, **kw), 303)

    def my_users():
        rows = g.con.execute("SELECT * FROM users ORDER BY username").fetchall()
        return [u for u in rows if g.actor.admin or u["id"] in g.actor.user_ids]

    def user_or_404(uid):
        u = g.con.execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if not u or (not g.actor.admin and uid not in g.actor.user_ids):
            raise core.Forbidden(_("Account not found"))
        return u

    def messages(where, *args, limit=200):
        ids = [u["id"] for u in my_users()] or [-1]
        return g.con.execute(
            "SELECT m.*, u.username, u.label, (SELECT group_concat(address, ', ') FROM message_rcpts WHERE message_id=m.id) r "
            f"FROM messages m JOIN users u ON u.id=m.user_id WHERE m.user_id IN ({','.join('?' * len(ids))}) AND {where} "
            "ORDER BY m.created_at DESC LIMIT ?", (*ids, *args, limit)).fetchall()

    @app.route("/login", methods=["GET", "POST"])
    def login():
        error = ""
        if request.method == "POST":
            # login CSRF: only accept forms from our own site
            if request.headers.get("Sec-Fetch-Site", "same-origin") not in ("same-origin", "none"):
                abort(403)
            ip = request.headers.get("X-Forwarded-For", "").split(",")[-1].strip() or "local"
            try:
                token = auth.login(g.con, request.form.get("login", ""), request.form.get("password", ""),
                                   request.form.get("code", ""), ip)
                r = make_response(redirect(url_for("dashboard"), 303))
                r.set_cookie(cookie, token, secure=cfg.cookie_secure, httponly=True, samesite="Strict", path="/")
                return r
            except core.Refused as e:
                error = str(e)
        return page("login.html", error=error), 401 if error else 200

    @app.post("/logout")
    def logout():
        auth.logout(g.con, request.cookies[cookie])
        r = make_response(redirect(url_for("login"), 303))
        r.delete_cookie(cookie, path="/", secure=cfg.cookie_secure)
        return r

    @app.get("/")
    def dashboard():
        ids = [u["id"] for u in my_users()] or [-1]
        soon = g.con.execute(
            f"SELECT c.*, u.username FROM contacts c JOIN users u ON u.id=c.user_id WHERE c.user_id IN ({','.join('?' * len(ids))}) "
            "AND (c.send_until BETWEEN ? AND ? OR c.recv_until BETWEEN ? AND ?) ORDER BY u.username",
            (*ids, db.now(), db.now() + 3 * 86400, db.now(), db.now() + 3 * 86400)).fetchall()
        return page("dashboard.html", s=status.collect(cfg, g.con, g.actor), users=my_users(), soon=soon,
                    denied=messages("state IN ('rejected','blocked')", limit=5))

    @app.get("/incoming")
    def incoming():
        return page("list.html", title=_("Incoming mail"), rows=messages("state='pending' AND direction='in'"))

    @app.get("/outgoing")
    def outgoing():
        return page("list.html", title=_("Outgoing mail"), rows=messages("state='pending' AND direction='out'"))

    @app.get("/message/<mid>")
    def message(mid):
        m = core.get_message(g.con, g.actor, mid)
        u = user_or_404(m["user_id"])
        rcpts = [(r["address"], core.policy.check(g.con, u, r["address"], "send") if m["direction"] == "out" else "")
                 for r in core.message_rcpts(g.con, mid)]
        body = None
        if m["state"] == "pending":
            body = preview.analyse(core.read_body(cfg, m))
        return page("message.html", m=m, u=u, rcpts=rcpts, body=body, auth=json.loads(m["auth"]),
                    reasons=json.loads(m["reasons"]), reply_days=int(db.setting(g.con, "reply_days")))

    @app.get("/message/<mid>/html")
    def message_html(mid):
        m = core.get_message(g.con, g.actor, mid)
        body = preview.analyse(core.read_body(cfg, m))["html"]
        r = Response("<!doctype html><meta charset=utf-8><body>" + body, mimetype="text/html")
        r.headers["Content-Security-Policy"] = "default-src 'none'; sandbox; frame-ancestors 'self'"
        return r

    @app.get("/message/<mid>/attachment/<int:index>")
    def message_attachment(mid, index):
        m = core.get_message(g.con, g.actor, mid)
        if "malware" in json.loads(m["reasons"]) or "not_scanned" in json.loads(m["reasons"]):
            raise core.Refused(_("This attachment is not offered for security reasons"))
        found = preview.attachment(core.read_body(cfg, m), index)
        if not found:
            abort(404)
        name = "".join(c if c.isalnum() or c in "._- " else "_" for c in found[0])[:120] or "attachment"
        r = Response(found[1], mimetype="application/octet-stream")
        r.headers.set("Content-Disposition", "attachment", filename=name.encode("ascii", "replace").decode().replace("?", "_"))
        r.headers["Content-Security-Policy"] = "default-src 'none'; sandbox"
        return r

    @app.post("/message/<mid>/decide")
    def decide(mid):
        m = core.get_message(g.con, g.actor, mid)
        f, act = request.form, request.form.get("action", "")
        back = "incoming" if m["direction"] == "in" else "outgoing"
        if act in ("reject", "delete"):
            core.reject(cfg, g.con, g.actor, mid, delete=act == "delete")
        elif act == "block" and m["direction"] == "in":
            core.reject(cfg, g.con, g.actor, mid, block="both" if f.get("scope") == "both" else "receive")
        elif act == "approve" and m["direction"] == "in":
            core.approve_incoming(cfg, g.con, g.actor, mid, f.get("grant", "once"), f.get("days", 0))
        elif act == "approve":
            grant, chosen = f.get("grant", "once"), f.getlist("rcpt")
            if grant not in ("once", "send", "both", "replies"):
                raise core.Refused(_("Unknown type of approval"))
            if grant in ("send", "both") and not chosen:
                raise core.Refused(_("Please select at least one recipient"))
            core.approve_outgoing(cfg, g.con, g.actor, mid, chosen if grant == "send" else (), chosen if grant == "both" else (),
                                  f.get("days", 0) if grant == "replies" else 0, f.get("without_notice") == "1")
        else:
            raise core.Refused(_("Unknown action"))
        return done(back)

    @app.get("/contacts")
    def contacts_home():
        us = my_users()
        return redirect(url_for("contacts", uid=us[0]["id"])) if us else page("error.html", text=_("No account assigned yet"))

    @app.get("/contacts/<int:uid>")
    def contacts(uid):
        u, q = user_or_404(uid), request.args.get("q", "")[:100]
        cat, only = request.args.get("category", "", type=str), request.args.get("only", "")
        sql, args = "SELECT c.*, k.name cat FROM contacts c LEFT JOIN categories k ON k.id=c.category_id WHERE c.user_id=?", [uid]
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            sql += " AND (" + " OR ".join(f"c.{x} LIKE ? ESCAPE '\\'" for x in
                                          ("email", "display_name", "first_name", "last_name", "organisation")) + ")"
            args += [like] * 5
        if cat.isdigit():
            sql += " AND c.category_id=?"
            args.append(int(cat))
        if only == "blocked":
            sql += " AND (c.send_perm='DENY' OR c.recv_perm='DENY')"
        elif only == "temporary":
            sql += " AND (c.send_until IS NOT NULL OR c.recv_until IS NOT NULL)"
        return page("contacts.html", u=u, users=my_users(), q=q, cat=cat, only=only, cats=categories(),
                    rows=g.con.execute(sql + " ORDER BY c.email LIMIT 1000", args).fetchall())

    def categories():
        return g.con.execute("SELECT * FROM categories ORDER BY name").fetchall()

    def contact_fields(f):
        out = {k: f.get(k, "").strip() for k in ("first_name", "last_name", "display_name", "organisation", "notes")}
        out.update(send_perm=f.get("send_perm"), recv_perm=f.get("recv_perm"),
                   send_until=csvio.parse_time(f.get("send_until")), recv_until=csvio.parse_time(f.get("recv_until")),
                   active=int(f.get("active") == "1"))
        c = f.get("category_id", "")
        if c and not g.con.execute("SELECT 1 FROM categories WHERE id=?", (c,)).fetchone():
            raise core.Refused(_("Unknown category"))
        out["category_id"] = int(c) if c else None
        return out

    @app.route("/contacts/<int:uid>/new", methods=["GET", "POST"])
    def contact_new(uid):
        u = user_or_404(uid)
        if request.method == "POST":
            mail = request.form.get("email", "").strip().lower()
            if g.con.execute("SELECT 1 FROM contacts WHERE user_id=? AND email=?", (uid, mail)).fetchone():
                raise core.Refused(_("This contact already exists"))
            core.save_contact(g.con, g.actor, u, mail, **contact_fields(request.form))
            return done("contacts", uid=uid)
        return page("contact.html", u=u, c=None, cats=categories())

    def contact_or_404(uid, cid):
        c = g.con.execute("SELECT * FROM contacts WHERE id=? AND user_id=?", (cid, uid)).fetchone()
        return c or abort(404)

    @app.route("/contacts/<int:uid>/<int:cid>", methods=["GET", "POST"])
    def contact(uid, cid):
        u = user_or_404(uid)
        c = contact_or_404(uid, cid)
        if request.method == "POST":
            core.save_contact(g.con, g.actor, u, c["email"], **contact_fields(request.form))
            return done("contacts", uid=uid)
        return page("contact.html", u=u, c=c, cats=categories())

    @app.post("/contacts/<int:uid>/<int:cid>/permissions")
    def contact_perms(uid, cid):
        u = user_or_404(uid)
        c = contact_or_404(uid, cid)
        core.save_contact(g.con, g.actor, u, c["email"], send_perm=request.form.get("send_perm"),
                          recv_perm=request.form.get("recv_perm"))
        return done("contacts", uid=uid)

    @app.post("/contacts/<int:uid>/<int:cid>/delete")
    def contact_delete(uid, cid):
        core.delete_contact(g.con, g.actor, user_or_404(uid), cid)
        return done("contacts", uid=uid)

    @app.get("/contacts/<int:uid>/export.csv")
    def contacts_export(uid):
        r = Response("\ufeff" + csvio.export(g.con, user_or_404(uid)), mimetype="text/csv")
        r.headers.set("Content-Disposition", "attachment", filename="contacts.csv")
        return r

    @app.post("/contacts/<int:uid>/import")
    def contacts_import(uid):
        u, up = user_or_404(uid), request.files.get("file")
        try:
            text = up.read().decode("utf-8") if up else ""
        except UnicodeDecodeError:
            raise core.Refused(_("The file must be UTF-8 encoded")) from None
        csvio.load(g.con, g.actor, u, text)
        return done("contacts", uid=uid)

    @app.get("/blocklist")
    def blocklist():
        ids = [u["id"] for u in my_users()] or [-1]
        rows = g.con.execute(f"SELECT c.*, u.username FROM contacts c JOIN users u ON u.id=c.user_id WHERE c.user_id IN "
                             f"({','.join('?' * len(ids))}) AND (send_perm='DENY' OR recv_perm='DENY') ORDER BY email", ids).fetchall()
        return page("blocklist.html", rows=rows)

    @app.get("/settings")
    def settings():
        return page("settings.html", users=my_users(), cats=categories(), vals={
            k: db.setting(g.con, k) for k in db.SETTINGS}, accounts=g.con.execute(
            "SELECT a.*, (SELECT group_concat(username, ', ') FROM guardians x JOIN users u ON u.id=x.user_id "
            "WHERE x.account_id=a.id) users FROM accounts a ORDER BY login").fetchall() if g.actor.admin else [])

    @app.post("/settings")
    def settings_save():
        if not g.actor.admin:
            abort(403)
        lim = {"log_retention_days": (1, 3650), "digest_hour": (0, 23), "reply_days": (1, 365), "notify_admin_on_block": (0, 1)}
        with db.tx(g.con):
            for k, (lo, hi) in lim.items():
                v = request.form.get(k, "0")
                if not v.isdigit() or not lo <= int(v) <= hi:
                    raise core.Refused(_("Invalid value"))
                g.con.execute("INSERT INTO settings VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
            db.audit(g.con, g.actor.name, "Settings changed", "ok")
        return done("settings")

    @app.post("/categories")
    def category_save():
        if not g.actor.admin:
            abort(403)
        name, cid = request.form.get("name", "").strip()[:60], request.form.get("id", "")
        with db.tx(g.con):
            if request.form.get("action") == "remove":
                g.con.execute("DELETE FROM categories WHERE id=?", (cid,))
            elif not name or g.con.execute("SELECT 1 FROM categories WHERE name=?", (name,)).fetchone():
                raise core.Refused(_("Name is missing or already exists"))
            else:
                g.con.execute("INSERT INTO categories(name) VALUES(?)", (name,))
            db.audit(g.con, g.actor.name, "Categories changed", "ok")
        return done("settings")

    @app.route("/account/new", methods=["GET", "POST"], defaults={"uid": None})
    @app.route("/account/<int:uid>", methods=["GET", "POST"])
    def account(uid):
        if uid is None and not g.actor.admin:
            abort(403)
        u = user_or_404(uid) if uid is not None else None
        if request.method == "POST":
            f = request.form
            num = lambda k: int(f.get(k)) if f.get(k, "").isdigit() else -1
            kw = dict(label=f.get("label", "").strip()[:100], disclaimer=f.get("disclaimer", "").replace("\r\n", "\n"),
                      out_ttl_hours=num("out_ttl_hours"), in_ttl_hours=num("in_ttl_hours"), reminder_hours=max(0, num("reminder_hours")),
                      notify_mode=f.get("notify_mode"), child_notice_in=int(f.get("child_notice_in") == "1"),
                      allow_domains=int(f.get("allow_domains") == "1"), notify=f.get("notify", "").split())
            if kw["notify_mode"] not in ("instant", "digest", "both"):
                raise core.Refused(_("Invalid notification mode"))
            if g.actor.admin:
                kw.update(enabled=int(f.get("enabled") == "1"), addresses=f.get("addresses", "").split())
            if not u and core.get_user(g.con, f.get("username", "").strip()):
                raise core.Refused(_("Account already exists"))
            core.save_user(cfg, g.con, g.actor, u["username"] if u else f.get("username", ""), **kw)
            return done("settings")
        lst = lambda t: "\n".join(r[0] for r in g.con.execute(f"SELECT address FROM {t} WHERE user_id=?", (uid,)))
        return page("account.html", u=u, addresses=lst("user_addresses"), notify=lst("notify_addresses"),
                    default_notice=_d(core.disclaimer.DEFAULT_NOTICE))

    @app.get("/log")
    def log_view():
        names = [u["username"] for u in my_users()] or ["-"]
        n = max(0, request.args.get("page", 0, type=int))
        where, args = ("1=1", []) if g.actor.admin else (f"username IN ({','.join('?' * len(names))})", names)
        return page("log.html", page=n, rows=g.con.execute(
            f"SELECT * FROM audit WHERE {where} ORDER BY id DESC LIMIT 100 OFFSET ?", (*args, n * 100)).fetchall())

    return app
