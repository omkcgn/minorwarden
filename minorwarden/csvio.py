# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""CSV import and export of contacts."""
import csv
import datetime
import io

from . import core
from .db import tx
from .i18n import _

COLS = ["email", "first_name", "last_name", "display_name", "organisation", "category", "notes",
        "send", "receive", "send_until", "receive_until", "active"]


def _safe(v):
    """Protects against formula execution in spreadsheet programs."""
    v = "" if v is None else str(v)
    return "'" + v if v[:1] in "=+-@\t\r" and v else v


def _day(ts):
    return datetime.datetime.fromtimestamp(ts).isoformat(timespec="minutes") if ts else ""


def parse_time(v):
    if not v:
        return None
    try:
        return int(datetime.datetime.fromisoformat(v).timestamp())
    except (ValueError, OverflowError):
        raise core.Refused(_("Invalid date: {value}", value=v[:40])) from None


def export(con, user):
    out = io.StringIO()
    w = csv.writer(out, delimiter=";")
    w.writerow(COLS)
    for r in con.execute("SELECT c.*, k.name cat FROM contacts c LEFT JOIN categories k ON k.id=c.category_id "
                         "WHERE user_id=? ORDER BY email", (user["id"],)):
        w.writerow([_safe(x) for x in (r["email"], r["first_name"], r["last_name"], r["display_name"],
                                       r["organisation"], r["cat"], r["notes"], r["send_perm"], r["recv_perm"],
                                       _day(r["send_until"]), _day(r["recv_until"]), r["active"])])
    return out.getvalue()


def load(con, actor, user, text):
    """All or nothing: on an error, no line is imported."""
    actor.need(user["id"])
    text = text.lstrip("\ufeff")
    rows = list(csv.DictReader(io.StringIO(text), delimiter=";" if ";" in text.split("\n", 1)[0] else ","))
    if not rows or "email" not in rows[0] or len(rows) > 5000:
        raise core.Refused(_("The CSV file is empty, too large or has no “email” column"))
    cats = {r["name"].lower(): r["id"] for r in con.execute("SELECT * FROM categories")}
    with tx(con):
        for n, raw in enumerate(rows, 2):
            r = {k: (v or "").strip().removeprefix("'") for k, v in raw.items() if isinstance(k, str) and
                 not isinstance(v, list)}
            fields = {k: r[k] for k in COLS[1:5] + ["notes"] if k in r}
            if r.get("category"):
                if r["category"].lower() not in cats:
                    raise core.Refused(_("Line {n}: unknown category {name}", n=n, name=r["category"][:60]))
                fields["category_id"] = cats[r["category"].lower()]
            for src, dst in (("send", "send_perm"), ("receive", "recv_perm")):
                fields[dst] = r.get(src) or "APPROVAL_REQUIRED"
            for src, dst in (("send_until", "send_until"), ("receive_until", "recv_until")):
                fields[dst] = parse_time(r.get(src))
            fields["active"] = 0 if r.get("active") == "0" else 1
            try:
                core._write_contact(con, actor, user, r["email"], fields)
            except core.Refused as e:
                raise core.Refused(_("Line {n}: {error}", n=n, error=e)) from None
    return len(rows)
