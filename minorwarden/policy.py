# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Deterministic rule evaluation (see docs/ARCHITECTURE.md, rule precedence)."""
from .db import now

ALLOW, APPROVAL, DENY = "ALLOW", "APPROVAL_REQUIRED", "DENY"


def _effective(row, direction, at):
    perm, until = row[f"{direction}_perm"], row[f"{direction}_until"]
    if perm == APPROVAL and until and until > at:
        return ALLOW
    return perm


def check(con, user, address, direction):
    """direction: 'send' or 'recv'. DENY always wins, also at domain level."""
    at, address = now(), address.lower()
    domain = "@" + address.rsplit("@", 1)[-1]
    rows = {r["email"].lower(): r for r in con.execute(
        "SELECT * FROM contacts WHERE user_id=? AND active=1 AND email IN (?,?)",
        (user["id"], address, domain))}
    verdicts = {k: _effective(r, direction, at) for k, r in rows.items()}
    if DENY in verdicts.values():
        return DENY
    if verdicts.get(address) == ALLOW:
        return ALLOW
    if user["allow_domains"] and verdicts.get(domain) == ALLOW:
        return ALLOW
    return APPROVAL


def _aligned(a, b):
    a, b = a.lower().strip("."), b.lower().strip(".")
    return bool(a and b and "." in a and "." in b) and (
        a == b or a.endswith("." + b) or b.endswith("." + a))


def authenticated(scan, from_addr, env_sender):
    """Evaluates rspamd symbols. Returns (ok, short text)."""
    sym, dom = scan.get("symbols", {}), from_addr.rsplit("@", 1)[-1]
    if any(s in sym for s in ("DMARC_POLICY_REJECT", "DMARC_POLICY_QUARANTINE", "DMARC_POLICY_SOFTFAIL",
                              "DMARC_BAD_POLICY")):
        return False, "DMARC failed"
    if "DMARC_POLICY_ALLOW" in sym:
        return True, "DMARC valid"
    for opt in (sym.get("R_DKIM_ALLOW", {}).get("options") or []):
        if _aligned(str(opt).split(":", 1)[0], dom):
            return True, "DKIM valid (domain matches)"
    if "R_SPF_ALLOW" in sym and env_sender and _aligned(env_sender.rsplit("@", 1)[-1], dom):
        return True, "SPF valid (domain matches)"
    return False, "no matching SPF/DKIM/DMARC result"
