# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Hand-over to Postfix (SMTP) and Dovecot (LMTP), scanning by rspamd."""
import http.client
import json
import re
import smtplib
import urllib.parse


from .i18n import _


class TempFail(Exception):
    """Temporary error: Postfix should try again."""


class PermFail(Exception):
    """Permanent refusal by the mail server."""


def _crlf(raw):
    return raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")


def _talk(client, sender, rcpts, raw):
    """All or nothing: if the server refuses one recipient, nothing is sent."""
    def need(code, msg, ok):
        if code not in ok:
            text = f"{code} {msg.decode('utf-8', 'replace')[:300]}"
            raise (PermFail if 500 <= code < 600 else TempFail)(text)
        return msg
    client.ehlo_or_helo_if_needed()
    opts = ["BODY=8BITMIME"] if client.has_extn("8bitmime") else []
    need(*client.mail(sender, opts), (250,))
    for r in rcpts:
        need(*client.rcpt(r), (250, 251))
    return need(*client.data(_crlf(raw)), (250,)).decode("utf-8", "replace")


def smtp_send(cfg, sender, rcpts, raw):
    try:
        with smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=60) as c:
            return _talk(c, sender, rcpts, raw)
    except (OSError, smtplib.SMTPException) as e:
        raise TempFail(f"SMTP: {e}") from e


def lmtp_deliver(cfg, sender, rcpt, raw):
    try:
        with smtplib.LMTP(cfg.lmtp_socket) as c:
            return _talk(c, sender, [rcpt], raw)
    except (OSError, smtplib.SMTPException) as e:
        raise TempFail(f"LMTP: {e}") from e


def without_verdicts(raw):
    """Copy without the spam marks of the first scan: rspamd would count them as another sign of spam."""
    head, sep, body = raw.replace(b"\r\n", b"\n").partition(b"\n\n")
    head = re.sub(rb"(?im)^X-(?:Spam|Spamd|Rspamd)(?:-[a-z0-9-]+)?[ \t]*:.*\n(?:[ \t].*\n)*", b"", head + b"\n")
    return head.rstrip(b"\n") + sep + body


def scan(cfg, raw, meta):
    """Second scan by rspamd; structured results instead of headers that can be forged."""
    u = urllib.parse.urlsplit(cfg.rspamd_url)
    headers = {k: v.encode("utf-8", "replace").decode("latin-1") for k, v in {
        "IP": meta.get("client_ip", ""), "Helo": meta.get("helo", ""),
        "Hostname": meta.get("hostname", ""), "From": meta.get("sender", ""),
        "Rcpt": meta.get("recipient", ""), "Queue-Id": meta.get("queue_id", "")}.items()
        if v and "\n" not in v and "\r" not in v}
    conn = http.client.HTTPConnection(u.hostname, u.port, timeout=30)
    try:
        conn.request("POST", "/checkv2", body=_crlf(without_verdicts(raw)), headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read())
        if resp.status != 200 or "symbols" not in data:
            raise TempFail(_("rspamd: unexpected response"))
        return data
    except (OSError, http.client.HTTPException, ValueError) as e:
        raise TempFail(f"rspamd: {e}") from e
    finally:
        conn.close()
