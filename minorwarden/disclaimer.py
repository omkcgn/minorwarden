# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Adds the notice to text, HTML and multipart messages."""
import html
import quopri
import re
import secrets
from html.parser import HTMLParser

from .i18n import _
from .mime import MimeError, Part, parse

LINE = "-" * 60
DEFAULT_NOTICE = """Notice from the legal guardians

This e-mail account is used by a minor and is supervised by
their legal guardians.

No general consent has been given to legal transactions that
require the consent of the legal guardians. Where such consent
is required, it must be obtained separately.

Supervision of this account does not constitute consent to, or
approval of, declarations made through it.

This notice is added automatically by the mail server."""

CRYPTO = {"multipart/signed", "multipart/encrypted", "application/pkcs7-mime",
          "application/x-pkcs7-mime", "application/pgp-encrypted"}
PGP = re.compile(rb"^-----BEGIN PGP (SIGNED )?MESSAGE-----", re.M)
STRIP = ("DKIM-Signature", "X-Spam", "X-Spamd-Result", "X-Rspamd-Server",
         "X-Rspamd-Queue-Id", "X-Rspamd-Action")


def plain_block(text):
    return f"\n\n{LINE}\n\n{text.strip()}\n\n{LINE}\n"


def html_block(text):
    body = "<br>\n".join(html.escape(line) for line in text.strip().splitlines())
    style = ("display:block!important;visibility:visible!important;opacity:1!important;"
             "color:#333!important;background:#fff!important;font:13px/1.4 sans-serif!important;"
             "border-top:1px solid #888;border-bottom:1px solid #888;margin:24px 0;padding:12px 0")
    return f'\n<div style="{style}">{body}</div>\n'


def _decode(part):
    cte = str(part.msg.get("Content-Transfer-Encoding", "7bit")).strip().lower()
    data = part.body
    if cte == "quoted-printable":
        data = quopri.decodestring(data)
    elif cte == "base64":
        import base64
        try:
            data = base64.b64decode(b"".join(data.split()), validate=True)
        except ValueError as e:
            raise MimeError(_("broken Base64 encoding")) from e
    elif cte not in ("7bit", "8bit", "binary", ""):
        raise MimeError(_("unknown transfer encoding"))
    if PGP.search(data.replace(b"\r\n", b"\n")):
        raise MimeError(_("PGP content (signed or encrypted)"))
    charset = part.msg.get_content_charset() or "us-ascii"
    for cs in ([charset] if charset not in ("us-ascii", "ascii") else ["ascii", "utf-8", "cp1252"]):
        try:
            return data.decode(cs).replace("\r\n", "\n")
        except LookupError as e:
            raise MimeError(_("unknown character set {name}", name=charset[:40])) from e
        except UnicodeDecodeError:
            continue
    raise MimeError(_("Character set does not match the content"))


def _encode(part, text, extra=""):
    part.set_header("Content-Type", f'{part.ctype}; charset="utf-8"{extra}')
    part.set_header("Content-Transfer-Encoding", "quoted-printable")
    part.body = quopri.encodestring(text.encode("utf-8"))


class _Visible(HTMLParser):
    """Checks that the notice does not vanish inside comments, scripts and the like."""
    HIDDEN = {"script", "style", "title", "textarea", "template", "noscript", "head",
              "iframe", "object", "svg", "select", "noembed", "noframes", "xmp"}

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hidden, self.text = [], []

    def handle_starttag(self, tag, attrs):
        if tag in self.HIDDEN:
            self.hidden.append(tag)
        elif tag == "body":
            self.hidden = [t for t in self.hidden if t != "head"]

    def handle_endtag(self, tag):
        if tag in self.hidden:
            self.hidden.remove(tag)

    def handle_data(self, data):
        if not self.hidden:
            self.text.append(data)


def _add_html(text, disclaimer):
    block = html_block(disclaimer)
    ends = [m.start() for m in re.finditer(r"</body\s*>", text, re.I)] or \
           [m.start() for m in re.finditer(r"</html\s*>", text, re.I)]
    pos = ends[-1] if ends else len(text)
    new = text[:pos] + block + text[pos:]
    probe = _Visible()
    probe.feed(text[:pos] + "\nMGPROBE" + block)
    probe.close()
    squash = lambda s: " ".join(s.split())
    seen = squash("".join(probe.text))
    if squash("MGPROBE " + disclaimer) not in seen:
        raise MimeError(_("HTML would hide the notice"))
    return new


def _text_part(disclaimer):
    p = Part(b"Content-Type: text/plain\n\n")
    _encode(p, plain_block(disclaimer).lstrip("\n"))
    return p


def _modify(part, disclaimer):
    """Changes the text body. Returns False if there is none."""
    if part.ctype in ("text/plain", "text/html") and not part.is_attachment:
        text = _decode(part)
        if part.ctype == "text/html":
            _encode(part, _add_html(text, disclaimer))
        else:
            extra = ""
            for key in ("format", "delsp"):
                val = part.msg.get_param(key)
                if isinstance(val, str) and val.isalpha():
                    extra += f"; {key}={val}"
            _encode(part, text.rstrip("\n") + plain_block(disclaimer), extra)
        return True
    if part.ctype == "multipart/alternative":
        found = False
        for c in part.children:
            if _modify(c, disclaimer):
                found = True
            elif c.ctype != "text/calendar":
                raise MimeError(_("unsupported text alternative {name}", name=c.ctype[:60]))
        return found
    if part.children:
        return _modify(part.children[0], disclaimer)
    return False


def _wrap(root, disclaimer):
    """Message without a text body: original as part 1, notice as part 2."""
    inner_head = b"".join(m.group(0) for m in re.finditer(
        rb"(?im)^Content-[^:\n]*:.*\n(?:[ \t].*\n)*", root.head)) or b"Content-Type: text/plain\n"
    body = root.to_bytes()[len(root.head) + len(root.sep):]
    boundary = "=_minorwarden_" + secrets.token_hex(16)
    names = {m.group(1).decode("ascii", "ignore") for m in re.finditer(rb"(?im)^(Content-[^:\s]*)[ \t]*:", root.head)}
    root.drop_header(*names) if names else None
    root.set_header("MIME-Version", "1.0")
    root.set_header("Content-Type", f'multipart/mixed; boundary="{boundary}"')
    b = boundary.encode()
    root.children, root.pieces = [], []
    root.body = (b"--" + b + b"\n" + inner_head + b"\n" + body + b"\n--" + b + b"\n" +
                 _text_part(disclaimer).to_bytes() + b"\n--" + b + b"--\n")


def prepare(raw, disclaimer):
    """Returns the message ready for sending. MimeError if this is not reliably possible."""
    root = parse(raw)
    for p in root.walk():
        if p.ctype in CRYPTO:
            raise MimeError(_("digitally signed or encrypted"))
    attachments = [p.to_bytes() for p in root.walk() if p.is_attachment]
    if not _modify(root, disclaimer):
        _wrap(root, disclaimer)
    elif not root.msg.get("MIME-Version"):
        root.set_header("MIME-Version", "1.0")
    root.drop_header(*STRIP)
    out = root.to_bytes()
    check = parse(out)
    if not root.is_attachment:
        after = [p.to_bytes() for p in check.walk() if p.is_attachment]
        if attachments != after:
            raise MimeError(_("Attachments would not have stayed unchanged"))
    return out


def strip_only(raw):
    """Only removes internal scan headers and the earlier signature, which would become invalid."""
    head, sep, body = raw.partition(b"\n\n")
    head += b"\n"
    for name in STRIP:
        head = re.sub(rb"(?im)^" + re.escape(name.encode()) + rb"[ \t]*:.*\n(?:[ \t].*\n)*", b"", head)
    return head + b"\n" + body
