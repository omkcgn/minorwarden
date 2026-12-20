# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Byte-exact MIME tree: unchanged parts stay exactly as they are."""
import re
from email import policy
from email.parser import BytesHeaderParser
from email.utils import getaddresses

from .i18n import _


class MimeError(Exception):
    """The message cannot be processed reliably."""


def normalise(raw):
    return raw.replace(b"\r\n", b"\n")


class Part:
    def __init__(self, raw, depth=0):
        if depth > 20:
            raise MimeError(_("nested too deeply"))
        if raw.startswith(b"\n"):
            self.head, self.sep, self.body = b"", b"\n", raw[1:]
        else:
            i = raw.find(b"\n\n")
            if i < 0:
                self.head, self.sep, self.body = raw, b"", b""
            else:
                self.head, self.sep, self.body = raw[:i + 1], b"\n", raw[i + 2:]
        self.msg = BytesHeaderParser(policy=policy.compat32).parsebytes(self.head + b"\n")
        for h in ("Content-Type", "Content-Transfer-Encoding", "Content-Disposition"):
            if len(self.msg.get_all(h, [])) > 1:
                raise MimeError(_("{header} occurs more than once", header=h))
        self.children, self.pieces = [], []
        self.ctype = self.msg.get_content_type()
        if self.msg.get_content_maintype() == "multipart":
            self._split(depth)

    def _split(self, depth):
        boundary = self.msg.get_boundary()
        if not boundary:
            raise MimeError(_("Multipart without boundary"))
        b = re.escape(boundary.encode("utf-8", "surrogateescape"))
        marks = list(re.finditer(rb"(?:\A|(?<=\n))--" + b + rb"(--)?[ \t]*(?:\n|\Z)", self.body))
        if not marks or marks[0].group(1):
            raise MimeError(_("Multipart without parts"))
        self.pieces = [self.body[:marks[0].start()]]
        closed = False
        for n, m in enumerate(marks):
            if m.group(1):
                self.pieces.append(self.body[m.start():])
                closed = True
                break
            end = marks[n + 1].start() if n + 1 < len(marks) else len(self.body)
            content, tail = self.body[m.end():end], b""
            if n + 1 < len(marks) and content.endswith(b"\n"):
                content, tail = content[:-1], b"\n"
            child = Part(content, depth + 1)
            self.children.append(child)
            self.pieces += [m.group(0), child, tail]
        if not closed:
            raise MimeError(_("Multipart without closing boundary"))

    def to_bytes(self):
        body = self.body if not self.children else b"".join(
            p.to_bytes() if isinstance(p, Part) else p for p in self.pieces)
        return self.head + self.sep + body

    def drop_header(self, *names):
        for name in names:
            self.head = re.sub(rb"(?im)^" + re.escape(name.encode()) + rb"[ \t]*:.*\n(?:[ \t].*\n)*",
                               b"", self.head if self.head.endswith(b"\n") or not self.head
                               else self.head + b"\n")

    def set_header(self, name, value):
        self.drop_header(name)
        self.head += f"{name}: {value}\n".encode("ascii")
        self.sep = b"\n"

    def walk(self):
        yield self
        for c in self.children:
            yield from c.walk()

    @property
    def is_attachment(self):
        return self.msg.get_content_disposition() == "attachment" or bool(self.msg.get_filename())


def parse(raw):
    part = Part(raw)
    if part.to_bytes() != raw:
        raise MimeError(_("Ambiguous MIME structure"))
    return part


ADDR = re.compile(r"^[^\s<>@\"(),:;\\\x00-\x1f\x7f]{1,64}@[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


def clean_address(value, allow_domain=False):
    """Normalises an address; ValueError on invalid syntax."""
    v = value.strip().lower()
    if len(v) > 254 or ".." in v:
        raise ValueError(_("Invalid e-mail address"))
    if allow_domain and re.fullmatch(r"@[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+", v):
        return v
    if not ADDR.match(v):
        raise ValueError(_("Invalid e-mail address"))
    return v


def single_from(msg):
    """Exactly one From header with exactly one address, otherwise None (ambiguous)."""
    headers = msg.get_all("From", [])
    if len(headers) != 1:
        return None
    raw = str(headers[0])
    addrs = [a for _, a in getaddresses([raw]) if a]
    if len(addrs) != 1 or raw.count("<") > 1:
        return None
    try:
        addr = clean_address(addrs[0])
    except ValueError:
        return None
    # Simple cross-check: a trailing <...> must contain the same address.
    m = re.search(r"<([^<>]*)>\s*$", raw.strip())
    if m and m.group(1).strip().lower() != addr:
        return None
    return addr


def header_text(msg, name, limit=300):
    """Decoded header without control characters - for display and log."""
    from email.header import decode_header
    out = ""
    try:
        for chunk, cs in decode_header(str(msg.get(name, ""))):
            out += chunk if isinstance(chunk, str) else chunk.decode(
                cs if cs and cs != "unknown-8bit" else "utf-8", "replace")
    except Exception:  # broken encoding: show the raw text
        out = str(msg.get(name, ""))
    out = out.encode("utf-8", "replace").decode("utf-8")
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+", " ", out).strip()[:limit]
