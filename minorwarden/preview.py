# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Safe preview: HTML is reduced to an allow list; no scripts, no external content."""
import html
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser

from .i18n import _

TAGS = set("p br div span b strong i em u s h1 h2 h3 h4 h5 h6 ul ol li table thead tbody tfoot tr td th "
           "blockquote pre code hr sub sup small big center font dl dt dd".split())
VOID = {"br", "hr"}
SKIP = {"script", "style", "head", "title", "iframe", "object", "svg", "math", "template", "noscript", "textarea", "select"}


class Clean(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.out, self.skip, self.links = [], 0, []

    def handle_starttag(self, tag, attrs):
        if tag in SKIP:
            self.skip += 1
        elif not self.skip:
            if tag in TAGS:
                self.out.append(f"<{tag}>")
            elif tag == "a":
                self.links.append(next((v for k, v in attrs if k == "href" and v), ""))
            elif tag == "img":
                self.out.append(f"<i>[{_('Image')}]</i>")

    def handle_endtag(self, tag):
        if tag in SKIP:
            self.skip = max(0, self.skip - 1)
        elif not self.skip and tag in TAGS and tag not in VOID:
            self.out.append(f"</{tag}>")
        elif tag == "a" and self.links:
            href = self.links.pop()  # show the target, but do not make it clickable
            if href and not self.skip:
                self.out.append(f" <small>[{html.escape(href[:300])}]</small>")

    def handle_data(self, data):
        if not self.skip:
            self.out.append(html.escape(data))


def sanitize(text):
    c = Clean()
    c.feed(text)
    c.close()
    return "".join(c.out)


def _text(part):
    data = part.get_payload(decode=True) or b""
    try:
        return data.decode(part.get_content_charset() or "utf-8", "replace")
    except LookupError:
        return data.decode("utf-8", "replace")


def analyse(raw):
    """Returns dict(text, html, attachments[(index, name, type, size)])."""
    msg = BytesParser(policy=policy.compat32).parsebytes(raw)
    res = {"text": "", "html": "", "attachments": []}
    for i, p in enumerate(msg.walk()):
        if p.is_multipart():
            continue
        name, ctype = p.get_filename(), p.get_content_type()
        if ctype == "text/plain" and not name and p.get_content_disposition() != "attachment":
            res["text"] += _text(p)[:500_000]
        elif ctype == "text/html" and not name and p.get_content_disposition() != "attachment":
            res["html"] += sanitize(_text(p)[:2_000_000])
        else:
            res["attachments"].append((i, str(name or ctype)[:200], ctype, len(p.get_payload(decode=True) or b"")))
    return res


def attachment(raw, index):
    msg = BytesParser(policy=policy.compat32).parsebytes(raw)
    for i, p in enumerate(msg.walk()):
        if i == index and not p.is_multipart():
            return str(p.get_filename() or "attachment.bin"), p.get_payload(decode=True) or b""
    return None
