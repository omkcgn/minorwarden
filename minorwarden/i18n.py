# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Translation. The source language is English; locale/<language>.json maps each source text to its translation.

_()  language of the current request (web: browser), otherwise the configured language
_d() always the configured language (notifications)
The database holds the English source texts; show() translates them for display.
"""
import contextvars
import datetime
import glob
import json
import os

CATALOG = {"en": {}}
for _file in sorted(glob.glob(os.path.join(os.path.dirname(__file__), "locale", "*.json"))):
    with open(_file, encoding="utf-8") as _fh:
        CATALOG[os.path.basename(_file)[:-5]] = json.load(_fh)
LANGUAGES = tuple(CATALOG)
_current = contextvars.ContextVar("language", default=None)
_default = "en"


def set_default(lang):
    global _default
    if lang not in LANGUAGES:
        raise ValueError(f"language: {lang!r} is not one of {', '.join(LANGUAGES)}")
    _default = lang


def default():
    return _default


def use(lang):
    """Language of the current request; None = configured language."""
    _current.set(lang)


def current():
    return _current.get() or _default


def _tr(lang, text, kw):
    text = CATALOG[lang].get(text, text)
    return text.format(**kw) if kw else text


def _(text, /, **kw):
    return _tr(current(), text, kw)


def _d(text, /, **kw):
    return _tr(_default, text, kw)


def show(text):
    """Translate a stored text; several are joined by '; ', unknown ones are left as they are."""
    return "; ".join(_(p) for p in str(text).split("; "))


def fmt_time(ts, lang=None):
    return datetime.datetime.fromtimestamp(ts).strftime(_tr(lang or current(), "%Y-%m-%d %H:%M", {}))
