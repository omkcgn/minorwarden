# SPDX-FileCopyrightText: 2026 Oliver M. Kittlitz
# SPDX-License-Identifier: AGPL-3.0-only
"""Technical configuration (paths, sockets). Functional settings are kept in the database."""
import configparser
import os
from dataclasses import dataclass, fields

from . import i18n

DEFAULT_PATH = "/etc/minorwarden/minorwarden.conf"


@dataclass
class Config:
    state_dir: str = "/var/lib/minorwarden"
    base_url: str = "https://minorwarden.example.org"
    notify_from: str = "minorwarden@example.org"
    smtp_host: str = "127.0.0.1"
    smtp_port: int = 25
    lmtp_socket: str = "/run/minorwarden-lmtp/lmtp.sock"
    rspamd_url: str = "http://127.0.0.1:11333"
    sync_status: str = "/run/minorwarden-sync/status.json"
    language: str = "en"  # notifications, command line, defaults; the web interface follows the browser
    map_type: str = "hash"  # Postfix table type, read by minorwarden-sync only
    source_url: str = ""  # link to the source code in the page footer (AGPL, section 13)
    scan_limit: int = 25_000_000
    cookie_secure: bool = True
    log_stderr: bool = False

    @property
    def db_path(self):
        return os.path.join(self.state_dir, "minorwarden.db")

    @property
    def spool(self):
        return os.path.join(self.state_dir, "spool")

    @property
    def trigger(self):
        return os.path.join(self.state_dir, "sync.trigger")


def load(path=None):
    path = path or os.environ.get("MINORWARDEN_CONFIG") or DEFAULT_PATH
    cp = configparser.ConfigParser(interpolation=None)
    with open(path, encoding="utf-8") as fh:
        cp.read_file(fh)
    sec, kw = cp["minorwarden"], {}
    known = {f.name: f.type for f in fields(Config)}
    for key in sec:
        if key not in known:
            raise ValueError(f"unknown setting: {key}")
        typ = known[key]
        kw[key] = sec.getboolean(key) if typ is bool else sec.getint(key) if typ is int else sec[key]
    cfg = Config(**kw)
    i18n.set_default(cfg.language)
    return cfg
