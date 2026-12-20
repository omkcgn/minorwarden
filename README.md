# Minorwarden

**[Installation guide](docs/INSTALL.md)** · [Deutsch](README.de.md) · [Installationsanleitung](docs/INSTALL.de.md)

**[Architecture](docs/ARCHITECTURE.md)** · **[Disclaimer](DISCLAIMER.md)**

Supervised e-mail accounts for children on your own mail server. **Whatever is not explicitly allowed is held**, both
outgoing and incoming, until a parent approves it. Other accounts on the server are not routed through Minorwarden.

> **Status: beta.** Tested on two servers: Ubuntu 22.04 (Postfix 3.6, rspamd 4.3, Apache, `hash`) and
> Ubuntu 24.04 (Postfix 3.8, rspamd 3.8, nginx, `lmdb`), both with Dovecot 2.3.
> Free software, provided "as is" without any warranty. It has not been independently reviewed for security, and no
> review is planned. Please read the [disclaimer](DISCLAIMER.md) before using it.

**Intended use:** parents accompanying the mail accounts of their minor children. The supervised account is told when its
outgoing messages are held; for incoming mail this is optional. Minorwarden is not meant for monitoring partners, employees or other adults, which is a criminal
offence in many places. Operators are responsible for the lawfulness of their setup.

## Features

- Per-contact permissions for each direction: allow, ask, deny, optionally time-limited
- Checks every envelope recipient, including Bcc, based on the authenticated SMTP login
- Allowed senders only pass if DMARC, SPF or DKIM confirms them
- Quarantine with e-mail notification, web interface (password + TOTP, no JavaScript) and CLI
- Optional per-account notice added to outgoing mail before DKIM signing
- Fails closed: if Minorwarden breaks, mail of supervised accounts waits in the Postfix queue; others keep working
- English and German: the web interface follows the browser, everything else the `language` setting
- No cloud services, no telemetry

## Requirements

- Linux with systemd, Python 3.10+, Flask, gunicorn
- Postfix with **virtual mailboxes**, SASL login and LMTP delivery to Dovecot; `hash`, `btree` or `lmdb` tables
- Dovecot **2.3** with LMTP and Sieve, exactly one `userdb` besides `prefetch`, full address as username
- rspamd as milter and as normal worker on `127.0.0.1:11333`; ClamAV in rspamd recommended
- Apache or nginx with TLS

Not supported: Dovecot 2.4, `recipient_delimiter`, local system mailboxes, containerised mail servers.

## Installation

**Follow the [step-by-step guide](docs/INSTALL.md).** It also covers web server, testing, updates and removal. In short:

Notifications, command line and the default notice are in English; add `--language de` to `install` for German.

```bash
apt-get install python3-flask gunicorn
deploy/setup.py check      # changes nothing
deploy/setup.py install --url https://minorwarden.example.org --notify-from minorwarden@example.org
deploy/setup.py enable     # backup, then hooks into Postfix and Dovecot; undone automatically on failure
```

Then configure the web server ([Apache](examples/apache.conf), [nginx](examples/nginx.conf)) and create the first accounts:

```bash
minorwarden account add admin --role admin
minorwarden user add child@example.org --label Child --notify parent@example.org
minorwarden user enable child@example.org
minorwarden status
```

**Before enabling an account, replace the default notice.** It is a generic text without reference to any
particular law (the German version cites § 106 BGB). Use `--disclaimer-file` and have your wording checked legally.

`deploy/setup.py disable` takes Minorwarden out of the mail flow; the database and held messages are kept.

## Side effects for supervised accounts

Personal Sieve rules (forwarding, vacation, sorting) and self-service alias forwarding stop working, because they would
bypass supervision. Global Sieve rules stay active.

## Tests

```bash
python3 -m unittest      # no mail server needed
python3 tests/e2e.py     # throwaway Postfix/Dovecot instance; root, test machines only
```

## Translating

The source is English. `minorwarden/locale/de.json` maps each English text to its German translation, including the default
notice and the date format. For another language, add `minorwarden/locale/<code>.json` of the same shape; it is picked up
automatically. The tests check every language file for missing texts and placeholders.

## Security

Reporting vulnerabilities: [SECURITY.md](SECURITY.md). Security design, rule precedence and known limitations:
[Architecture](docs/ARCHITECTURE.md).

## License

Copyright © 2026 Oliver M. Kittlitz. [AGPL-3.0](LICENSE) (`AGPL-3.0-only`). If you **modify** Minorwarden and let others use it over a network, you must offer
them the source of your version: set `source_url = https://...` in `/etc/minorwarden/minorwarden.conf` to show the link in
the page footer. Provided "as is", without any warranty, see
[DISCLAIMER.md](DISCLAIMER.md).
