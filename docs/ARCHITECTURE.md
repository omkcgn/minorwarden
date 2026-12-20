# Architecture

[Deutsch](ARCHITECTURE.de.md) · [Overview](../README.md) · [Installation](INSTALL.md) · [Disclaimer](../DISCLAIMER.md)

This document explains how Minorwarden works and why it was built this way. It is meant for administrators who want to judge
it, and for developers who want to change it.

## 1. Goals

1. **Whatever is not explicitly allowed is held**, in both directions.
2. **Fail closed:** an error must never lead to unchecked delivery. Mail waits instead.
3. **Other accounts stay unaffected:** their mail is not routed through Minorwarden.
4. **Little privilege:** only one small program without arguments runs as root in daily operation.
5. **Nothing leaves the server** except the mail itself and notifications to the parents.

## 2. Overview

```
Outgoing
  mail program / webmail
    -> Postfix (SMTP login)  -- smtpd_data_restrictions: login is protected? -->  minorwarden-out
    -> rules, notice         -- allowed -->  Postfix 127.0.0.1:25 -> rspamd (DKIM signature) -> recipient
                             -- otherwise -> spool + database, parents are notified

Incoming
  internet / local sender
    -> Postfix + rspamd -> alias expansion  -- transport_maps: mailbox is protected? -->  minorwarden-in
    -> second scan, rules    -- allowed -->  Dovecot (own LMTP socket) -> mailbox
                             -- otherwise -> spool + database, parents are notified

Decision
  parents -> web server (TLS) -> web interface --+
  root    -> command line ----------------------+-> same checks -> Postfix or Dovecot
```

## 3. Components

| Component | User | Task |
|---|---|---|
| `minorwarden-filter` | `minorwarden` | started by Postfix for each message; decides and delivers or holds |
| `minorwarden-worker` | `minorwarden` | notifications, deadlines, reminders, summaries and cleanup, every 15 seconds |
| `minorwarden-web` | `minorwarden` | web interface (Flask, gunicorn) on a Unix socket only the web server can open |
| `minorwarden` | `minorwarden` | command line; started by root, it gives up root before opening the database |
| `minorwarden-sync` | root | writes the Postfix and Dovecot tables; on changes and every 10 minutes |
| `minorwarden-check` | root, then `minorwarden` | self-check every 5 minutes |
| `deploy/setup.py` | root | installation, hook-in and removal; not used in daily operation |

The source code in `minorwarden/`:

| Module | Content |
|---|---|
| `filter.py` | entry point for Postfix, exit codes |
| `core.py` | accepting, holding, approving, rejecting; contacts and accounts |
| `policy.py` | rule evaluation and proof of the sender |
| `mime.py`, `disclaimer.py` | reading messages, adding the notice |
| `transport.py` | SMTP to Postfix, LMTP to Dovecot, scan by rspamd |
| `preview.py` | safe display of held messages |
| `auth.py`, `web.py`, `cli.py` | sign-in, web interface, command line |
| `worker.py`, `status.py` | background service, self-check |
| `db.py`, `config.py`, `csvio.py`, `i18n.py` | database, settings, CSV, translations |

Web interface and command line call the same functions in `core.py`. A rule therefore applies regardless of where a decision
is made.

## 4. Hook-in to Postfix and Dovecot

| Place | Setting | Purpose |
|---|---|---|
| `main.cf` | `smtpd_data_restrictions` with table `sasl` | routes mail to `minorwarden-out` by **SMTP login** (`FILTER`) |
| `main.cf` | `transport_maps` with table `transport` | routes protected mailboxes to `minorwarden-in` |
| `main.cf` | `virtual_alias_maps` with table `alias` | maps protected addresses to themselves, so forwarding cannot bypass the filter |
| `main.cf` | two recipient limits | outgoing: all recipients together; incoming: one call per mailbox |
| `master.cf` | `minorwarden-out`, `minorwarden-in` | `pipe` services, at most 10 processes each |
| Dovecot `conf.d/99-minorwarden.conf` | LMTP socket and `userdb` | delivery by Minorwarden; switches off personal Sieve scripts |
| Dovecot, existing `userdb` | `result_success = continue-ok` | lets the second `userdb` add its setting |

The own entries are placed before existing ones. Outgoing mail is identified by the login, not by the sender address, which
can be chosen freely. The rule applies to every port with login. Incoming mail is routed after alias expansion, so
aliases and distribution lists that lead to a protected mailbox are covered too.

**Tables.** `minorwarden-sync` fetches the list of protected accounts from the database, checks every name and, for new accounts,
whether the mailbox exists, builds each table separately, reads it back and only then replaces the old one atomically. If anything fails, the old
tables, and thus the protection, stay in place. Protection counts as effective only when the account is in the live table.

## 5. Outgoing mail

1. Postfix starts the filter with login, envelope sender and **all envelope recipients**, including Bcc.
2. If the same message was already handled, the filter stops (protection against duplicates).
3. One recipient is blocked: nothing is sent, the content is not stored, the child is told.
4. The message is held if a recipient is not allowed, if the sender address does not belong to the account, or if the notice
   cannot be added safely.
5. Otherwise the notice is added and the message goes to Postfix on `127.0.0.1:25`. It does not enter the filter again there, because
   this connection has no login. rspamd signs the final version with DKIM.

A message goes to all recipients or to none. The address that was entered is checked; a distribution list counts as one recipient.

**Notice.** It is added to the text and HTML part. Attachments are compared before and after and must be identical. Signed or
encrypted messages, and those with a structure that cannot be handled safely, are held. They leave without the notice only after explicit
confirmation, which is logged.

## 6. Incoming mail

1. rspamd checks the message on arrival, as for all accounts. Clear spam and malware is already refused there.
2. Postfix starts the filter once per protected mailbox.
3. The sender is blocked (From or envelope address): not delivered, only logged. External senders get no reply.
4. Minorwarden has rspamd scan the message a second time and reads the structured result. Headers in the message are not
   trusted, because they could be forged.
5. Delivery needs **all** of the following; otherwise the message is held:
   - exactly one unambiguous From address,
   - this address is allowed for receiving,
   - the sender is proven (see below),
   - the scan took place and found nothing.

**Proof of the sender:** DMARC valid, or DKIM or SPF valid with a domain matching the From address. Failed DMARC always counts as not
proven. For local senders, the SMTP login must equal the From address, or Minorwarden itself must have sent the message shortly before.

Bounces for messages Minorwarden has sent for the account are delivered directly.

## 7. Rule precedence

| Rank | Rule | Result |
|---|---|---|
| 1 | refused by rspamd or ClamAV on arrival | refused, never reaches Minorwarden |
| 2 | `DENY`, also for the whole domain | not delivered, only logged |
| 3 | malware or refusal in the second scan | held, cannot be approved |
| 4 | approval of the individual message | delivered; not possible while `DENY` applies |
| 5 | permanent `ALLOW` or unexpired temporary permission | delivered at once, if the proofs above are given |
| 6 | everything else | held |

- Permissions apply per account, contact and direction.
- Inactive contacts are treated as if they did not exist. This includes their block.
- Domain permissions (`@school.example`) are off by default per account and do not apply to subdomains.

## 8. Held messages

```
            +-> rejected / deleted / expired          content deleted
pending ----+
   ^        +-> releasing --> released                content deleted
   |                |
   +----------------+  delivery failed or interrupted
blocked: final from the start, content never stored
```

- A single conditional database update decides who may handle a message. Of two simultaneous approvals, exactly one wins.
- Before delivery, the content is compared with the stored SHA-256 checksum, and blocks are checked again.
- An approval interrupted by a crash returns to the waiting list after 15 minutes with a note. It is **never repeated
  automatically**, because the message may already have arrived.
- Deadlines: outgoing 72 hours, incoming 14 days, adjustable per account. Then the content is deleted. For outgoing mail the
  child is told, external senders are not.

## 9. Behaviour on errors

| Failure | Effect |
|---|---|
| filter crashes, program or database missing | exit code 75: Postfix keeps the message and tries again |
| Dovecot not reachable | incoming mail waits in the Postfix queue |
| rspamd not reachable in the second scan | incoming message is held as not scanned |
| worker stops | filtering continues; no notifications and deadlines; the self-check reports it |
| web interface stops | filtering continues; decisions by command line |
| sync fails | existing tables stay; new accounts are shown as not yet effective |
| table `sasl` or `transport` missing or damaged | **Postfix temporarily refuses mail of all users** (4xx) |

Postfix tries for `maximal_queue_lifetime` (5 days by default), then the mail is returned as undeliverable.

**Duplicates instead of loss:** if the server crashes exactly between acceptance by Postfix and the database entry, a message can
arrive twice. The opposite order could lose it.

## 10. Data

Everything is in `/var/lib/minorwarden` (mode 0700): the SQLite database `minorwarden.db` and the directory `spool` with one file
per held message (mode 0600). The content is **not encrypted** there.

| Tables | Content |
|---|---|
| `users`, `user_addresses`, `notify_addresses` | protected accounts, settings, notice, own addresses, recipients of notifications |
| `contacts`, `categories` | contacts with permission per direction and expiry |
| `messages`, `message_rcpts` | held and blocked messages: sender, recipients, subject, reasons, state; no content |
| `dispatches` | checksums against duplicates and to recognise own messages; own sender address and time |
| `outbox` | notifications not yet sent |
| `audit`, `counters` | log of decisions and changes, error counters |
| `accounts`, `guardians`, `web_sessions`, `login_failures` | logins, assignments, sessions, failed attempts |
| `settings` | global settings |

| Data | Kept for |
|---|---|
| content of held messages | until the decision or the deadline |
| details of decided messages, log | 90 days |
| checksums | 30 days |
| sessions, failed sign-ins | 1 day |

For mail between allowed contacts, Minorwarden stores neither recipients nor subject. The mail server's own log is independent of this.

Notifications contain sender, recipients and subject, but no content. If a parent's address is with another provider,
this information goes there.

## 11. Security design

**Boundaries.** Filter, worker, web interface and command line run as `minorwarden`, without access to mailboxes or the
configuration of the mail server. Worker and web interface are additionally restricted by systemd. `minorwarden-sync` takes only a
list of names from this user and checks each against a strict pattern. `minorwarden` can therefore influence **who** is
protected, but not write arbitrary configuration.

**Sign-in.** Password (scrypt) and one-time code (TOTP), each code valid once. After 8 failed attempts per login or 20 per IP address,
sign-in is blocked for 15 minutes. Sessions end after 30 minutes of inactivity, at the latest after 12 hours. Only the checksum of the session key is stored.

**Permissions.** Administrators see everything, guardians only their assigned accounts. This is checked anew for every request. Logins,
passwords and assignments can only be changed on the command line.

**Display of untrusted mail.** HTML is reduced to harmless elements, without scripts, images and links, and shown in an
isolated frame. The interface uses no JavaScript, and a strict Content Security Policy forbids it. Changes need a CSRF token.

**Not protected against:**

- users with root or a local shell on the server,
- a compromised mail server, web server or parent's device,
- mail through other providers and other ways of communication,
- webmail that submits without login or with a shared login.

The design has not been independently reviewed, see [Disclaimer](../DISCLAIMER.md).

## 12. Design decisions

**Why not a milter?** `milter_default_action` applies to all users. A failure would either block everyone or let mail of protected
accounts pass. With `pipe`, Postfix starts a process per message: there is no permanent filter service that could fail, and no
additional port.

**Why not the Postfix HOLD queue?** Its approvals need root, and it holds whole messages: mail to a
protected and an unprotected mailbox would be held for both.

**Why SQLite?** One server, few writes, no additional service. WAL mode and `synchronous=FULL` protect against loss on a crash.

**Why a second scan?** The filter needs reliable results for SPF, DKIM and DMARC. Headers could come from the sender.

**Why switch off personal Sieve rules?** The child could otherwise forward mail unchecked.

**The price:** starting a process per message costs time. This is meant for family accounts, not for mass mail. And the tables
in `main.cf` affect all users if they are damaged, which is why they are verified before every replacement.

## 13. Known limitations

- Messages over 25 MB to protected accounts are always held, because they count as not scanned.
- Mailing lists and forwarding without matching SPF or DKIM are held even for known senders.
- Mail from a local adult whose sender address differs from the login is held.
- Hiding the notice with an HTML comment or tag is detected, hiding it with elaborate CSS not reliably. The text part still contains it.
- The copy under "Sent" is created by the mail program and does not contain the notice.
- Not supported: Dovecot 2.4, `recipient_delimiter`, local system mailboxes, mail servers in containers.
- Untested: distributions other than Ubuntu, `btree` tables, several administrators working at the same time.

## 14. Tests

| Suite | What it checks | Where |
|---|---|---|
| `python3 -m unittest` | rules, notice, web interface, sign-in, setup, translations | anywhere, no mail server |
| `tests/e2e.py` | real Postfix and Dovecot in a throwaway instance, failures and restarts | test machines only, root |
| `tests/live.py` | acceptance after installation with two test mailboxes | on the installed server |
