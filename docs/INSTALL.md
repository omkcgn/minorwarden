# Installing Minorwarden step by step

[Deutsch](INSTALL.de.md) · [Overview](../README.md)

Minorwarden is provided "as is", without warranty and without an independent security review. Read the
[disclaimer](../DISCLAIMER.md) first. How it works: [Architecture](ARCHITECTURE.md).

This guide takes you from an existing mail server to the first supervised account. It assumes Ubuntu 22.04 or 24.04;
other distributions are untested. Run all commands as root, in the given order.

**Replace these example values everywhere:**

| Example | Meaning |
|---|---|
| `minorwarden.example.org` | host name of the web interface |
| `minorwarden@example.org` | sender of the notifications |
| `mail.example.org` | your mail server |
| `child@example.org` | account to be supervised |
| `parent@example.org` | address that receives the notifications |

**What happens to your mail server?** Steps 1 to 8 do not touch the mail flow. Step 9 changes Postfix and Dovecot, makes a
backup first and undoes everything if something fails. Even then, nothing changes for anyone until you enable
protection for an account in step 11.

## Step 1: Check the requirements

Minorwarden extends a working mail server; it does not set one up. You need:

- Postfix with **virtual mailboxes** (`virtual_mailbox_maps`) that delivers to Dovecot over LMTP
- Dovecot **2.3** with LMTP and Sieve; users sign in with their full address
- rspamd as milter (port 11332) and normal worker (port 11333)
- Apache or nginx, and systemd

Quick look at what you have:

```bash
postconf mail_version virtual_mailbox_maps virtual_transport smtpd_milters recipient_delimiter
dovecot --version
systemctl is-active postfix dovecot rspamd
```

`virtual_transport` must begin with `lmtp:`, the Dovecot version with `2.3`, and `recipient_delimiter` must be empty. If one
of these does not fit, stop here: such servers are not supported yet. Step 5 checks all other points automatically.

**Webmail:** it must sign in to SMTP as the respective user. Roundcube does so with `$config['smtp_user'] = '%u';`.
Webmail that submits without a login or with a shared one bypasses the supervision of outgoing mail.

**Virus scanner (recommended):** Minorwarden expects the rspamd symbol `CLAM_VIRUS`. In
`/etc/rspamd/local.d/antivirus.conf`:

```
clamav {
  type = "clamav";
  symbol = "CLAM_VIRUS";
  servers = "/var/run/clamav/clamd.ctl";
  action = "reject";
}
```

Without a scanner, held messages are **not** marked as unscanned.

## Step 2: Create the DNS entry

Create an A record (and AAAA, if you use IPv6) for `minorwarden.example.org` that points to the server. Check it:

```bash
getent ahosts minorwarden.example.org
```

## Step 3: Install the packages

```bash
apt-get update
apt-get install -y git python3-flask gunicorn
```

## Step 4: Get Minorwarden

```bash
git clone https://github.com/omkcgn/minorwarden.git /opt/minorwarden
cd /opt/minorwarden
python3 -m unittest
```

The tests need no mail server and send nothing. The last line must be `OK`. **Run all `deploy/…` commands below in
`/opt/minorwarden`.**

## Step 5: Check the server

```bash
deploy/setup.py check
```

This changes nothing. If it says `All requirements met`, go on with step 6. Lines with `WARNING` do not stop you, but
check them. Every `ERROR` has to be solved first:

| Message | What to do |
|---|---|
| `SMTP authentication (SASL) is not enabled` | Minorwarden recognises accounts by their SMTP login. Set up SASL through Dovecot. |
| `virtual_mailbox_maps is empty`, `virtual_transport must deliver…` | The server uses local system mailboxes or another delivery method: not supported. |
| `recipient_delimiter … not supported yet` | Addresses like `name+shop@` are in use: not supported. |
| `127.0.0.1 is missing in mynetworks` | Add `127.0.0.0/8` to `mynetworks`. |
| `master.cf overrides values Minorwarden needs` | A service in `master.cf` sets the named option with `-o`. Mail could bypass Minorwarden there. Move the setting to `main.cf`. |
| `… already contains FILTER` | Another filter uses the same place. Both cannot work at the same time. |
| `rspamd is not configured in smtpd_milters` | Add `inet:127.0.0.1:11332` to `smtpd_milters`. |
| `rspamd does not answer on 127.0.0.1:11333` | Enable the normal worker of rspamd and have it listen on localhost. |
| `LMTP is not enabled`, `Sieve is not enabled` | Install `dovecot-lmtpd` and `dovecot-sieve` and enable them in Dovecot. |
| `exactly one userdb block is supported` | Remove unused `userdb` blocks, or leave it: several user databases are not supported. |

Then try the changes of step 9 on copies:

```bash
d=$(mktemp -d)
cp -a /etc/postfix "$d/postfix"; cp -a /etc/dovecot "$d/dovecot"
deploy/setup.py enable --probe --postfix-dir "$d/postfix" --dovecot-dir "$d/dovecot"
diff -r /etc/postfix "$d/postfix"; diff -r /etc/dovecot "$d/dovecot"
rm -r "$d"
```

It must say `Dry run ok`. The lines after it show exactly what Minorwarden will change later.

## Step 6: Install the program

```bash
deploy/setup.py install --url https://minorwarden.example.org --notify-from minorwarden@example.org
```

- `--notify-from`: take a domain your server sends mail for. No mailbox is needed for it.
- `--language de`: German notifications, command line and default notice. English is the default. The web interface always follows the browser.
- `--web-user NAME`: only if your web server does not run as `www-data`.

This creates the system user `minorwarden`, the program under `/usr/local/lib/minorwarden`, the settings in
`/etc/minorwarden/minorwarden.conf` and the database in `/var/lib/minorwarden`. The mail flow is still unchanged.

## Step 7: Set up the web server

Minorwarden listens on a socket only the web server can open. You need a certificate, and **either** Apache **or** nginx.

**Apache:**

```bash
apt-get install -y certbot python3-certbot-apache
certbot certonly --apache -d minorwarden.example.org
a2enmod ssl proxy proxy_http headers
cp examples/apache.conf /etc/apache2/sites-available/minorwarden.conf
sed -i 's/minorwarden\.example\.org/YOUR.HOST.NAME/g' /etc/apache2/sites-available/minorwarden.conf
a2ensite minorwarden
apache2ctl configtest && systemctl restart apache2
```

**nginx:**

```bash
apt-get install -y certbot python3-certbot-nginx
certbot certonly --nginx -d minorwarden.example.org
cp examples/nginx.conf /etc/nginx/conf.d/minorwarden.conf
sed -i 's/minorwarden\.example\.org/YOUR.HOST.NAME/g' /etc/nginx/conf.d/minorwarden.conf
nginx -t && systemctl restart nginx
```

Use `restart`, not `reload`: if a listen address changes, a reload can silently keep the old configuration.

Start the web interface. Step 9 makes it start automatically from then on:

```bash
systemctl start minorwarden-web.socket
curl -sI https://minorwarden.example.org/login | head -1
```

The answer must contain `200`. With `502` or `503`, look at `journalctl -u minorwarden-web -n 30` and the error
log of the web server.

## Step 8: Create the administrator

One-time codes need a correct clock. `timedatectl` must say `System clock synchronized: yes`.

```bash
minorwarden account add admin --role admin
```

Choose a password with at least 12 characters. Then enter the displayed secret in an authenticator app (for example
Aegis, Google Authenticator or the one in your password manager). **It is shown only once.**

Now sign in at `https://minorwarden.example.org` with login, password and one-time code. If a code was just used, wait for the next
one: each code works only once.

## Step 9: Hook Minorwarden into the mail flow

Choose a quiet moment. Postfix and Dovecot are reloaded, not restarted.

```bash
deploy/setup.py enable
```

Note the displayed backup folder. At the end it should say `No problems`. On an error, the changes are rolled back
automatically.

Send a normal mail from and to one of your own accounts now. It must arrive as before, because no account is protected yet.

## Step 10: Test with two test mailboxes

Do not start with the child's account. Create two new mailboxes in your mail administration, for example
`test1@example.org` and `test2@example.org`, **with the same password**. Then:

```bash
( umask 077; read -rsp "Password of the test mailboxes: " p; printf %s "$p" > /root/pwtest )
python3 tests/live.py mail.example.org mail.example.org test1@example.org test2@example.org /root/pwtest
rm /root/pwtest
```

The arguments are: SMTP server, IMAP server, the mailbox to be protected, the free mailbox, the password file. The script sends
real mail between the two mailboxes and takes about a minute. The last line must be `0 failed`.

Then switch the protection off for the test mailbox:

```bash
minorwarden user disable test1@example.org
```

You can delete both mailboxes in your mail administration afterwards.

## Step 11: Protect the first real account

The account must already exist as a mailbox. Protection is still off after the first command:

```bash
minorwarden user add child@example.org --label "Child" --notify parent@example.org
```

`--notify` can be given several times. A supervised account cannot receive these notifications itself.
If the child also sends from other addresses of its own, add each one with `--address other@example.org`.

**Prepare before you switch it on:**

1. **Notice text.** Every outgoing message of the account gets a notice. Replace the default with your own wording and have it
   checked legally: in the web interface under *Settings → account*, or with
   `minorwarden user set child@example.org --disclaimer-file notice.txt`.
2. **Contacts.** Everyone who is not allowed is held. Enter family, friends and school first, in the web interface or with
   `minorwarden contacts add child@example.org gran@example.net --send allow --receive allow`. Larger lists can be
   imported as CSV.
3. **People of trust.** Add counsellors, doctors and similar contacts early, so this mail stays unread by you.
4. **Forwarding.** The child's own Sieve rules (forwarding, vacation, sorting) and alias forwarding stop working.
5. **Talk to the child.** It is told when its outgoing messages are held.

Switch it on:

```bash
minorwarden user enable child@example.org
sleep 5
minorwarden user list
```

Protection is effective once the column `IN POSTFIX` says `yes`. Check it: send a mail from the account to an unknown address. It
must appear under *Outgoing*, and you must receive a notification.

## Step 12: Give other parents access

An administrator sees all accounts. Guardians only see the accounts assigned to them:

```bash
minorwarden account add mum --role guardian
minorwarden account assign mum child@example.org
```

## Step 13: Set up monitoring and backup

Minorwarden checks itself every 5 minutes. Problems are shown in the web interface, by `minorwarden status` and in
`systemctl --failed`. For monitoring systems, `minorwarden status --check` returns exit code 0 or 2.

Back up `/etc/minorwarden` and `/var/lib/minorwarden`. Copy the database like this, not with a plain `cp`:

```bash
runuser -u minorwarden -- python3 -c "import sqlite3; s=sqlite3.connect('/var/lib/minorwarden/minorwarden.db'); d=sqlite3.connect('/var/lib/minorwarden/backup.db'); s.backup(d)"
```

The backup contains private mail and login data. Store it encrypted.

**Done.** The daily work happens in the web interface.

---

## Updating

```bash
cd /opt/minorwarden
git pull
python3 -m unittest && deploy/setup.py install
systemctl restart minorwarden-worker.service minorwarden-web.service
minorwarden status
```

Settings, accounts and held messages are kept. The previous program stays in `/usr/local/lib/minorwarden/minorwarden.old`.

## Switching off and removing

One account: `minorwarden user disable child@example.org`

**Everything, reversible.** All accounts are unprotected afterwards; database and held messages are kept:

```bash
deploy/setup.py disable
```

**Remove completely.** Run `disable` first and wait until `postqueue -p` shows no `minorwarden` messages. This permanently
deletes held messages, contacts and logins:

```bash
postconf -MX minorwarden-out/unix minorwarden-in/unix
postconf -X minorwarden-out_destination_recipient_limit minorwarden-in_destination_recipient_limit
sed -i '/^# Minorwarden: only protected accounts/d' /etc/postfix/master.cf
postfix reload
rm -r /etc/postfix/minorwarden /etc/dovecot/minorwarden-users
rm /etc/systemd/system/minorwarden-*
systemctl daemon-reload
rm -r /usr/local/lib/minorwarden /usr/local/bin/minorwarden /usr/local/sbin/minorwarden-sync
rm -r /etc/minorwarden /var/lib/minorwarden
userdel minorwarden
```

Finally remove the web server configuration, the certificate and the DNS entry.

## If something goes wrong

| Symptom | What to do |
|---|---|
| Mail of supervised accounts waits, `postqueue -p` shows `temporarily unavailable` | The filter reports an error: `journalctl -t minorwarden/filter -n 30`. After fixing it, run `postqueue -f`. Nothing is lost for up to 5 days. |
| `Protection for … is not yet effective in Postfix` | `systemctl start minorwarden-sync`, then `journalctl -u minorwarden-sync -n 20` |
| `… is not an active mailbox` | The address is missing in `virtual_mailbox_maps`. Check the spelling. |
| `Background service is not responding` | `systemctl status minorwarden-worker` |
| No notifications arrive | Check the parents' spam folder, and whether the domain of `notify_from` has SPF and DKIM. |
| Known senders are held as *identity not sufficiently proven* | Their mail fails SPF, DKIM and DMARC. This protects against forged senders; approve such messages one by one. |
| Sign-in fails although the password is right | Check the clock with `timedatectl`. After 8 failed attempts, wait 15 minutes. |
| Error page with `502` | `systemctl status minorwarden-web.socket minorwarden-web.service` |
| All mail is affected | `deploy/setup.py disable`. The backup of step 9 is in `/root/minorwarden-backup-…`. |

Do not restart Dovecot to apply changes, use `doveadm reload`. A restart can take up to 90 seconds, and Postfix accepts no
connections during that time.
