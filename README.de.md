# Minorwarden

**[Installationsanleitung Schritt für Schritt](docs/INSTALL.de.md)** · [English](README.md)

**[Architektur](docs/ARCHITECTURE.de.md)** · **[Haftungsausschluss](DISCLAIMER.de.md)**

Serverseitige E-Mail-Kontrolle für Konten Minderjähriger. Grundregel: **Was nicht ausdrücklich erlaubt ist,
wird zurückgehalten**, im Versand und im Empfang. Nicht geschützte Konten berühren Minorwarden nicht.

> **Status: Beta.** Erprobt auf zwei Servern: Ubuntu 22.04 (Postfix 3.6, rspamd 4.3, Apache, `hash`)
> und Ubuntu 24.04 (Postfix 3.8, rspamd 3.8, nginx, `lmdb`), jeweils mit Dovecot 2.3.
> Kostenlose Software, bereitgestellt „as is“ und ohne Gewährleistung. Sie wurde nicht unabhängig auf Sicherheit geprüft, und
> eine Prüfung ist nicht geplant. Vor dem Einsatz bitte den [Haftungsausschluss](DISCLAIMER.de.md) lesen.

**Zweck:** Eltern begleiten die E-Mail-Konten ihrer minderjährigen Kinder auf dem eigenen Mailserver. Das betroffene
Konto wird über zurückgehaltene ausgehende Nachrichten informiert, bei eingehenden ist das einstellbar. Minorwarden ist nicht dafür gedacht, Partner, Beschäftigte oder andere Erwachsene
zu überwachen; das ist vielerorts strafbar. Ob der Einsatz zulässig ist, klärt der Betreiber.

## Voraussetzungen

- Linux mit systemd, Python ab 3.10, Flask, gunicorn
- Postfix mit **virtuellen Postfächern**, SMTP-Anmeldung und Zustellung per LMTP an Dovecot; `hash`, `btree` oder `lmdb`
- Dovecot **2.3** mit LMTP und Sieve und genau einem `userdb`-Block (neben `prefetch`); Benutzername ist die volle Adresse
- rspamd als Milter und als normal worker auf `127.0.0.1:11333`; ClamAV in rspamd empfohlen
- Apache oder nginx mit TLS

Nicht unterstützt: Dovecot 2.4, `recipient_delimiter`, lokale Systempostfächer, Mailserver in Containern.
`deploy/setup.py check` prüft das, ohne etwas zu ändern.

## Architektur

Ausgehende Mails werden am SMTP-Login erkannt, eingehende nach der Alias-Auflösung am Postfach. Postfix startet für jede davon
einen eigenen Filterprozess. Bei einem Fehler behält Postfix die Nachricht und versucht es später erneut.

Abläufe, Regelprioritäten, Datenbank, Verhalten bei Ausfällen, Sicherheitskonzept und bekannte Einschränkungen beschreibt
die **[Architektur](docs/ARCHITECTURE.de.md)**.

## Hinweistext

**Vor dem Einschalten anpassen:** Die deutsche Vorgabe verweist auf § 106 BGB und passt nur in Deutschland, die englische nennt kein Gesetz. Eigener Text je Konto mit
`--disclaimer-file` oder in der Weboberfläche. Den Text rechtlich prüfen lassen.

Wird vor der DKIM-Signatur in Text- und HTML-Teil eingefügt; Anhänge bleiben bytegenau gleich. Zitierte Hinweise
verhindern den neuen nicht. Signierte, verschlüsselte, defekte oder den Hinweis verbergende Nachrichten werden
zurückgehalten und gehen nur nach ausdrücklicher Bestätigung ohne Hinweis hinaus (protokolliert).

## Komponenten und Verzeichnisse

| Pfad | Inhalt |
|---|---|
| `/usr/local/lib/minorwarden/` | Programm und Filter-Startskript |
| `/usr/local/bin/minorwarden` | CLI; wechselt als root sofort zum Benutzer `minorwarden` |
| `/usr/local/sbin/minorwarden-sync` | einziger Root-Baustein; ohne Argumente, schreibt nur die Tabellen |
| `/etc/minorwarden/minorwarden.conf` | Pfade, URL, Absender der Benachrichtigungen |
| `/etc/postfix/minorwarden/`, `/etc/dovecot/minorwarden-users` | erzeugte Tabellen, nicht bearbeiten |
| `/var/lib/minorwarden/` | Datenbank und wartende Nachrichten (0700) |

Pakete: `python3-flask`, `gunicorn`; alles Weitere ist Python-Standardbibliothek.

## Installation

**Ausführlich: [Installationsanleitung Schritt für Schritt](docs/INSTALL.de.md)**, auch für Webserver, Test, Update und
Entfernen. Kurzfassung:

```bash
apt-get install python3-flask gunicorn
deploy/setup.py check
deploy/setup.py install --url https://minorwarden.example.org --notify-from minorwarden@example.org --language de
deploy/setup.py enable
```

**Sprache:** Die Weboberfläche folgt der Spracheinstellung des Browsers (Deutsch oder Englisch). Benachrichtigungen,
Kommandozeile, Standard-Hinweistext und Kategorien richten sich nach `language = de` oder `en` in
`/etc/minorwarden/minorwarden.conf`; ohne Angabe gilt Englisch. Nach einer Änderung `minorwarden-worker` und `minorwarden-web`
neu starten. Bereits angelegte Hinweistexte und Kategorien ändern sich dadurch nicht. `setup.py` meldet sich immer englisch.

`install` ändert den Mailfluss nicht. `enable` legt ein Backup an, bindet Minorwarden in Postfix und Dovecot ein und
nimmt das bei einem Fehler selbst zurück. Vorher an Kopien erproben:

```bash
cp -a /etc/postfix /tmp/pf && cp -a /etc/dovecot /tmp/dv
deploy/setup.py enable --probe --postfix-dir /tmp/pf --dovecot-dir /tmp/dv
```

Der Webserver leitet auf den Socket `/run/minorwarden-web.sock` weiter, Vorlagen: `examples/apache.conf`, `examples/nginx.conf`.
Läuft er nicht als `www-data`, bei `install` `--web-user` angeben.

Danach erster Administrator und erstes Konto:

```bash
minorwarden account add admin --role admin
minorwarden user add kind@example.org --label Kind --notify eltern@example.org
minorwarden user enable kind@example.org
minorwarden status
```

### Änderungen an Postfix und Dovecot

- `main.cf`: `smtpd_data_restrictions`, `transport_maps`, vorangestellte Tabelle in `virtual_alias_maps`, zwei Limits
- `master.cf`: Dienste `minorwarden-out` und `minorwarden-in`
- Dovecot: `conf.d/99-minorwarden.conf`, dazu `result_success = continue-ok` im vorhandenen `userdb`-Block

Bei geschützten Konten sind dadurch **eigene Sieve-Regeln** (Weiterleitung, Abwesenheit, Sortierung) und
**selbst eingerichtete Weiterleitungen über Aliasse** wirkungslos. Der globale Spamfilter bleibt aktiv.

## Weboberfläche

Anmeldung mit Passwort (scrypt) und Einmalcode. Administratoren sehen alles, Erziehungsberechtigte nur zugeordnete
Konten. Zugänge, Passwörter und Zuordnungen werden bewusst nur per SSH verwaltet. Bei jeder Freigabe steht dabei,
welche Rechte sich dauerhaft ändern. Die Vorschau zeigt HTML ohne Skripte, Bilder und Links. Die Oberfläche kommt
ohne JavaScript aus.

## CLI

```
minorwarden status [--check|--json]
minorwarden user list | add | set | enable | disable
minorwarden account list | add | passwd | enable | disable | assign <login> <konto> | unassign <login> <konto>
minorwarden contacts list <konto>
minorwarden contacts add|update <konto> <adresse> --send allow|approval|deny --receive allow|approval|deny
minorwarden contacts allow <konto> <adresse> --direction receive --expires 7d
minorwarden contacts block <konto> <adresse> --direction both
minorwarden contacts remove|export|import ...
minorwarden allowlist list|add|remove <konto> [<adresse>]
minorwarden pending list
minorwarden incoming show|approve|reject|delete|block <id>   [--allow-sender|--allow-sender-both|--allow-sender-for 7d]
minorwarden outgoing show|approve|reject|delete <id>         [--allow-send A] [--allow-both A] [--allow-replies 7d] [--without-disclaimer]
minorwarden log -n 50
```

## Aufbewahrung und Datenschutz

Ausgang 72 Stunden, Eingang 14 Tage (je Konto einstellbar), danach Löschung ohne Rückmeldung an externe Absender.
Nach jeder Entscheidung wird der Inhalt sofort gelöscht. Vorgangsdaten und Protokoll bleiben 90 Tage. Bei Mails
zwischen freigegebenen Kontakten speichert Minorwarden weder Empfänger noch Betreff. Minorwarden nutzt keine externen Dienste;
Benachrichtigungen an die Eltern enthalten Absender, Empfänger und Betreff.
Nehmen Sie Vertrauenspersonen des Kindes (Beratung, Ärzte) früh in die Kontakte auf, damit diese Post ungelesen bleibt.

## Monitoring

`minorwarden status --check` liefert Exitcode 0 oder 2 plus Messwerte und passt zu Nagios-artigen Systemen. Probleme
erscheinen auch in `systemctl --failed`, im Dashboard und im Journal:

```bash
journalctl -u 'minorwarden-*' -t minorwarden/filter
```

## Fehlerbehandlung

| Symptom | Ursache und Abhilfe |
|---|---|
| `postqueue -p` zeigt „temporarily unavailable“ | Filterfehler; Journal prüfen, beheben, dann `postqueue -f` |
| „in Postfix noch nicht wirksam“ | `systemctl start minorwarden-sync`, Ausgabe im Journal prüfen |
| „Freigabe wurde unterbrochen“ | Absturz während des Versands; erst klären, ob die Mail ankam, dann neu entscheiden |
| Viele Mails mit „nicht geprüft“ | rspamd oder ClamAV prüfen |

Dauert ein Ausfall länger als `maximal_queue_lifetime` (5 Tage), schickt Postfix die Mails als unzustellbar zurück.

**Dovecot nicht neu starten, sondern mit `doveadm reload` neu laden.** Ein Neustart kann bis zu 90 Sekunden auf
offene IMAP-Verbindungen warten. Solange Dovecot fehlt, nimmt auch Postfix keine neuen Verbindungen an.

## Backup und Restore

```bash
runuser -u minorwarden -- python3 -c "import sqlite3; s=sqlite3.connect('/var/lib/minorwarden/minorwarden.db'); d=sqlite3.connect('/var/lib/minorwarden/backup.db'); s.backup(d)"
```

Dazu `/etc/minorwarden` und `/var/lib/minorwarden/spool` sichern. Restore: Worker und Web stoppen, `minorwarden.db-wal` und
`-shm` entfernen, Datenbank und Spool zurückspielen (Eigentümer `minorwarden`, 0600), Dienste und `minorwarden-sync` starten.

## Update und Rollback

**Update:** Tests ausführen, dann `deploy/setup.py install` und
`systemctl restart minorwarden-worker minorwarden-web`. Die vorige Version bleibt unter `minorwarden.old`.

**Einzelnes Konto:** `minorwarden user disable <konto>`.
**Komplett:** `deploy/setup.py disable` löst Minorwarden aus dem Mailfluss; Datenbank und wartende Nachrichten bleiben.

## Übersetzungen

Die Quelltexte sind englisch. `minorwarden/locale/de.json` enthält alle deutschen Texte einschließlich Standard-Hinweis und
Datumsformat. Für eine weitere Sprache genügt eine gleich aufgebaute Datei `minorwarden/locale/<kürzel>.json`; die Tests
prüfen sie auf fehlende Texte und Platzhalter.

## Lizenz

Copyright © 2026 Oliver M. Kittlitz. [AGPL-3.0](LICENSE) (`AGPL-3.0-only`). Wer Minorwarden **verändert** und anderen über das Netz bereitstellt, muss ihnen den
Quellcode der veränderten Version anbieten. Dafür in `/etc/minorwarden/minorwarden.conf` `source_url = https://...` setzen;
der Link erscheint dann in der Fußzeile, auch vor der Anmeldung. Die Software wird „as is“ und ohne
Gewährleistung bereitgestellt, siehe [Haftungsausschluss](DISCLAIMER.de.md).

## Tests

```bash
python3 -m unittest            # 93 Tests, wenige Sekunden, keine echten Mails
python3 tests/live.py          # Abnahmetest nach der Installation mit zwei Testpostfächern
python3 tests/e2e.py           # echtes Postfix/Dovecot in einer Wegwerf-Instanz (root, nur Testserver)
```

| Anforderung | Abgedeckt durch |
|---|---|
| 1-9 Grundfälle, BCC, Freigaben, Ablehnung | `test_rules.Outgoing`, e2e |
| 10-15 Text, HTML, Multipart, Antworten, Unicode, Signaturen | `test_disclaimer` |
| 16 alternativer Absender | `test_rules`, e2e |
| 17-19 Ausfall Filter, Datenbank, Neustart | `test_filter`, e2e (Neustart von Postfix/Dovecot, kein Server-Reboot) |
| 20-21 doppelte Freigabe (auch parallel), Fristablauf | `test_rules` |
| 22 DKIM nach Einfügung | e2e, Prüfung gegen den echten DNS-Schlüssel |
| 23-24 unberechtigter Zugriff, manipulierte ID | `test_web` |
| Eingang 1-13 | `test_rules.Incoming`, teils e2e |
| Eingang 14-18 mehrere Empfänger, Alias, Verteiler, Duplikate, Schleifen | e2e, `test_rules` |
| Eingang 19-25 | `test_rules`, `test_web`, e2e |

Auf Ubuntu 24.04 zusätzlich geprüft: Neuinstallation, Server-Neustart, Rückbau, automatische Rücknahme bei einem Fehler.
Nicht erprobt: andere Distributionen als Ubuntu, `btree`, mehrere Administratoren gleichzeitig.
