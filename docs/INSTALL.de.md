# Minorwarden Schritt für Schritt installieren

[English](INSTALL.md) · [Überblick](../README.de.md)

Minorwarden wird „as is“ bereitgestellt, ohne Gewährleistung und ohne unabhängige Sicherheitsprüfung. Bitte zuerst den
[Haftungsausschluss](../DISCLAIMER.de.md) lesen. Funktionsweise: [Architektur](ARCHITECTURE.de.md).

Diese Anleitung führt vom vorhandenen Mailserver bis zum ersten geschützten Konto. Sie gilt für Ubuntu 22.04 und 24.04;
andere Distributionen sind nicht erprobt. Alle Befehle als root und in dieser Reihenfolge ausführen.

**Diese Beispielwerte überall ersetzen:**

| Beispiel | Bedeutung |
|---|---|
| `minorwarden.example.org` | Hostname der Weboberfläche |
| `minorwarden@example.org` | Absender der Benachrichtigungen |
| `mail.example.org` | Ihr Mailserver |
| `kind@example.org` | zu schützendes Konto |
| `eltern@example.org` | Adresse, die benachrichtigt wird |

**Was passiert mit Ihrem Mailserver?** Die Schritte 1 bis 8 berühren den Mailfluss nicht. Schritt 9 ändert Postfix und
Dovecot, legt vorher ein Backup an und nimmt bei einem Fehler alles zurück. Auch danach ändert sich für niemanden etwas, bis
Sie in Schritt 11 den Schutz für ein Konto einschalten.

## Schritt 1: Voraussetzungen prüfen

Minorwarden ergänzt einen funktionierenden Mailserver, es richtet keinen ein. Nötig sind:

- Postfix mit **virtuellen Postfächern** (`virtual_mailbox_maps`), das per LMTP an Dovecot zustellt
- Dovecot **2.3** mit LMTP und Sieve; angemeldet wird mit der vollständigen Adresse
- rspamd als Milter (Port 11332) und als normal worker (Port 11333)
- Apache oder nginx sowie systemd

Ein erster Blick auf den Bestand:

```bash
postconf mail_version virtual_mailbox_maps virtual_transport smtpd_milters recipient_delimiter
dovecot --version
systemctl is-active postfix dovecot rspamd
```

`virtual_transport` muss mit `lmtp:` beginnen, die Dovecot-Version mit `2.3`, und `recipient_delimiter` muss leer sein. Passt
etwas davon nicht, hier aufhören: Solche Server werden noch nicht unterstützt. Alles Weitere prüft Schritt 5 automatisch.

**Webmail** muss sich beim SMTP-Versand als der jeweilige Benutzer anmelden, bei Roundcube mit
`$config['smtp_user'] = '%u';`. Webmail, das ohne Anmeldung oder mit einem gemeinsamen Zugang versendet, umgeht die
Versandkontrolle.

**Virenscanner (empfohlen):** Minorwarden erwartet das rspamd-Symbol `CLAM_VIRUS`. In `/etc/rspamd/local.d/antivirus.conf`:

```
clamav {
  type = "clamav";
  symbol = "CLAM_VIRUS";
  servers = "/var/run/clamav/clamd.ctl";
  action = "reject";
}
```

Ohne Scanner werden zurückgehaltene Nachrichten **nicht** als ungeprüft gekennzeichnet.

## Schritt 2: DNS-Eintrag anlegen

Für `minorwarden.example.org` einen A-Eintrag (bei IPv6 auch AAAA) auf den Server anlegen. Prüfen:

```bash
getent ahosts minorwarden.example.org
```

## Schritt 3: Pakete installieren

```bash
apt-get update
apt-get install -y git python3-flask gunicorn
```

## Schritt 4: Minorwarden herunterladen

```bash
git clone https://github.com/omkcgn/minorwarden.git /opt/minorwarden
cd /opt/minorwarden
python3 -m unittest
```

Die Tests brauchen keinen Mailserver und versenden nichts. Die letzte Zeile muss `OK` lauten. **Alle folgenden Befehle mit
`deploy/…` in `/opt/minorwarden` ausführen.**

## Schritt 5: Server prüfen

```bash
deploy/setup.py check
```

Das ändert nichts. Steht dort `All requirements met`, weiter mit Schritt 6. Zeilen mit `WARNING` halten Sie nicht auf,
sollten aber geprüft werden. Jeder `ERROR` muss zuerst behoben werden:

| Meldung | Abhilfe |
|---|---|
| `SMTP authentication (SASL) is not enabled` | Minorwarden erkennt Konten an der SMTP-Anmeldung. SASL über Dovecot einrichten. |
| `virtual_mailbox_maps is empty`, `virtual_transport must deliver…` | Der Server nutzt lokale Systempostfächer oder einen anderen Zustellweg: nicht unterstützt. |
| `recipient_delimiter … not supported yet` | Adressen wie `name+shop@` sind in Gebrauch: nicht unterstützt. |
| `127.0.0.1 is missing in mynetworks` | `127.0.0.0/8` in `mynetworks` aufnehmen. |
| `master.cf overrides values Minorwarden needs` | Ein Dienst in `master.cf` setzt die genannte Option mit `-o`. Mails könnten Minorwarden dort umgehen. Einstellung nach `main.cf` verlegen. |
| `… already contains FILTER` | Ein anderer Filter nutzt dieselbe Stelle. Beides zugleich geht nicht. |
| `rspamd is not configured in smtpd_milters` | `inet:127.0.0.1:11332` in `smtpd_milters` aufnehmen. |
| `rspamd does not answer on 127.0.0.1:11333` | Den normal worker von rspamd einschalten, er muss lokal lauschen. |
| `LMTP is not enabled`, `Sieve is not enabled` | `dovecot-lmtpd` und `dovecot-sieve` installieren und in Dovecot einschalten. |
| `exactly one userdb block is supported` | Ungenutzte `userdb`-Blöcke entfernen. Mehrere benutzte Datenbanken werden nicht unterstützt. |

Danach die Änderungen aus Schritt 9 an Kopien erproben:

```bash
d=$(mktemp -d)
cp -a /etc/postfix "$d/postfix"; cp -a /etc/dovecot "$d/dovecot"
deploy/setup.py enable --probe --postfix-dir "$d/postfix" --dovecot-dir "$d/dovecot"
diff -r /etc/postfix "$d/postfix"; diff -r /etc/dovecot "$d/dovecot"
rm -r "$d"
```

Es muss `Dry run ok` erscheinen. Die Zeilen danach zeigen genau, was Minorwarden später ändert.

## Schritt 6: Programm installieren

```bash
deploy/setup.py install --url https://minorwarden.example.org --notify-from minorwarden@example.org --language de
```

- `--notify-from`: eine Domain nehmen, für die Ihr Server Mails versendet. Ein Postfach ist dafür nicht nötig.
- `--language de`: Benachrichtigungen, Kommandozeile und Standard-Hinweistext auf Deutsch. Ohne Angabe gilt Englisch. Die
  Weboberfläche folgt immer dem Browser, `setup.py` meldet sich immer englisch.
- `--web-user NAME`: nur nötig, wenn der Webserver nicht als `www-data` läuft.

Angelegt werden der Systembenutzer `minorwarden`, das Programm unter `/usr/local/lib/minorwarden`, die Einstellungen in
`/etc/minorwarden/minorwarden.conf` und die Datenbank in `/var/lib/minorwarden`. Der Mailfluss ist noch unverändert.

## Schritt 7: Webserver einrichten

Minorwarden lauscht auf einem Socket, den nur der Webserver öffnen kann. Nötig sind ein Zertifikat und **entweder** Apache
**oder** nginx.

**Apache:**

```bash
apt-get install -y certbot python3-certbot-apache
certbot certonly --apache -d minorwarden.example.org
a2enmod ssl proxy proxy_http headers
cp examples/apache.conf /etc/apache2/sites-available/minorwarden.conf
sed -i 's/minorwarden\.example\.org/IHR.HOST.NAME/g' /etc/apache2/sites-available/minorwarden.conf
a2ensite minorwarden
apache2ctl configtest && systemctl restart apache2
```

**nginx:**

```bash
apt-get install -y certbot python3-certbot-nginx
certbot certonly --nginx -d minorwarden.example.org
cp examples/nginx.conf /etc/nginx/conf.d/minorwarden.conf
sed -i 's/minorwarden\.example\.org/IHR.HOST.NAME/g' /etc/nginx/conf.d/minorwarden.conf
nginx -t && systemctl restart nginx
```

`restart` statt `reload` verwenden: Ändert sich eine Lausch-Adresse, behält nginx beim Neuladen sonst unter Umständen
unbemerkt die alte Konfiguration.

Weboberfläche starten. Ab Schritt 9 startet sie von selbst:

```bash
systemctl start minorwarden-web.socket
curl -sI https://minorwarden.example.org/login | head -1
```

Die Antwort muss `200` enthalten. Bei `502` oder `503` helfen `journalctl -u minorwarden-web -n 30` und das Fehlerprotokoll des
Webservers.

## Schritt 8: Administrator anlegen

Einmalcodes brauchen eine richtig gehende Uhr. `timedatectl` muss `System clock synchronized: yes` melden.

```bash
minorwarden account add admin --role admin
```

Ein Passwort mit mindestens 12 Zeichen wählen. Das angezeigte Geheimnis danach in eine Authenticator-App eintragen (zum
Beispiel Aegis, Google Authenticator oder die im Passwortmanager). **Es wird nur einmal angezeigt.**

Jetzt unter `https://minorwarden.example.org` mit Login, Passwort und Einmalcode anmelden. Wurde ein Code gerade benutzt, auf
den nächsten warten: Jeder Code gilt nur einmal.

## Schritt 9: In den Mailfluss einbinden

Einen ruhigen Zeitpunkt wählen. Postfix und Dovecot werden neu geladen, nicht neu gestartet.

```bash
deploy/setup.py enable
```

Den angezeigten Backup-Ordner notieren. Am Ende sollte `Keine Probleme` stehen. Bei einem Fehler werden die Änderungen
automatisch zurückgenommen.

Jetzt eine normale Mail von und an ein eigenes Konto schicken. Sie muss wie bisher ankommen, denn noch ist kein Konto
geschützt.

## Schritt 10: Mit zwei Testpostfächern prüfen

Nicht mit dem Konto des Kindes beginnen. In der Mailverwaltung zwei neue Postfächer anlegen, zum Beispiel
`test1@example.org` und `test2@example.org`, **mit demselben Passwort**. Dann:

```bash
( umask 077; read -rsp "Passwort der Testpostfächer: " p; printf %s "$p" > /root/pwtest )
python3 tests/live.py mail.example.org mail.example.org test1@example.org test2@example.org /root/pwtest
rm /root/pwtest
```

Die Angaben sind: SMTP-Server, IMAP-Server, zu schützendes Postfach, freies Postfach, Passwortdatei. Das Skript verschickt
echte Mails zwischen den beiden Postfächern und braucht etwa eine Minute. Die letzte Zeile muss `0 failed` lauten.

Danach den Schutz des Testpostfachs ausschalten:

```bash
minorwarden user disable test1@example.org
```

Beide Postfächer können Sie anschließend in der Mailverwaltung löschen.

## Schritt 11: Das erste echte Konto schützen

Das Postfach muss bereits existieren. Nach dem ersten Befehl ist der Schutz noch aus:

```bash
minorwarden user add kind@example.org --label "Kind" --notify eltern@example.org
```

`--notify` darf mehrfach vorkommen. Ein geschütztes Konto kann diese Benachrichtigungen nicht selbst erhalten. Versendet das
Kind auch mit weiteren eigenen Adressen, jede mit `--address andere@example.org` angeben.

**Vor dem Einschalten vorbereiten:**

1. **Hinweistext.** Jede ausgehende Nachricht des Kontos erhält einen Hinweis. Die Vorgabe durch einen eigenen, rechtlich
   geprüften Text ersetzen: in der Weboberfläche unter *Einstellungen → Konto* oder mit
   `minorwarden user set kind@example.org --disclaimer-file hinweis.txt`.
2. **Kontakte.** Wer nicht erlaubt ist, wird zurückgehalten. Zuerst Familie, Freunde und Schule eintragen, in der
   Weboberfläche oder mit `minorwarden contacts add kind@example.org oma@example.net --send allow --receive allow`.
   Größere Listen lassen sich als CSV importieren.
3. **Vertrauenspersonen.** Beratungsstellen, Ärzte und ähnliche Kontakte früh eintragen, damit diese Post von Ihnen ungelesen
   bleibt.
4. **Weiterleitungen.** Eigene Sieve-Regeln des Kindes (Weiterleitung, Abwesenheit, Sortierung) und Weiterleitungen über
   Aliasse wirken nicht mehr.
5. **Mit dem Kind sprechen.** Es wird informiert, wenn eine eigene Nachricht zurückgehalten wird.

Einschalten:

```bash
minorwarden user enable kind@example.org
sleep 5
minorwarden user list
```

Der Schutz wirkt, sobald in der Spalte `IN POSTFIX` ein `ja` steht. Zur Probe vom Konto eine Mail an eine unbekannte Adresse
schicken: Sie muss unter *Ausgang* erscheinen, und Sie müssen eine Benachrichtigung erhalten.

## Schritt 12: Weiteren Eltern Zugang geben

Administratoren sehen alle Konten. Erziehungsberechtigte sehen nur die ihnen zugeordneten:

```bash
minorwarden account add mama --role guardian
minorwarden account assign mama kind@example.org
```

## Schritt 13: Überwachung und Backup einrichten

Minorwarden prüft sich alle 5 Minuten selbst. Probleme zeigen die Weboberfläche, `minorwarden status` und
`systemctl --failed`. Für Überwachungssysteme liefert `minorwarden status --check` den Exitcode 0 oder 2.

Zu sichern sind `/etc/minorwarden` und `/var/lib/minorwarden`. Die Datenbank so kopieren, nicht einfach mit `cp`:

```bash
runuser -u minorwarden -- python3 -c "import sqlite3; s=sqlite3.connect('/var/lib/minorwarden/minorwarden.db'); d=sqlite3.connect('/var/lib/minorwarden/backup.db'); s.backup(d)"
```

Das Backup enthält private Mails und Zugangsdaten. Verschlüsselt aufbewahren.

**Fertig.** Die tägliche Arbeit findet in der Weboberfläche statt.

---

## Aktualisieren

```bash
cd /opt/minorwarden
git pull
python3 -m unittest && deploy/setup.py install
systemctl restart minorwarden-worker.service minorwarden-web.service
minorwarden status
```

Einstellungen, Konten und wartende Nachrichten bleiben erhalten. Das vorige Programm liegt unter
`/usr/local/lib/minorwarden/minorwarden.old`.

## Ausschalten und entfernen

Ein Konto: `minorwarden user disable kind@example.org`

**Alles, umkehrbar.** Danach sind alle Konten ungeschützt; Datenbank und wartende Nachrichten bleiben:

```bash
deploy/setup.py disable
```

**Vollständig entfernen.** Zuerst `disable` ausführen und warten, bis `postqueue -p` keine `minorwarden`-Nachrichten mehr zeigt.
Wartende Nachrichten, Kontakte und Zugänge werden hierbei endgültig gelöscht:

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

Zum Schluss Webserver-Konfiguration, Zertifikat und DNS-Eintrag entfernen.

## Wenn etwas nicht klappt

| Symptom | Abhilfe |
|---|---|
| Mails geschützter Konten warten, `postqueue -p` zeigt `temporarily unavailable` | Der Filter meldet einen Fehler: `journalctl -t minorwarden/filter -n 30`. Nach der Behebung `postqueue -f`. Bis zu 5 Tage lang geht nichts verloren. |
| `Schutz für … ist in Postfix noch nicht wirksam` | `systemctl start minorwarden-sync`, dann `journalctl -u minorwarden-sync -n 20` |
| `… ist kein aktives Postfach` | Die Adresse fehlt in `virtual_mailbox_maps`. Schreibweise prüfen. |
| `Hintergrunddienst meldet sich nicht` | `systemctl status minorwarden-worker` |
| Keine Benachrichtigungen | Spam-Ordner der Eltern prüfen, und ob die Domain von `notify_from` SPF und DKIM hat. |
| Bekannte Absender werden als *nicht ausreichend nachgewiesen* zurückgehalten | Ihre Mails bestehen weder SPF noch DKIM noch DMARC. Das schützt vor gefälschten Absendern; solche Nachrichten einzeln freigeben. |
| Anmeldung scheitert trotz richtigem Passwort | Uhrzeit mit `timedatectl` prüfen. Nach 8 Fehlversuchen 15 Minuten warten. |
| Fehlerseite mit `502` | `systemctl status minorwarden-web.socket minorwarden-web.service` |
| Alle Mails sind betroffen | `deploy/setup.py disable`. Das Backup aus Schritt 9 liegt in `/root/minorwarden-backup-…`. |

Dovecot für Änderungen nicht neu starten, sondern mit `doveadm reload` neu laden. Ein Neustart kann bis zu 90 Sekunden dauern,
und so lange nimmt Postfix keine Verbindungen an.
