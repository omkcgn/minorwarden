# Architektur

[English](ARCHITECTURE.md) · [Überblick](../README.de.md) · [Installation](INSTALL.de.md) · [Haftungsausschluss](../DISCLAIMER.de.md)

Dieses Dokument erklärt, wie Minorwarden arbeitet und warum es so gebaut ist. Es richtet sich an Administratoren, die es
beurteilen wollen, und an Entwickler, die es ändern wollen.

## 1. Ziele

1. **Was nicht ausdrücklich erlaubt ist, wird zurückgehalten**, in beiden Richtungen.
2. **Im Fehlerfall geschlossen:** Ein Fehler darf nie zu ungeprüfter Zustellung führen. Die Mail wartet stattdessen.
3. **Andere Konten bleiben unberührt:** Ihre Mails laufen nicht über Minorwarden.
4. **Wenig Rechte:** Im Alltag läuft nur ein kleines Programm ohne Argumente als root.
5. **Nichts verlässt den Server** außer den Mails selbst und den Benachrichtigungen an die Eltern.

## 2. Überblick

```
Versand
  Mailprogramm / Webmail
    -> Postfix (SMTP-Login)  -- smtpd_data_restrictions: Login geschützt? -->  minorwarden-out
    -> Regeln, Hinweistext   -- erlaubt -->  Postfix 127.0.0.1:25 -> rspamd (DKIM-Signatur) -> Empfänger
                             -- sonst ---->  Spool + Datenbank, Eltern werden benachrichtigt

Empfang
  Internet / lokaler Absender
    -> Postfix + rspamd -> Alias-Auflösung  -- transport_maps: Postfach geschützt? -->  minorwarden-in
    -> Zweitprüfung, Regeln  -- erlaubt -->  Dovecot (eigener LMTP-Socket) -> Postfach
                             -- sonst ---->  Spool + Datenbank, Eltern werden benachrichtigt

Entscheidung
  Eltern -> Webserver (TLS) -> Weboberfläche --+
  root   -> Kommandozeile --------------------+-> gleiche Prüfungen -> Postfix oder Dovecot
```

## 3. Komponenten

| Komponente | Benutzer | Aufgabe |
|---|---|---|
| `minorwarden-filter` | `minorwarden` | von Postfix je Nachricht gestartet; entscheidet und stellt zu oder hält zurück |
| `minorwarden-worker` | `minorwarden` | Benachrichtigungen, Fristen, Erinnerungen, Übersichten und Bereinigung, alle 15 Sekunden |
| `minorwarden-web` | `minorwarden` | Weboberfläche (Flask, gunicorn) auf einem Unix-Socket, den nur der Webserver öffnen kann |
| `minorwarden` | `minorwarden` | Kommandozeile; von root gestartet, gibt sie die Root-Rechte ab, bevor sie die Datenbank öffnet |
| `minorwarden-sync` | root | schreibt die Tabellen für Postfix und Dovecot; bei Änderungen und alle 10 Minuten |
| `minorwarden-check` | root, dann `minorwarden` | Selbstprüfung alle 5 Minuten |
| `deploy/setup.py` | root | Installation, Einbindung und Rückbau; im Alltag nicht beteiligt |

Der Quellcode in `minorwarden/`:

| Modul | Inhalt |
|---|---|
| `filter.py` | Einstieg für Postfix, Exitcodes |
| `core.py` | Annehmen, Zurückhalten, Freigeben, Ablehnen; Kontakte und Konten |
| `policy.py` | Regelauswertung und Nachweis des Absenders |
| `mime.py`, `disclaimer.py` | Nachrichten lesen, Hinweistext einfügen |
| `transport.py` | SMTP an Postfix, LMTP an Dovecot, Prüfung durch rspamd |
| `preview.py` | sichere Anzeige wartender Nachrichten |
| `auth.py`, `web.py`, `cli.py` | Anmeldung, Weboberfläche, Kommandozeile |
| `worker.py`, `status.py` | Hintergrunddienst, Selbstprüfung |
| `db.py`, `config.py`, `csvio.py`, `i18n.py` | Datenbank, Einstellungen, CSV, Übersetzungen |

Weboberfläche und Kommandozeile rufen dieselben Funktionen in `core.py` auf. Eine Regel gilt deshalb unabhängig davon, wo
entschieden wird.

## 4. Einbindung in Postfix und Dovecot

| Ort | Einstellung | Zweck |
|---|---|---|
| `main.cf` | `smtpd_data_restrictions` mit Tabelle `sasl` | leitet Mails anhand des **SMTP-Logins** an `minorwarden-out` (`FILTER`) |
| `main.cf` | `transport_maps` mit Tabelle `transport` | leitet geschützte Postfächer an `minorwarden-in` |
| `main.cf` | `virtual_alias_maps` mit Tabelle `alias` | bildet geschützte Adressen auf sich selbst ab, damit Weiterleitungen den Filter nicht umgehen |
| `main.cf` | zwei Empfänger-Limits | Versand: alle Empfänger zusammen; Empfang: ein Aufruf je Postfach |
| `master.cf` | `minorwarden-out`, `minorwarden-in` | `pipe`-Dienste mit je höchstens 10 Prozessen |
| Dovecot `conf.d/99-minorwarden.conf` | LMTP-Socket und `userdb` | Zustellung durch Minorwarden; schaltet eigene Sieve-Skripte ab |
| Dovecot, vorhandene `userdb` | `result_success = continue-ok` | lässt die zweite `userdb` ihre Einstellung ergänzen |

Die eigenen Einträge stehen vor den vorhandenen. Ausgehende Mails werden am Login erkannt, nicht an der frei wählbaren
Absenderadresse. Das gilt auf jedem Port mit Anmeldung. Eingehende Mails werden nach der Alias-Auflösung umgeleitet. So sind auch
Aliasse und Verteiler erfasst, die zu einem geschützten Postfach führen.

**Tabellen.** `minorwarden-sync` holt die Liste der geschützten Konten aus der Datenbank, prüft jeden Namen und bei neuen
Konten, ob das Postfach existiert, baut jede Tabelle getrennt, liest sie zur Kontrolle zurück und ersetzt erst dann die alte atomar. Scheitert etwas,
bleiben die alten Tabellen und damit der Schutz bestehen. Als wirksam gilt der Schutz erst, wenn das Konto in der aktiven
Tabelle steht.

## 5. Versand

1. Postfix startet den Filter mit Login, Envelope-Absender und **allen Envelope-Empfängern**, auch BCC.
2. Wurde dieselbe Nachricht schon bearbeitet, hört der Filter auf (Schutz vor Duplikaten).
3. Ist ein Empfänger gesperrt, wird nichts versendet und der Inhalt nicht gespeichert. Das Kind wird informiert.
4. Zurückgehalten wird, wenn ein Empfänger nicht erlaubt ist, die Absenderadresse nicht zum Konto gehört oder sich der Hinweis
   nicht sicher einfügen lässt.
5. Sonst wird der Hinweis eingefügt, und die Nachricht geht an Postfix auf `127.0.0.1:25`. Dort gelangt sie nicht erneut in den
   Filter, weil diese Verbindung kein Login hat. rspamd signiert die endgültige Fassung mit DKIM.

Eine Nachricht geht an alle Empfänger oder an keinen. Geprüft wird die eingegebene Adresse; ein Verteiler zählt als ein Empfänger.

**Hinweistext.** Er wird in Text- und HTML-Teil eingefügt. Anhänge werden vorher und nachher verglichen und müssen identisch
sein. Signierte und verschlüsselte Nachrichten sowie solche, deren Aufbau sich nicht sicher bearbeiten lässt, werden
zurückgehalten. Ohne Hinweis gehen sie nur nach ausdrücklicher Bestätigung hinaus, und das wird protokolliert.

## 6. Empfang

1. rspamd prüft die Nachricht beim Eintreffen wie für alle Konten. Eindeutiger Spam und Schadsoftware werden schon dort abgewiesen.
2. Postfix startet den Filter einmal je geschütztem Postfach.
3. Ist der Absender gesperrt (From- oder Envelope-Adresse), wird nicht zugestellt, nur protokolliert. Externe Absender erhalten
   keine Rückmeldung.
4. Minorwarden lässt rspamd die Nachricht ein zweites Mal prüfen und liest das strukturierte Ergebnis. Kopfzeilen in der
   Nachricht wird nicht vertraut, denn sie könnten gefälscht sein.
5. Für die Zustellung muss **alles** Folgende erfüllt sein, sonst wird zurückgehalten:
   - genau eine eindeutige From-Adresse,
   - diese Adresse ist für den Empfang erlaubt,
   - der Absender ist nachgewiesen (siehe unten),
   - die Prüfung fand statt und ergab nichts.

**Nachweis des Absenders:** DMARC gültig, oder DKIM oder SPF gültig mit einer zur From-Adresse passenden Domain. Ein
gescheitertes DMARC gilt immer als nicht nachgewiesen. Bei lokalen Absendern muss das SMTP-Login der From-Adresse entsprechen,
oder Minorwarden selbst hat die Nachricht kurz zuvor versendet.

Unzustellbarkeitsmeldungen zu Nachrichten, die Minorwarden für das Konto versendet hat, werden direkt zugestellt.

## 7. Regelprioritäten

| Rang | Regel | Ergebnis |
|---|---|---|
| 1 | rspamd oder ClamAV weist beim Eintreffen ab | abgewiesen, erreicht Minorwarden nicht |
| 2 | `DENY`, auch für die ganze Domain | nicht zugestellt, nur protokolliert |
| 3 | Schadsoftware oder Ablehnung in der Zweitprüfung | zurückgehalten, nicht freigebbar |
| 4 | Freigabe der einzelnen Nachricht | zugestellt; nicht möglich, solange `DENY` gilt |
| 5 | dauerhaftes `ALLOW` oder noch gültige befristete Freigabe | sofort zugestellt, wenn die Nachweise oben vorliegen |
| 6 | alles andere | zurückgehalten |

- Rechte gelten je Konto, Kontakt und Richtung.
- Inaktive Kontakte werden behandelt, als gäbe es sie nicht. Das gilt auch für ihre Sperre.
- Domainfreigaben (`@schule.example`) sind je Konto standardmäßig aus und gelten nicht für Subdomains.

## 8. Wartende Nachrichten

```
            +-> rejected / deleted / expired          Inhalt gelöscht
pending ----+
   ^        +-> releasing --> released                Inhalt gelöscht
   |                |
   +----------------+  Zustellung gescheitert oder unterbrochen
blocked: von Anfang an endgültig, Inhalt nie gespeichert
```

- Eine einzige bedingte Datenbankänderung entscheidet, wer eine Nachricht bearbeiten darf. Von zwei gleichzeitigen Freigaben
  gewinnt genau eine.
- Vor der Zustellung wird der Inhalt mit der gespeicherten SHA-256-Prüfsumme verglichen, und Sperren werden erneut geprüft.
- Eine durch Absturz unterbrochene Freigabe steht nach 15 Minuten mit einem Vermerk wieder in der Warteliste. Sie wird **nie
  automatisch wiederholt**, weil die Nachricht schon angekommen sein kann.
- Fristen: Ausgang 72 Stunden, Eingang 14 Tage, je Konto einstellbar. Danach wird der Inhalt gelöscht. Beim Ausgang wird das Kind
  informiert, externe Absender nicht.

## 9. Verhalten bei Fehlern

| Ausfall | Wirkung |
|---|---|
| Filter stürzt ab, Programm oder Datenbank fehlt | Exitcode 75: Postfix behält die Nachricht und versucht es erneut |
| Dovecot nicht erreichbar | eingehende Mails warten in der Postfix-Queue |
| rspamd bei der Zweitprüfung nicht erreichbar | eingehende Nachricht wird als nicht geprüft zurückgehalten |
| Worker steht | Filter arbeitet weiter; keine Benachrichtigungen und Fristen; die Selbstprüfung meldet es |
| Weboberfläche steht | Filter arbeitet weiter; Entscheidungen über die Kommandozeile |
| Sync scheitert | vorhandene Tabellen bleiben; neue Konten werden als noch nicht wirksam angezeigt |
| Tabelle `sasl` oder `transport` fehlt oder ist defekt | **Postfix weist Mails aller Benutzer vorübergehend ab** (4xx) |

Postfix versucht es für die Dauer von `maximal_queue_lifetime` (Vorgabe 5 Tage), dann geht die Mail als unzustellbar zurück.

**Lieber doppelt als verloren:** Stürzt der Server genau zwischen der Annahme durch Postfix und dem Datenbankeintrag ab, kann eine
Nachricht zweimal ankommen. Die umgekehrte Reihenfolge könnte sie verlieren.

## 10. Daten

Alles liegt in `/var/lib/minorwarden` (Modus 0700): die SQLite-Datenbank `minorwarden.db` und das Verzeichnis `spool` mit einer
Datei je wartender Nachricht (Modus 0600). Der Inhalt ist dort **nicht verschlüsselt**.

| Tabellen | Inhalt |
|---|---|
| `users`, `user_addresses`, `notify_addresses` | geschützte Konten, Einstellungen, Hinweistext, eigene Adressen, Empfänger der Benachrichtigungen |
| `contacts`, `categories` | Kontakte mit Recht je Richtung und Befristung |
| `messages`, `message_rcpts` | wartende und gesperrte Nachrichten: Absender, Empfänger, Betreff, Gründe, Zustand; kein Inhalt |
| `dispatches` | Prüfsummen gegen Duplikate und zum Erkennen eigener Nachrichten; eigene Absenderadresse und Zeit |
| `outbox` | noch nicht versendete Benachrichtigungen |
| `audit`, `counters` | Protokoll der Entscheidungen und Änderungen, Fehlerzähler |
| `accounts`, `guardians`, `web_sessions`, `login_failures` | Zugänge, Zuordnungen, Sitzungen, Fehlversuche |
| `settings` | globale Einstellungen |

| Daten | Aufbewahrung |
|---|---|
| Inhalt wartender Nachrichten | bis zur Entscheidung oder zum Fristablauf |
| Angaben zu entschiedenen Nachrichten, Protokoll | 90 Tage |
| Prüfsummen | 30 Tage |
| Sitzungen, fehlgeschlagene Anmeldungen | 1 Tag |

Bei Mails zwischen erlaubten Kontakten speichert Minorwarden weder Empfänger noch Betreff. Das Protokoll des Mailservers selbst ist
davon unabhängig.

Benachrichtigungen enthalten Absender, Empfänger und Betreff, aber keinen Inhalt. Liegt die Adresse der Eltern bei einem anderen
Anbieter, gelangen diese Angaben dorthin.

## 11. Sicherheitskonzept

**Grenzen.** Filter, Worker, Weboberfläche und Kommandozeile laufen als `minorwarden`, ohne Zugriff auf Postfächer oder die
Konfiguration des Mailservers. Worker und Weboberfläche sind zusätzlich durch systemd eingeschränkt. `minorwarden-sync` übernimmt
von diesem Benutzer nur eine Namensliste und prüft jeden Namen gegen ein strenges Muster. `minorwarden` kann also beeinflussen,
**wer** geschützt ist, aber keine beliebige Konfiguration schreiben.

**Anmeldung.** Passwort (scrypt) und Einmalcode (TOTP), jeder Code gilt einmal. Nach 8 Fehlversuchen je Login oder 20 je
IP-Adresse ist die Anmeldung 15 Minuten gesperrt. Sitzungen enden nach 30 Minuten ohne Aktivität, spätestens nach 12 Stunden.
Vom Sitzungsschlüssel wird nur die Prüfsumme gespeichert.

**Berechtigungen.** Administratoren sehen alles, Erziehungsberechtigte nur zugeordnete Konten. Das wird bei jedem Aufruf neu
geprüft. Zugänge, Passwörter und Zuordnungen lassen sich nur über die Kommandozeile ändern.

**Anzeige fremder Mails.** HTML wird auf harmlose Elemente reduziert, ohne Skripte, Bilder und Links, und in einem abgeschotteten
Rahmen gezeigt. Die Oberfläche kommt ohne JavaScript aus, und eine strenge Content Security Policy verbietet es. Änderungen
brauchen ein CSRF-Token.

**Kein Schutz besteht gegen:**

- Benutzer mit Root-Rechten oder lokaler Shell auf dem Server,
- übernommene Mailserver, Webserver oder Geräte der Eltern,
- Mails über andere Anbieter und andere Kommunikationswege,
- Webmail, das ohne Anmeldung oder mit einem gemeinsamen Zugang versendet.

Das Konzept wurde nicht unabhängig geprüft, siehe [Haftungsausschluss](../DISCLAIMER.de.md).

## 12. Entwurfsentscheidungen

**Warum kein Milter?** `milter_default_action` gilt für alle Benutzer. Ein Ausfall würde entweder alle blockieren oder Mails
geschützter Konten durchlassen. Mit `pipe` startet Postfix je Nachricht einen Prozess: Es gibt keinen dauerhaft laufenden
Filterdienst, der ausfallen könnte, und keinen zusätzlichen Port.

**Warum nicht die HOLD-Queue von Postfix?** Freigaben bräuchten dort Root-Rechte, und sie hält ganze Nachrichten an: Eine
Mail an ein geschütztes und ein ungeschütztes Postfach bliebe für beide liegen.

**Warum SQLite?** Ein Server, wenige Schreibvorgänge, kein zusätzlicher Dienst. WAL-Modus und `synchronous=FULL` schützen bei
einem Absturz vor Verlust.

**Warum eine zweite Prüfung?** Der Filter braucht verlässliche Ergebnisse zu SPF, DKIM und DMARC. Kopfzeilen könnten vom Absender
stammen.

**Warum sind eigene Sieve-Regeln abgeschaltet?** Das Kind könnte Mails sonst ungeprüft weiterleiten.

**Der Preis:** Ein Prozess je Nachricht kostet Zeit. Das ist für Familienkonten gedacht, nicht für Massenversand. Und die
Tabellen in `main.cf` betreffen im Schadensfall alle Benutzer, deshalb werden sie vor jedem Austausch geprüft.

## 13. Bekannte Einschränkungen

- Nachrichten über 25 MB an geschützte Konten werden immer zurückgehalten, weil sie als nicht geprüft gelten.
- Mailinglisten und Weiterleitungen ohne passendes SPF oder DKIM werden auch bei bekannten Absendern zurückgehalten.
- Sendet ein lokaler Erwachsener mit einer anderen Adresse als seinem Login, wird die Mail zurückgehalten.
- Verstecken des Hinweises per HTML-Kommentar oder -Tag wird erkannt, Verstecken durch ausgefeiltes CSS nicht sicher. Der
  Textteil enthält den Hinweis trotzdem.
- Die Kopie unter „Gesendet“ legt das Mailprogramm selbst an; sie enthält den Hinweis nicht.
- Nicht unterstützt: Dovecot 2.4, `recipient_delimiter`, lokale Systempostfächer, Mailserver in Containern.
- Nicht erprobt: andere Distributionen als Ubuntu, `btree`-Tabellen, mehrere gleichzeitig arbeitende Administratoren.

## 14. Tests

| Testreihe | Was sie prüft | Wo |
|---|---|---|
| `python3 -m unittest` | Regeln, Hinweistext, Weboberfläche, Anmeldung, Setup, Übersetzungen | überall, ohne Mailserver |
| `tests/e2e.py` | echtes Postfix und Dovecot in einer Wegwerf-Instanz, Ausfälle und Neustarts | nur Testrechner, root |
| `tests/live.py` | Abnahme nach der Installation mit zwei Testpostfächern | auf dem eingerichteten Server |
