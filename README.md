# Caddy Sentinel

Steuerzentrale für Caddy: Live-Editor für das Caddyfile, Metriken und Analysen,
Bedrohungserkennung mit automatischen Sperren (IDS/IPS), eine Web Application
Firewall mit eigenen Regelsätzen und Limits pro Site.

```
                ┌──────────────────────────── Caddy (eigener Build) ─────────────────────────┐
 Request ──────▶│ sentinel-Handler: Bans → Pfad-Regeln → Wartung → IP/Geo/Feeds → Filter      │──▶ reverse_proxy / file_server …
                │   → Ratelimits → Bot-Challenge → Anmeldung (AD + 2FA) → Coraza-WAF (CRS)    │
                └───────┬──────────────────────────────────────────────▲───────────────────────┘
                        │ Telemetrie (Zähler + Requests, 1×/s)          │ Policies & Bans (Long-Poll, < 1 s)
                ┌───────▼──────────────────────────────────────────────┴───────────────────────┐
                │ Sentinel-Panel: SQLite · IDS-Engine · Alarme/Webhooks · Web-UI · /metrics      │
                │                 Caddy Admin-API (adapt/load) · Caddyfile-Versionen             │
                └───────────────────────────────────────────────────────────────────────────────┘
```

## Funktionen

**Caddyfile-Editor** (CodeMirror 6, mitgeliefert – keine externen Abhängigkeiten zur Laufzeit)
- Bedienung wie in VS Code: Mehrfach-Cursor (Alt+Klick, Strg+D, Strg+Umschalt+L), Block-Auswahl, Zeilen verschieben/duplizieren, Klammer-Paare, Blöcke einklappen, Suchen & Ersetzen mit Regex, Gehe zu Zeile, Befehlspalette (F1 / Strg+Umschalt+P), eigener Undo-Verlauf pro Datei, Brotkrumen-Navigation in der Statusleiste
- Gehe zu Definition (F12 / Strg+Klick) für benannte Matcher und Snippets – auch in anderen Dateien –, Matcher umbenennen (F2)
- Kontextabhängige Vorschläge: globale Optionen, Direktiven mit Vorlagen, Unterdirektiven je Block, erlaubte Werte (z. B. `lb_policy`, `redir`-Codes, `encode`), Header-Namen, Statuscodes, Platzhalter, Matcher, vorhandene Snippets, importierbare Dateien, Sentinel-Policies, Upstreams aus der Datei
- Eigene Prüfung schon beim Tippen (zusätzlich zur Caddy-Validierung) mit Schnellkorrekturen: Tippfehler mit „Meinten Sie …?“, Unterdirektiven am falschen Ort (z. B. Transport-Optionen direkt in `reverse_proxy`), veraltete Namen (`basicauth`), doppelte Site-Adressen, undefinierte oder unbenutzte Matcher, unbekannte Snippets und Policies, Klartext-Passwörter in `basic_auth`, überflüssige `header_up X-Forwarded-*`, nie erreichbare Handler, Sites ohne `sentinel`, `file_server` ohne `root`
- **Formular-Modus pro Site**: jeden Site-Block (Knopf „Formular“ oder ✎ in der Gliederung) als Formular bearbeiten – Adressen, Sentinel/Policy, Ziel (Reverse Proxy mit Lastverteilung/Health-Check/HTTPS-Backend, statisch, SPA, PHP, Weiterleitung, Antwort), Pfad-Routen, benannte Matcher mit Regeln, TLS, Kompression, Sicherheits-Header, Logging. Nicht abbildbare Teile bleiben unverändert erhalten; Vorschau, Diff und Prüfung live daneben. „Neue Site“ legt Blöcke als eigene Datei, in der Caddyfile oder am Cursor an
- Live-Validierung über die Caddy-Admin-API (`/adapt`) mit Fehlerzeile direkt im Editor – auch für importierte Dateien; „Vollständig prüfen“ mit `caddy validate`
- Mehrere Dateien (Caddyfile + `import`ierte `*.caddy`), Gliederung, Formatieren (`caddy fmt`, Umschalt+Alt+F), Vorlagen, „Sentinel einfügen“
- Übernehmen ohne Neustart; lehnt Caddy die Konfiguration ab, werden die alten Dateien automatisch wiederhergestellt
- Versionsverlauf mit Diff und Wiederherstellung; außerhalb des Panels geänderte Dateien erscheinen als Version „Extern geändert“

**Fehleranalyse – woran scheitert eine Anfrage?**
- Jede Anfrage im Request-Explorer, Live-Traffic und auf der IP-Seite hat eine Diagnose: wer geantwortet hat (Sentinel, Caddy, Backend oder Client), an welcher Stelle der Prüfkette sie hängen blieb, die konkrete Ursache mit Beleg (passender Sperrlisten-Eintrag, Ratelimit mit Grenze, WAF-Treffer, Geo-Treffer, fehlende Gruppe beim Site-Login, nicht erreichbares Backend …) und direkte Wege zur Lösung (Policy-Abschnitt, Pfad-Regel, Sperre aufheben, WAF-Regel ausnehmen)
- „Mit der aktuellen Konfiguration“: Die Anfrage wird gegen die heutige Konfiguration nachgespielt – so sieht man sofort, ob eine Änderung das Problem behebt. Ein Klick öffnet sie vorausgefüllt im Simulator des Request-Flusses
- Seite **Fehleranalyse**: fehlgeschlagene und blockierte Anfragen nach Ursache gruppiert, mit Anzahl, betroffenen Clients und Pfaden, gefiltert nach Sentinel / Caddy / Backend / Client
- Blockierte Browser sehen eine neutrale Fehlerseite mit **Referenz** (z. B. `K7QM-3XPA`, auch im Header `X-Sentinel-Ref`); über die Referenz findet man im Panel genau diese Anfrage samt Begründung. Die Seite nennt keine Regel-Details

- Zeitverlauf der Fehler mit **Markierungen für Änderungen** (Policies, Regelsätze, Caddyfile, WAF-Ausnahmen) – sichtbar, ob ein Anstieg mit einer Änderung zusammenfällt
- **Hinweise von sich aus**: steigt eine Fehlerursache sprunghaft an (z. B. eine WAF-Regel, ein Ratelimit, 502 eines Backends), kommt eine Meldung über die eingerichteten Kanäle – mit Bezug zur Änderung kurz davor
- **Fehlalarm-Assistent für die WAF**: schlägt anhand echter Blockaden die engste Ausnahme vor (Regel nur für einen Parameter unter einem Pfad → Regel unter einem Pfad → WAF dort nur melden → Regel ganz aus), jeweils mit der Zahl der Blockaden, die sie verhindert hätte, und einem Hinweis, wenn es eher nach echtem Angriff aussieht
- Dashboard „Was Aufmerksamkeit braucht“: ablaufende Zertifikate, ausfallende Backends, offline Caddy-Instanzen, fehlerhafte Policies, Monitore, Testmodus, aktuelle Anstiege

**Schneller ans Ziel**
- **Globale Suche** (Strg+K bzw. ⌘K oder `/`): Seiten und Einstellungen, Hosts, IPs und Netze, Referenzen von Fehlerseiten (`ABCD-EFGH`), Policies, Pfad-Regeln, Ratelimits, Konten, Instanzen, Feeds, Monitore, befristete Einträge und gespeicherte Ansichten
- **IP-Steckbrief**: Klick auf eine IP öffnet einen Seitenbereich mit Land, Netz, Reverse-DNS, Score, Instanzen, Anmeldungen und den Listen, in denen die IP steht – mit „1 h/24 h sperren“, „Sperre aufheben“ und „Dulden …“ (befristet vertrauenswürdig); Strg+Klick öffnet die ganze Seite
- **Live-Ansicht** mit Filtern für Host, Status, Aktion, IP und Volltext (in der URL, damit teilbar); beim Überfahren mit der Maus hält der Stream an
- **Gespeicherte Ansichten** für Analysen, Fehleranalyse und Live-Ansicht: Filter, Zeitraum und Instanz unter einem Namen, privat oder für alle
- **Site-Assistent**: neue Site in drei Schritten (Reverse Proxy, statische Dateien, PHP, Weiterleitung) mit DNS-Prüfung gegen die Adressen des Servers, `tls internal` für interne Namen, Policy-Zuordnung, optionalem Monitor und Prüfung durch Caddy vor dem Anlegen

**Weniger Handarbeit**
- **Ablaufdatum und Zeitplan**: Pfad-Regeln mit Enddatum („Freigabe bis Freitag“) und Wochenplan („/admin nur Mo–Fr 7–19 Uhr“, auch über Mitternacht, mit Zeitzone); befristete IP-Einträge (global vertrauenswürdig/nie sperren, je Policy Erlaubt-/Sperrliste); WAF-Ausnahmen befristen. Abgelaufenes räumt Sentinel selbst auf und vermerkt es im Ereignisprotokoll
- **Notizen** an Pfad-Regeln, Ratelimits, Sperren, befristeten Einträgen und Konten – mit Autor und Datum
- **Wartungsmodus mit Zeitfenster**: Beginn und Ende planen, Netze freigeben (z. B. die IT zum Testen), die Wartungsseite nennt die Uhrzeit des Endes; Schnellschalter auf der Sites-Seite
- **Policies verteilen**: eine Policy auf ausgewählte Caddy-Instanzen beschränken und Bereiche (Ratelimits, Pfad-Regeln, WAF, Bots, Anmeldung …) mit Diff-Vorschau in andere Policies übertragen
- **Bots & Crawler**: KI-Crawler (GPTBot, ClaudeBot, PerplexityBot, CCBot …) und SEO-Crawler (AhrefsBot, SemrushBot …) pro Policy erlauben, bremsen oder sperren; vorgebliche Googlebots, Bingbots & Co. per Reverse-DNS mit Gegenprobe entlarven

**Änderungen sicher einführen**
- **Vorschau vor dem Speichern**: Beim Speichern einer Policy wird der gespeicherte Verkehr der letzten 24 Stunden gegen den Entwurf nachgespielt – „neu blockiert“, „neu durchgelassen“ mit Beispielen. Ohne Auswirkung wird direkt gespeichert
- **Testmodus** für IP-Regeln, Geo & Feeds, Filter, einzelne Ratelimits und Pfad-Regeln: Treffer werden als „Test: …“ protokolliert, die Anfrage geht durch. Auswertung „was wäre blockiert worden“ mit Knöpfen zum Scharfschalten

**Mehrere Caddy-Server – ein Panel**
- Weitere Caddy-Instanzen verbinden sich über ihren Sentinel-Agent mit eigenem Token – nur ausgehend, ohne offenen Port auf dem Server. Installation mit demselben Einzeiler plus `--agent --panel URL --token TOKEN`
- Zugriff je Server wählbar: `remote read` (Konfiguration, Backends, Zertifikate lesen) oder `remote full` (Caddyfile im Panel bearbeiten, prüfen und laden, mit automatischem Zurückrollen)
- Jede Instanz hat Name und Farbe. Statistiken pro Instanz oder gesammelt (Auswahl in der Kopfzeile); Editor, Request-Fluss, Sites, Zertifikate und interne CA zeigen immer genau eine Instanz – mit farbigem Balken oben und Umschalter. Tabellen und Meldungen tragen die Instanz als farbiges Kennzeichen
- Versionsverlauf, Zertifikatswarnungen und Alarme getrennt je Instanz; Policies, Sperren und Feeds gelten für alle

**Rollen und Berichte**
- Rollen Administrator, Bearbeiter (Caddyfile, Policies, Regelsätze, Feeds, Monitore, Sperren), Support (alles sehen, Sperren setzen/aufheben) und Leser – auch über AD-Gruppen
- **Wochenbericht per E-Mail** (HTML + Text): Kennzahlen je Instanz, häufigste Fehlerursachen, blockierte Clients, Änderungen, offene Hinweise; mit Vorschau und Sofortversand

**Metriken & Analysen**
- Exakte Zähler pro Host/Status/Aktion (unabhängig von der Stichprobe), Latenz-Histogramm mit p50/p95/p99
- Dashboard, Live-Traffic (pro Sekunde + Request-Stream), Top-Listen (Pfade, Clients, User-Agents, Referer, Status, Methoden, Aktionen), Request-Explorer mit Filtern und CSV-Export
- Sites-Übersicht aus der laufenden Konfiguration inkl. Upstream-Status, Caddy-Prozessdaten
- Prometheus-Endpunkt `/metrics` (mit Token)

**IDS / IPS**
- Bedrohungs-Score pro IP aus Signalen: WAF-Blocks/-Treffer, Honeypots, 404-Scans, 401/403-Serien, Angriffstools, Ratelimits, Bursts …
- Score zerfällt exponentiell; ab der Schwelle automatische Sperre – mit Eskalation für Wiederholungstäter und optional dauerhaft
- Sperren greifen innerhalb von Millisekunden auf allen Sites, bleiben bei Panel-Ausfall aktiv (lokaler Cache im Agent)
- Testmodus, Ausnahmelisten, manuelle Sperren (IP/CIDR), IP-Detailseite mit Verlauf
- Alarme für Fehlerquoten, Traffic-Spitzen, Angriffswellen und Agent-Ausfall an Microsoft Teams (Workflows), Matrix, ntfy, Telegram, Slack/Mattermost, Discord, Gotify, E-Mail oder JSON – **mit Knöpfen**: „IP 24 h sperren“ bzw. „Sperre aufheben“, „24 h stummschalten“, „Im Panel öffnen“ (signierte Links, 24 h gültig, nur einmal verwendbar, mit Bestätigungsseite; bei ntfy direkt ausführbar)

**WAF**
- Coraza mit OWASP CRS 4, Modus Aus/Erkennen/Blockieren, Paranoia-Level, Anomalie-Schwelle, Body-Prüfung
- CRS-Gruppen einzeln abschaltbar, Regeln global oder gezielt pro Pfad ausnehmen
- Regel-Builder ohne SecLang-Kenntnisse (Felder, Operatoren, Transformationen, Aktionen: blockieren, Score erhöhen, protokollieren, erlauben, CRS-Regeln ausnehmen) – oder rohes SecLang
- Wiederverwendbare Regelsätze mit Vorlagen (Exploit-Pfade, WordPress, Admin nur intern, API nur JSON, Nextcloud, Login-Schutz)
- WAF-Tester: Requests gegen eine Policy prüfen, ohne Caddy zu berühren

**Geo, Netze & Threat-Feeds**
- Länder- und ASN-Regeln pro Policy (sperren oder Bot-Challenge), z. B. „nur DACH, Rest muss sich ausweisen“ oder „Rechenzentren-Netze challengen“
- Länder- und Netz-Analysen (Top-Listen, Filter, Flaggen in allen Request-Listen)
- Threat-Feeds: FireHOL Level 1, Spamhaus DROP, abuse.ch Feodo, blocklist.de, Emerging Threats, Tor-Exit-Knoten – oder eigene Listen; automatische Aktualisierung, Abgleich in O(log n) im Agent

**Bot-Challenge**
- JavaScript-Proof-of-Work-Interstitial statt harter Sperre: echte Browser lösen es in ca. einer Sekunde, Skripte ohne JavaScript nicht
- Auslöser: Geo-/Feed-Regel, verdächtige IPs (IDS-Score über der Challenge-Schwelle) oder „Angriffsmodus“ für alle Besucher
- Signiertes, IP-gebundenes Cookie, ausgenommene Pfade für APIs/Webhooks, funktioniert auch auf reinen HTTP-Seiten

**Interne CA (Caddy als Zertifizierungsstelle)**
- **CAs anlegen, bearbeiten und entfernen** mit allen Optionen (Namen, Intermediate-Laufzeit, Erneuerungsfenster, Wartungsintervall, Root/Intermediate aus Dateien, `skip_install_trust`); im Site-Formular interne Zertifikate (CA, Laufzeit, Sperrangaben), **ACME-Server** (CA, Laufzeit, Challenges, Resolver, Wildcards, allow/deny) und Verteilpunkte
- **Intermediates mit Sperrangaben** (`sentinel_pki`): Sentinel erneuert sie selbst – mit CRL/OCSP der Root und AIA –, frühere Intermediates lassen sich sperren
- Root und **aktives Intermediate** jeder Caddy-CA mit Laufzeit, Fingerabdruck, Schlüsseltyp und PEM-Download; Abgleich mit der laufenden Instanz über die Admin-API (`/pki/ca/<id>`) – zeigt, wenn Caddy mit einem anderen Intermediate signiert als im Speicher liegt
- Intermediate-Verlauf: alle bisherigen Intermediates (aus der ACME-Datenbank und den Zertifikatsketten) mit Anzahl der damit ausgestellten Zertifikate
- **Alle ausgestellten Zertifikate**: über `acme_server` an Clients (aus der step-ca-Datenbank von Caddy, inkl. ACME-Konto, Provisioner, Widerruf mit Grund) und per `tls internal` an Caddy selbst; Suche, Filter (gültig/abgelaufen/widerrufen, Quelle, Intermediate, nur neuestes je Name), Detailansicht und PEM-Download
- ACME-Endpunkte aus der laufenden Konfiguration (Directory-URL, Laufzeit, Policy) und Alarm, wenn Root oder Intermediate ablaufen bzw. nicht erneuert wurden
- **Sperrinformationen je Site und für ACME-Zertifikate** (`acme_server_extended`): RFC 9608 (`noRevAvail` für kurzlebige Zertifikate), **Sperrliste (CRL)**, **OCSP-Responder** und Ausstellerzertifikat (AIA) – mit Issuer `internal_extended` und Verteilpunkt `sentinel_pki` im Caddy-Build; Umstellen per Klick mit Vorschau, Zertifikate sperren (mit Grund, vorläufige Sperre aufhebbar), Sperrlisten je Intermediate auch über dessen Rotation hinaus

**TLS & Post-Quanten-Verschlüsselung**
- Je Site: TLS-Einstellung und tatsächlich ausgehandelter Schlüsselaustausch – Anteil der Verbindungen mit **ML-KEM** (X25519MLKEM768, Schutz gegen „jetzt aufzeichnen, später mit Quantencomputer entschlüsseln“), klassisch und unverschlüsselt
- **„Nur Post-Quanten“ per Klick** (TLS 1.3 + ML-KEM) mit Vorschau, Caddy-Prüfung und Liste der Clients, die dadurch ausgesperrt würden; auch im Site-Assistenten
- Warnungen, wenn eine Caddyfile ML-KEM abschaltet oder Backend-Zertifikate nicht prüft; HSTS- und Schlüsseltyp-Hinweise

**Site-Login: AD, Zugangskonten, OAuth2/OIDC, Tokens + 2FA**
- Beliebige Sites hinter Caddy pro Policy mit einer Anmeldung schützen – wahlweise mit **Domänenkonto** (AD/LDAP, auch `FIRMA\name` oder UPN), **lokalem Zugangskonto** (für Partner, Dienstleister, Notfälle; mit Gruppen, Ablaufdatum und Notiz) oder über **OAuth2/OpenID Connect** (Microsoft Entra ID, Google, Keycloak, Authentik, GitLab, GitHub oder jeder OIDC-Anbieter), optional plus TOTP-Code; den Authenticator richten Benutzer beim ersten Login selbst per QR-Code ein
- Welche Methoden eine Site anbietet, ist pro Policy wählbar. Das Panel ist der OAuth-Client für alle Sites (eine Redirect-URI), der Ablauf nutzt PKCE, State und Nonce; „MFA beim Anbieter“ ersetzt auf Wunsch den eigenen Code
- **Zugriffstokens** (`Authorization: Bearer sst_…`) für Skripte, Monitoring und Dienste: gehören zu einem Konto (dessen Gruppen gelten), optional auf einzelne Sites beschränkt und befristet, nur als Hash gespeichert und direkt in Caddy geprüft
- Zugriff über AD-Gruppen (verschachtelt) oder einzelne Konten, Sitzungsdauer, Pfad- und Netz-Ausnahmen, „ohne 2FA aus dem Büro-LAN“, optional an die IP gebunden
- Weitergabe an das Backend als `Remote-User`, `Remote-Name`, `Remote-Email`, `Remote-Groups` (Client-Header werden entfernt) und als Platzhalter `{http.vars.sentinel.user}`
- Sperre nach Fehlversuchen, Replay-Schutz für Codes, Fehlversuche fließen ins IDS; Benutzerliste mit 2FA-Reset, „überall abmelden“ und Sperren; Anmeldeprotokoll
- **Kontoseite mit Self-Service** auf jeder geschützten Site (`/.sentinel/auth/me`): Authenticator-App auf ein neues Gerät umziehen (bestätigt mit dem aktuellen Code oder einem Wiederherstellungscode), zehn **Wiederherstellungscodes** erzeugen (auf der Anmeldeseite unter „Gerät nicht zur Hand?“ nutzbar), Passwort von Zugangskonten ändern, **auf allen Geräten abmelden**, letzte Anmeldungen und Änderungen mit IP und Gerät
- Zugangskonten legen beim ersten Login ein **eigenes Passwort** fest (vom Admin gesetzte Passwörter gelten nur einmal); **„Passwort vergessen?“** per E-Mail-Link (einmalig, befristet, mit 2FA-Code falls eingerichtet; verrät nicht, ob ein Konto existiert)
- **Ohne Passwort per E-Mail anmelden** (Magic Link, abschaltbar global und je Policy): Link oder Code aus der E-Mail, einmalig und befristet, auch an der Anmelde-Adresse des OIDC-Servers; ein vorhandener zweiter Faktor wird weiter verlangt; Zugangskonten auf Wunsch ganz ohne Passwort
- Auch das Panel selbst akzeptiert auf Wunsch AD-Konten (Rolle aus Gruppen, 2FA Pflicht) und OAuth/OIDC-Konten (Rolle aus Gruppen) – lokale Konten bleiben als Notfallzugang
- **API-Tokens fürs Panel** (`Authorization: Bearer spt_…`) für Automatisierung: Rolle höchstens die eigene, mit Ablaufdatum und „zuletzt benutzt“

**Request-Fluss (grafisch)**
- Matrix aller Sites: TLS, Sentinel/Policy, Pfad-Regeln, Wartung, IP, Geo/Feeds, Filter, Limits, Challenge, Anmeldung, WAF und Ziele auf einen Blick
- Fluss-Diagramm pro Site von links nach rechts (oder von oben nach unten): Client → Eingang (Port, TLS, Zertifikat) → Sentinel mit allen Stufen der Policy und den Pfad-Regeln → Caddy-Routen (Matcher, Middleware wie Header/Kompression/Rewrite) → Ziele (Upstreams mit Status, Dateien, Antworten, Weiterleitungen) – Routen ohne Sentinel sind gestrichelt
- Simulator: Methode, Pfad, Client-IP, Browser/API/Crawler, Zeitpunkt (für Zeitpläne, Ablauf, Wartung), angemeldeter Benutzer mit Gruppen und 2FA, Zugriffstoken, API-Schlüssel – der Weg des Requests wird im Diagramm hervorgehoben, inklusive Grund für eine Sperre und optionaler echter WAF-Prüfung

**Pfad-Regeln (Ausnahmen pro Bereich)**
- Pro Policy beliebig viele Regeln nach Pfad (Präfix, exakt, Platzhalter, Regex), Methode und Client-Netz – die erste passende gilt
- Aktionen: durchlassen, sperren, weiterleiten (mit Platzhaltern) oder Einstellungen anpassen
- Bereiche mit und ohne Anmeldung, eigene AD-Gruppen/Benutzer und 2FA nur für bestimmte Pfade (z. B. `/admin/` mit 2FA und Gruppe *IT-Admins*, Rest ohne 2FA); fehlt der zweite Faktor, fragt Sentinel ihn nach (Step-up)
- „Nur aus Netzen“ (Admin nur aus dem LAN), API-Schlüssel statt Login für Webhooks und Skripte (nur als Hash gespeichert, auch als `Authorization: Bearer`), WAF/Challenge/Ratelimits/Wartung je Bereich abweichend, Antwort-Header (z. B. `X-Robots-Tag`)
- Vorlagen: Admin-Bereich, öffentlicher Bereich, Webhook, API mit Bearer-Token, Health-Check, statische Dateien, Weiterleitung, Pfad sperren, nicht indexieren
- **Single Sign-on**: einmal anmelden, alle Sites unter einer Domain nutzen (Domain-Cookie, Abmelden überall), Gruppen und 2FA weiter pro Site geprüft
- Kontoseite `/.sentinel/auth/me` (auch als JSON für Apps), Ratelimits pro angemeldetem Benutzer
- **OIDC-Server**: Sentinel als Anmeldedienst (OpenID Provider) für Anwendungen wie Grafana, Nextcloud, Gitea, Proxmox oder Portainer – mit AD, Zugangskonten und OAuth-Anbietern als Quelle, zweitem Faktor, Gruppen pro Anwendung, PKCE, Zustimmungsseite, rotierenden Refresh-Tokens und Abmelden über alle Anwendungen. Die Anmeldung läuft über eine eigene Caddy-Site; das Panel bleibt intern (Handbuch Kapitel 7.14)
- **Geräte-Freigabe**: Sites nur für bekannte Endgeräte – ein kleiner Dienst (`sentinel-device`, Windows-Dienst oder systemd, eine Datei, verteilbar z. B. mit Empirum) meldet sich regelmäßig über IPv4 und IPv6; Sentinel gibt die Absenderadresse für einige Minuten frei und sperrt sie danach von selbst. Pro Policy „nur Gerät“, „Gerät und Anmeldung“ oder „Gerät oder Anmeldung“, Gruppen pro Gerät, Geräte per Token anlegen oder per gemeinsamem Registrierungsschlüssel mit Freigabe im Panel, Hinweis bei geteilten Adressen (NAT) (Handbuch Kapitel 7.15, `client/README.md`)
- **Firewall-Listen & Angreifer-Historie**: Sentinels Angreifer als Sperrlisten für nftables, iptables/ipset, firewalld, ufw, CrowdSec, Palo Alto, FortiGate, Check Point, Cisco, Sophos, Juniper, OPNsense, pfSense, MikroTik, Windows, nginx, HAProxy und pf – mit Schutz für DNS-Resolver und eigene Netze. Dazu die Historie aller Angreifer mit „Neu diese Woche“, Heatmap und Kampagnen (ein Botnetz als eine Gruppe), rund 3.100 Angriffsregeln mit CVE-Namen (Krawl), Erkennung von Forschungsscannern, Netz- und Blocklisten-Abfragen samt Missbrauchsmeldung auf dem IP-Steckbrief (Handbuch Kapitel 6.8–6.11)
- **Passwortregeln**: häufige Passwörter (eingebaut, offline), eigene Sperrwörter und optional Have I Been Pwned per k-Anonymität, eigenem Spiegel oder lokaler Hash-Datei (Handbuch Kapitel 10.10)

**Betrieb**
- Verfügbarkeits-Monitore mit Statusbalken, Uptime (24 h/7 T/30 T), Antwortzeit, Schlüsselwort- und Statusprüfung; Alarm bei Ausfall und Wiederherstellung
- Zertifikats-Übersicht aus dem Caddy-Speicher mit Warnung, wenn eine Erneuerung hängt
- Benutzer mit Rollen, Zwei-Faktor-Anmeldung (TOTP mit QR-Code), Sitzungsverwaltung, Audit-Log aller Änderungen und Anmeldungen
- E-Mail-Benachrichtigungen per SMTP (zusätzlich zu Teams, Matrix, ntfy, Telegram, Slack, Discord, Gotify, JSON)
- Backup/Import von Einstellungen, Policies, Regelsätzen, Feeds, Monitoren, Zugangskonten, Zugriffstokens und befristeten Einträgen (auch zum Übertragen auf einen zweiten Server)

**Pro Site (Policy)**
Hosts → Policy-Zuordnung (oder fest per `sentinel <policy>`), optional nur auf bestimmten Caddy-Instanzen, je Policy: Wartungsmodus mit Zeitfenster, Bots & Crawler, Länder-/ASN-Regeln, Threat-Feed-Aktionen, Bot-Challenge, IP-Frei-/Sperrlisten, erlaubte Methoden, gesperrte User-Agents, Honeypot-Pfade, Body-Limit, beliebig viele Ratelimits (pro IP, IP+Pfad, global, Header) mit 429 oder Sperre, WAF-Einstellungen, Sicherheits-Header, eigene IDS-Schwellen und -Gewichte.

## Aufbau

| Verzeichnis | Inhalt |
|---|---|
| `sentinel/` | Caddy-Modul (`http.handlers.sentinel`, App `sentinel`), Protokoll, WAF-Konfiguration |
| `caddy/` | `main.go` für den Caddy-Build mit Sentinel-Modul (entspricht xcaddy) |
| `panel/` | Panel (Go, SQLite) mit eingebetteter Web-UI (`web/static`, reines JavaScript ohne Build-Schritt; der Editor nutzt ein mitgeliefertes CodeMirror-Bündel in `web/static/vendor/`, neu erzeugbar mit `scripts/build-codemirror.sh`) |
| `deploy/` | systemd-Units, Umgebungsdatei, Installationsskript |

## Installation

Kurzfassung – alle Wege (systemd, Docker Compose, selbst bauen, Updates, Rollback, Releases) stehen ausführlich in **[docs/INSTALL.md](docs/INSTALL.md)**.

**Server mit systemd** (amd64, arm64, armv7):

```bash
bash <(wget -qO- https://github.com/b1tk1ll3r/caddy-sentinel/releases/latest/download/install.sh)
```

Derselbe Befehl aktualisiert später auf die neueste Version (mit Vorabprüfung, Sicherung und automatischem Rollback). Alternativ:

```bash
sudo caddy-sentinel-update --check     # Update prüfen
sudo caddy-sentinel-update             # aktualisieren
```

**Docker Compose** (Images auf ghcr.io):

```bash
curl -fsSLO https://raw.githubusercontent.com/b1tk1ll3r/caddy-sentinel/main/deploy/docker/compose.yml
docker compose up -d                   # Update: docker compose pull && docker compose up -d
```

**Selbst bauen:** `./build.sh` (Ergebnis in `dist/`), danach `sudo ./deploy/install.sh`. Statische Release-Archive wie in der CI: `./scripts/build-release.sh`.

Danach `http://127.0.0.1:7600` öffnen (z. B. `ssh -L 7600:127.0.0.1:7600 server`) und das Admin-Konto anlegen. Konfiguration des Panels: `/etc/default/caddy-sentinel`.

**Getrennte Benutzer:** Caddy läuft als `caddy`, das Panel als eigener Systembenutzer `caddy-sentinel` (ohne Login, Zusatzgruppe `caddy`). Die Datenbank liegt in `/var/lib/caddy-sentinel/data` (`0700`) und ist für Caddy nicht lesbar – auch nicht über eine Caddyfile mit `file_server`. Caddy liest vom Panel nur das Agent-Token und die Prüf-Kopien, das Panel nicht Caddys private Schlüssel: Zertifikate und interne CA kommen über den Sentinel-Agenten, „Vollständig prüfen“ öffnet keine Log- und Schlüsseldateien. Ältere Installationen stellt das Update automatisch um (Rollback stellt den alten Stand wieder her). Details: [docs/INSTALL.md › Benutzer und Rechte](docs/INSTALL.md#benutzer-und-rechte).

**Admin-API nur als Unix-Socket:** Caddys Admin-API lauscht nicht auf `localhost:2019` (dort könnte jeder lokale Prozess Caddy umkonfigurieren), sondern auf `/run/caddy/admin.sock` (`0660`, nur Caddy und die Gruppe `caddy`, also das Panel) – gesetzt über `CADDY_ADMIN` in der Ergänzung der Caddy-Unit. Ältere Installationen stellt das Update um. Details: [docs/INSTALL.md › Benutzer und Rechte](docs/INSTALL.md#benutzer-und-rechte).

**Herkunft prüfen:** Releases enthalten eine SSH-Signatur der Prüfsummen (`SHA256SUMS.sig`). `install.sh` und `caddy-sentinel-update` prüfen sie mit dem eingebauten öffentlichen Schlüssel über `ssh-keygen -Y verify` – Pflicht, sobald ein Schlüssel hinterlegt ist (Einrichtung: [docs/INSTALL.md › Signaturschlüssel](docs/INSTALL.md#signaturschlüssel-für-releases-einrichten-einmalig)). Zusätzlich lässt `--verify-attestation` (bzw. `SENTINEL_VERIFY_ATTESTATION=1`) jedes Archiv mit `gh attestation verify` prüfen (GitHub-CLI mit Anmeldung nötig).

**GitHub Actions:** Pushes und Pull Requests laufen durch Tests, `govulncheck` und einen Test-Build (`ci.yml`). Ein Tag `v1.2.3` löst die Versionen auf, prüft sie mit `govulncheck` (erreichbare Schwachstelle = kein Release), baut alle Binaries, erstellt das Release mit signierten Prüfsummen und Herkunftsnachweis und veröffentlicht beide Docker-Images (`release.yml`).

### Caddyfile

```caddy
{
	# optional – das sind die Standardwerte
	sentinel {
		panel http://127.0.0.1:7600
		token_file /var/lib/caddy-sentinel/agent.token
	}
}

example.com {
	sentinel                # Policy über den Host (oder: sentinel <policy-id>)
	reverse_proxy 127.0.0.1:8080
}
```

Jede Site, die geschützt und gemessen werden soll, braucht die Direktive `sentinel` – der Editor fügt sie auf Knopfdruck überall ein. Sie läuft automatisch vor allen anderen Handlern.

**Hinter einem Proxy / Cloudflare** muss Caddy die echte Client-IP kennen, sonst würde Sentinel den Proxy sperren:

```caddy
{
	servers {
		trusted_proxies static 173.245.48.0/20 103.21.244.0/22   # Netze des Proxys
		client_ip_headers CF-Connecting-IP X-Forwarded-For
	}
}
```

### Panel über Caddy veröffentlichen

```caddy
sentinel.example.com {
	sentinel
	reverse_proxy 127.0.0.1:7600
}
```

Das Panel hat eine eigene Anmeldung mit Brute-Force-Schutz. Zusätzlich empfiehlt sich eine IP-Freigabeliste in der Policy dieser Site.

Wer OAuth/OIDC für den Site-Login nutzt, muss `/oauth/*` für alle Benutzer erreichbar lassen (dorthin kommen die Browser vom Anbieter zurück) – eine IP-Freigabeliste dann per Pfad-Regel auf alles außer `/oauth/` beschränken. Dasselbe gilt für `/act/*`, wenn die Knöpfe in Benachrichtigungen von unterwegs funktionieren sollen.

### GeoIP-Datenbanken

Für Länder/ASN werden `.mmdb`-Dateien benötigt, z. B. kostenlos von DB-IP („IP to Country Lite“, „IP to ASN Lite“, CC BY 4.0) oder MaxMind GeoLite2 (kostenloses Konto):

```bash
sudo install -d -o caddy-sentinel -g caddy -m 2750 /var/lib/caddy-sentinel/geo
# Dateien herunterladen und entpacken, z. B. nach
#   /var/lib/caddy-sentinel/geo/country.mmdb und /var/lib/caddy-sentinel/geo/asn.mmdb
# lesbar für Panel und Caddy (Gruppe caddy):
sudo chown caddy-sentinel:caddy /var/lib/caddy-sentinel/geo/*.mmdb && sudo chmod 0640 /var/lib/caddy-sentinel/geo/*.mmdb
```

Pfade unter *Einstellungen › Netz & Vertrauen* eintragen – sie gelten für Panel und Caddy (nicht nach `/var/lib/caddy-sentinel/data/` legen: das kann Caddy nicht lesen). Auf einem separaten Caddy-Host lassen sie sich mit `geoip_country`/`geoip_asn` in der globalen `sentinel`-Option überschreiben. Ein monatliches Update per Cronjob genügt.

### Zertifikate

Das Panel überwacht die Zertifikate von Caddy, ohne Caddys Datenverzeichnis (mit den privaten Schlüsseln) lesen zu dürfen: Der Sentinel-Agent in Caddy liefert nur die öffentlichen Teile (`.crt`, CA-Zertifikate), das Panel spiegelt sie in `/var/lib/caddy-sentinel/data/mirror/local` – genauso wie bei weiteren Caddy-Servern. Dafür muss Caddy mit `sentinel` laufen und mit dem Panel verbunden sein (Fernverwaltung nicht `off`). Kann das Panel das unter *Einstellungen › Agent & Caddy* angegebene Verzeichnis selbst lesen (z. B. Docker mit eingehängtem Volume), liest es nur die `.crt`-Dateien direkt.

### Interne CA

Die Seite *Interne CA* zeigt `<Caddy-Datenverzeichnis>/pki/authorities/*` und die ACME-Datenbank `acme_server/<ca>/db` – ebenfalls über den Agenten (Root- und Zwischenzertifikat, Kopie der ACME-Datenbank; nie Schlüssel). Typische Konfiguration einer internen CA:

```caddyfile
ca.firma.local {
	tls internal
	acme_server {
		lifetime 7d
	}
}
```

Sperrinformationen für Zertifikate von `tls internal` (Handbuch 8.8.1):

```caddyfile
intern.firma.local {
	tls {
		issuer internal_extended {
			pki_url http://pki.firma.local
			crl
			ocsp
			ca_issuers
		}
	}
	reverse_proxy localhost:8080
}

http://pki.firma.local {
	sentinel_pki
}
```

### Site-Login (AD, Zugangskonten, OAuth2/OIDC, Tokens)

1. Anmeldemethode einrichten – eine oder mehrere:
   - *Site-Login › Verzeichnis (AD)*: Server (`ldaps://dc1.firma.local`), Dienstkonto mit Leserechten, Base-DN, ggf. CA-Zertifikat der Domänencontroller – mit „Verbindung prüfen“ und „Anmeldung testen“ kontrollieren.
   - *Site-Login › Konten › Zugangskonto anlegen*: lokale Konten mit Gruppen und optionalem Ablaufdatum (das Passwort erzeugt Sentinel auf Wunsch).
   - *Site-Login › OAuth / OIDC*: öffentliche Panel-Adresse eintragen, Vorlage wählen (Microsoft Entra ID, Google, Keycloak …), beim Anbieter die angezeigte Redirect-URI `https://<panel>/oauth/callback` registrieren, Client-ID und -Secret eintragen, „Verbindung testen“.
2. In der Policy der Site (Reiter *Anmeldung*) den Login einschalten, Anmeldemethoden wählen, erlaubte Gruppen eintragen, 2FA an/aus.
3. Die Site muss die `sentinel`-Direktive haben. Login: `/.sentinel/auth/login`, Abmelden: `/.sentinel/auth/logout`, Kontoseite: `/.sentinel/auth/me` (mit `Accept: application/json` als JSON), Passwort vergessen: `/.sentinel/auth/reset`, Anmeldung per E-Mail: `/.sentinel/auth/magic`.
4. Für Skripte: *Site-Login › Zugriffstokens* – Token einem Konto zuordnen und als `Authorization: Bearer sst_…` senden.
5. Optional: *Site-Login › Self-Service* – „Passwort vergessen“ und „Anmeldung per E-Mail“ (ohne Passwort) für Zugangskonten einschalten (SMTP unter *Einstellungen › Benachrichtigungen*).

Umstieg von Traefik + Authelia: Sentinel setzt dieselben Header (`Remote-User`, `Remote-Groups`, `Remote-Name`, `Remote-Email`), Anwendungen mit Header-Anmeldung laufen also unverändert weiter. Was Authelia per Konfigurationsdatei erledigt (Zugriffsregeln pro Domain/Pfad, Gruppen, 2FA-Pflicht, Netz-Ausnahmen), steht hier in den Policies und Pfad-Regeln. WebAuthn/Passkeys und Duo-Push gibt es (noch) nicht – zweiter Faktor ist TOTP oder die MFA eines OAuth-Anbieters.

AD-Passwörter werden nicht gespeichert; das Panel prüft sie bei jeder Anmeldung direkt am AD (Bind als Benutzer) und liest die Gruppen mit dem Dienstkonto. Zugangskonten liegen als bcrypt-Hash vor, Tokens als SHA-256. Die Sitzung ist ein signiertes Cookie, das der Agent lokal prüft – das Panel wird nur beim Anmelden gebraucht (bei OAuth zusätzlich vom Browser: das Panel muss für Benutzer erreichbar sein). Ein 2FA-Reset, Sperren, Ablauf oder „Abmelden“ wirkt innerhalb von Sekunden auf allen Caddy-Instanzen. Neue Funktionen (Tokens, OAuth, Bots, Zeitpläne, Wartungsfenster) brauchen auf jeder Caddy-Instanz den aktuellen Sentinel-Agent.

## Erste Schritte

Ausführlich – mit allen Voreinstellungen und jeder Funktion des Panels – im **[Handbuch](docs/HANDBUCH.md)**.

1. **Editor**: `sentinel` in alle Sites einfügen und übernehmen.
2. **Policies › Standard**: Die WAF startet im Modus *Erkennen*. Ein paar Tage Treffer unter *Sicherheit* beobachten, Fehlalarme ausnehmen (Link „ausnehmen“ bei den Regeln), dann auf *Blockieren* stellen.
3. **Ratelimits**: Vorlage „Login-Schutz“ für Login-Pfade.
4. **Einstellungen › Bedrohungserkennung**: Schwelle und Gewichte prüfen, eigene Netze unter *Netz & Vertrauen* eintragen.
5. **Einstellungen › Benachrichtigungen**: Webhook oder E-Mail für Sperren und Alarme.
6. **Verfügbarkeit**: „Sites übernehmen“ legt Monitore für alle Hosts an.
7. **Einstellungen › Konto & Sicherheit**: Zwei-Faktor-Anmeldung einrichten.
8. **Site-Login**: Active Directory, Zugangskonten oder einen OAuth-Anbieter einrichten und interne Sites per Policy schützen.
9. **Policies › Bots**: KI-Crawler bremsen oder sperren, falsche Suchmaschinen-Bots entlarven.

## Hinweise

- Die WAF prüft Requests (URI, Header, Body). Antworten werden nicht inspiziert, damit Streaming und große Downloads unverändert bleiben.
- Stichprobe < 100 % reduziert gespeicherte Einzel-Requests; Fehler, WAF-Treffer und Eingriffe werden immer übertragen, Diagramme und Zähler bleiben exakt. Die Burst-Erkennung des IDS sieht bei einer Stichprobe nur einen Teil des Traffics.
- **Datenmenge und Geschwindigkeit**: Caddy wartet nie auf das Panel – der Agent puffert bis zu 20.000 Einträge und verwirft bei Überlast (gezählt), statt Anfragen zu bremsen. Das Panel speichert rund 15.000–20.000 Einträge pro Sekunde. Übersicht und Diagramme rechnen mit Minuten-Summen, Top-Listen und Fehleranalyse mit Stunden-Summen, die das Panel nach jeder vollen Stunde im Hintergrund bildet (nach einem Update werden ältere Stunden nachgeholt); nur die angebrochenen Stunden am Rand kommen aus den Rohdaten. Gemessen mit 5 Mio. gespeicherten Anfragen (≈ 20 Anfragen/s über 72 h, 2 CPU-Kerne): Request-Explorer ≈ 1 ms, Analyseseite mit 10 Top-Listen ≈ 1 s, Fehleranalyse ≈ 0,5 s – vorher 3–33 s. Speicherbedarf ≈ 370 MB pro Million Anfragen. Pfade, IPs, User-Agents und Referer behalten pro Stunde, Host und Instanz die 500 häufigsten Werte (bei sehr vielen verschiedenen Werten sind die hinteren Plätze der Top-Listen deshalb Näherungen); die Zahl verschiedener IPs/Pfade in der Fehleranalyse ist über mehrere Stunden geschätzt (±6 %). Filter wie Status, Aktion oder Volltext durchsuchen die Rohdaten. Für sehr viel Traffic: Aufbewahrung der Einzel-Requests kürzen oder unter *Einstellungen* eine Stichprobe setzen.
- Alle Agent-Daten laufen über `POST /api/agent/ingest`, `GET /api/agent/state` und (Site-Login) `POST /api/agent/auth` mit Bearer-Token. Mehrere Caddy-Instanzen können dasselbe Panel nutzen.
- UI anpassen ohne neu zu bauen: `SENTINEL_WEB_DIR=/pfad/zu/panel/web/static` setzt die Dateien von der Platte ein.
- Gespeicherte Geheimnisse (SMTP-, LDAP-Dienstkonto-Passwort, OAuth-Client-Secrets, Webhook-Tokens) gibt die API nicht mehr aus; leere Felder behalten den gespeicherten Wert.
- Panel-API per Token: `curl -H "Authorization: Bearer spt_…" https://<panel>/api/status` (Tokens unter *Einstellungen › API-Tokens*).
- Das Panel zeigt in der Seitenleiste neue Releases an (GitHub, alle 6 Stunden; `SENTINEL_UPDATE_CHECK=0` schaltet das ab).
- Getestet mit Caddy 2.10.0, Coraza 3.3.3 und 3.8.1 sowie CRS 4.25 (Go 1.24/1.25). Releases bauen gegen die jeweils neuesten Versionen. Ein CI-Job testet genau diese Kombination, und der Release-Workflow löst die Versionen einmal auf, testet sie und baut alle Architekturen mit demselben Stand.

## Sicherheit

- **Pfade werden normalisiert**, bevor Regeln greifen: `/a/../b`, `//b` und `/./b` gelten als `/b`. Diese Form bekommt auch das Backend. Pfade, die Backends anders auflösen als Sentinel – `..;`-Segmente (Tomcat, Jetty), Backslashes (Windows) und NUL –, lehnt Sentinel mit 400 ab. Einschränkende Pfad-Regeln (Sperre, „nur aus Netzen“, Login, API-Schlüssel) greifen auch bei anderer Groß-/Kleinschreibung und mit Pfad-Parametern (`/ADMIN/`, `/admin;x/`); freigebende Regeln nur bei genau passendem Pfad. Die ACME-Ausnahme gilt nur für echte Challenge-Token (`/.well-known/acme-challenge/<token>`).
- **Identitäts-Header** (`Remote-User`, `Remote-Groups` …) entfernt Sentinel aus jeder Client-Anfrage – auf allen Sites, auch ohne Login, und in jeder Schreibweise (`Remote_User` landet bei FastCGI in derselben Variable `HTTP_REMOTE_USER`).
- **Anmeldeseite** antwortet wie ihr Ziel: Ist die Site „nur aus dem LAN“ erreichbar, ist es auch `/.sentinel/auth/login`. Logins aus fremden Seiten (auch `Origin: null` aus Sandbox-Frames) lehnt Sentinel ab. Fehlermeldungen von OAuth-Anbietern erscheinen nur als feste Texte.
- **API-Schlüssel** aus Pfad-Regeln gibt Sentinel nicht an das Backend weiter. Eine Schlüssel-Regel im Testmodus schaltet den Login nicht ab.
- **Zwei-Faktor**: Hat ein Konto schon einen zweiten Faktor (Passkey für eine andere Adresse, Wiederherstellungscodes), bietet weder Site- noch Panel-Login die Einrichtung einer neuen App an. Die Panel-2FA gilt auch bei Anmeldung über OAuth. Self-Service-Änderungen von OAuth-Konten verlangen eine frische Anmeldung.
- **Öffentliche OAuth-Anbieter** (GitHub, Google, gitlab.com, Microsoft „common“): Benutzer- und Gruppennamen tragen die Anbieter-ID als Präfix (`github:meine-org`) und können keine AD-Gruppe oder keinen AD-Namen treffen. Ohne erlaubte Domains öffnen sie nur Sites, die Gruppen/Benutzer festlegen oder den Anbieter ausdrücklich zulassen.
- **Fehlversuche** zählt das Panel, bevor es das Passwort prüft – parallele Anfragen kommen nicht über das Limit. Lange Benutzernamen und große Anfragen beim Login werden abgewiesen; unbekannte Namen kosten dieselbe Zeit wie bekannte.
- **SSO-Cookies** öffnen nur Sites, die die Anmeldequelle des Kontos zulassen (AD, Zugangskonto, OIDC-Anbieter).
- **Eigene WAF-Regeln** dürfen nur Regel-Direktiven enthalten: `SecRule`, `SecAction`, `SecMarker`, `SecRuleRemove…`, `SecRuleUpdate…` und `SecDefaultAction`. Alles, was Dateien schreibt (`SecDebugLog`, `SecAuditLog`, `Sec…Dir`), Code nachlädt (`SecRemoteRules`, `Include`) oder Programme startet (`@inspectFile`), wird abgelehnt. `@inspectFile` ist in den Release-Builds außerdem gar nicht enthalten (Build-Tag `coraza.disabled_operators.inspectFile`).
- **Eigene WAF-Regeln** zerlegt Sentinel genau wie Coraza: Eine Kommentarzeile mit `\` am Ende verschluckt keine Direktive mehr. Eigene, nicht gespeicherte WAF-Einstellungen im WAF-Tester gibt es nur für Bearbeiter; gleichzeitige WAF-Builds sind begrenzt. Geprüfte Bodies über 128 KiB liegen in einer temporären Datei statt im Speicher.
- **Rollen**: Leser dürfen Caddyfiles nicht mehr über Caddy prüfen lassen, denn das würde Umgebungsvariablen und lesbare Dateien preisgeben. Leser und Support sehen Caddyfile und Konfiguration ohne Geheimnisse (Tokens, Passwort-Hashes, Zugangsdaten in Headern). Globale „vertrauenswürdige Quellen“ darf nur ein Administrator freigeben, auch zeitlich begrenzt. Sperren größer als /16 (IPv4) bzw. /32 (IPv6) nur durch Administratoren, nie die eigene Adresse oder „Nie sperren“-Einträge. AD-Panelkonten verlieren Sitzungen und API-Tokens, sobald sie gesperrt oder aus den Panel-Gruppen entfernt sind; API-Tokens externer Konten laufen nach höchstens 90 Tagen ab.
- **Fernverwaltung „read“** erlaubt kein `POST /adapt` mehr (das hätte Umgebungsvariablen des Caddy-Hosts aufgelöst).
- **Monitore und Feeds** erreichen keine link-lokalen Ziele (Cloud-Metadaten).
- **Panel hinter einem Reverse-Proxy**: Die echte Client-IP übernimmt das Panel nur von Proxys in `SENTINEL_TRUSTED_PROXIES` (Standard: localhost). Fehlversuche zählt es pro IP (10 in 15 Minuten) und pro Konto (30 in 15 Minuten).
- **Panel-Sitzungen** speichert das Panel nur noch als Hash. Nach dem Update auf diese Version muss sich jeder einmal neu anmelden.
- **Passwort-Reset**: Die Mail wird nur verschickt, wenn der Host der Anfrage als Site-Adresse in Caddy steht (z. B. `wiki.example.com` oder `*.example.com`). Auf einer reinen Catch-all-Site (`:80`) gibt es keinen Reset-Link, sonst ließe sich der Link über den Host-Header auf eine fremde Domain umlenken.
- **Ratelimits** zählen IPv6-Clients pro /64-Netz. Der Speicher des Ratelimiters ist begrenzt.
- **Agent ↔ Panel**: Der Agent schickt höchstens 2.000 Einträge pro Stapel, jeweils mit einer ID. Wiederholte Stapel speichert das Panel kein zweites Mal. Lehnt das Panel einen Stapel dauerhaft ab, verwirft der Agent ihn, statt alle späteren Daten dahinter zu blockieren.
- **Docker**: Caddy bekommt nur das Agent-Token (Volume `sentinel-token`), nicht mehr die Datenbank des Panels; Caddyfile und Prüf-Kopien (eigenes Volume `sentinel-staging`) hängen bei Caddy nur lesend, das Admin-Socket-Volume beim Panel nur lesend. Beide Container laufen ohne Linux-Capabilities (Caddy nur `NET_BIND_SERVICE`), das Panel mit `no-new-privileges` in einem festen Netz und vertraut `X-Forwarded-For` nur dem eigenen Caddy.
- **Admin-API** von Caddy (systemd) nur als Unix-Socket `/run/caddy/admin.sock` (`0660`, Gruppe `caddy`) statt `localhost:2019` für alle lokalen Prozesse.
- **Oberfläche**: „Als curl kopieren“ quotet alle Werte (ein präparierter Pfad wird im Terminal nicht ausgeführt), der CSV-Export schützt vor Formel-Injection, die Content-Security-Policy verbietet fremde Formularziele, `<base>` und Plugins.
- **Releases**: GitHub-Actions sind auf Commit-SHAs festgelegt, `SHA256SUMS` ist per SSH signiert und wird von `install.sh`/`caddy-sentinel-update` zwingend geprüft (sobald ein Schlüssel hinterlegt ist), Archive tragen zusätzlich einen signierten Herkunftsnachweis (`gh attestation verify`), ein älteres Release lässt sich über eine manipulierte `VERSION`-Datei nicht unterschieben, `install.sh` kommt aus dem Release statt aus dem Hauptzweig, das Agent-Token lässt sich per `SENTINEL_AGENT_TOKEN` übergeben. Vor einem Release laufen `govulncheck` und die Tests mit genau den ausgelieferten Versionen.
- **Zugangsdaten bleiben bei Sentinel**: Die Cookies `__sentinel_*` (Login, SSO, Challenge) und Zugriffstokens (`Authorization: Bearer sst_…`) entfernt der Agent, bevor die Anfrage an das Backend geht – auch auf Pfaden ohne Login. So kann keine Anwendung unter der SSO-Domain fremde Sitzungen abgreifen.
- **Protokoll ohne Geheimnisse**: Werte von Query-Parametern wie `token`, `password`, `code`, `state`, `key`, `signature` speichert das Panel als `***`, auf Sentinels eigenen Seiten (`/.sentinel/…`, etwa Reset-Links) alle Werte.
- **IDS ohne Fehlsperren durch Polling**: 404, 400, 401/403 des Backends bei GET und WAF-Treffer im Erkennungsmodus zählen je IP und Pfad nur einmal in 10 Minuten, Ratelimit-Treffer einmal pro Minute. Fehlgeschlagene Anmeldungen zählen jedes Mal.
- **Konten**: „2FA zurücksetzen“ macht auch die Wiederherstellungscodes ungültig. Abgelaufene Konten können sich weder am Panel anmelden noch ihr Passwort zurücksetzen.

- **Sitzungen** des Site-Logins stellt nur das Panel aus und signiert sie mit Ed25519. Caddy-Instanzen bekommen nur den öffentlichen Schlüssel und je ein eigenes Geheimnis für Challenge-Cookies und OAuth-Starts; Links in Benachrichtigungen signiert ein Schlüssel, der das Panel nie verlässt. Nach dem Update auf diese Version melden sich alle Site-Benutzer einmal neu an. Bei mehreren Servern zuerst das Panel aktualisieren, dann die Agents: Ein neuer Agent braucht die vom Panel signierten Sitzungen.
- **Abmelden** sperrt die Kennung der Sitzung auf allen Instanzen – auch eine kopierte Sitzung ist danach ungültig. SSO-Cookies gelten auf jeder Site höchstens so lange, wie deren eigene Sitzungsdauer erlaubt.
- **Passkeys (WebAuthn)** als zweiter Faktor im Site-Login, neben der Authenticator-App – ohne externe Bibliothek, mit Prüfung von Herkunft, Challenge, Signatur und Zähler.
- **Cookies** tragen `Secure` auch hinter einem TLS-terminierenden Proxy, dem Caddy vertraut (`X-Forwarded-Proto: https`).
- **IPv6-Sperren** erfassen das /64-Netz des Clients (einstellbar); „Nie sperren“ gilt auch für Ratelimit-Sperren im Agent.
- **Editor**: Wer eine Datei übernimmt, die inzwischen jemand anderes geändert hat, bekommt eine Konfliktmeldung statt eines stillen Überschreibens. Abgelehnte Übernahmen stehen als solche im Audit-Log.
- **Sicherungen** sind mit einem Passwort verschlüsselt (AES-256-GCM, scrypt). Der Rollback stellt auch Caddyfile und `/etc/default/caddy-sentinel` wieder her (abweichende Fassungen landen in `/var/backups/caddy-sentinel/vor-rollback-<Zeit>/`, nur für root).
- **WAF**: Antworten optional prüfen (nur melden, auch bei gzip/zstd), zu große Bodies wahlweise ablehnen statt teilweise prüfen.

Bekannte Grenzen (Details in Kapitel 13 des Handbuchs):
- Panel (`caddy-sentinel`) und Caddy (`caddy`) laufen getrennt, teilen sich aber die Gruppe `caddy`: Wer Caddy übernimmt, liest das Agent-Token der lokalen Instanz und die Prüf-Kopien der Caddyfile; die Datenbank des Panels bleibt ihm verschlossen. Wer das Panel übernimmt, kann `/etc/caddy` schreiben und über den Admin-Socket Caddy steuern, aber Caddys private Schlüssel nicht lesen.
- Setzt die Caddyfile selbst eine globale Option `admin` (z. B. `localhost:2019`), hat sie Vorrang vor dem Unix-Socket – Installation und Update warnen nur.
- Die Signatur der Prüfsummen schützt Updates; den allerersten Aufruf von `bash <(wget …/install.sh)` nur, wenn man `install.sh` vorher selbst prüft. Docker-Images sind nicht signiert, die Basis-Images nicht per Digest festgelegt (Begründung in docs/INSTALL.md).
- „Vollständig prüfen“ öffnet keine Dateien, die nur Caddy lesen darf (Log-Dateien, Schlüssel bei `tls <cert> <key>`); diese prüft Caddy erst beim Übernehmen.
- Passkeys gibt es nur für den Site-Login, nicht für die Anmeldung am Panel selbst.
- Die WAF kann anhand einer Antwort nicht blockieren, nur melden.
- Eine unverschlüsselte Sicherung (ausdrücklich gewählt oder `GET /api/backup`) enthält Geheimnisse im Klartext.

## Lizenz

Caddy Sentinel steht unter der **Apache License 2.0** – siehe [`LICENSE`](LICENSE) und [`NOTICE`](NOTICE). Rechteinhaber sind „Die Caddy-Sentinel-Autoren“ ([`AUTHORS`](AUTHORS)).

**Enthaltene Software Dritter.** Die Release-Programme bündeln Caddy, Coraza, das OWASP CRS, CodeMirror, SQLite und rund 150 weitere Go-Module. Alle stehen unter freizügigen Lizenzen (Apache-2.0, MIT, BSD, ISC, CC0). Eine Ausnahme ist der MySQL-Treiber aus Caddys Standardmodulen: Er steht unter MPL-2.0, einem dateibezogenen Copyleft, und ist unverändert enthalten. Sein Quelltext ist öffentlich verfügbar. Die vollständige Liste mit allen Lizenztexten und NOTICE-Dateien liegt an diesen Stellen:

- im Release-Archiv und im Docker-Image als `THIRD_PARTY_LICENSES.txt` (Image: `/usr/share/doc/caddy-sentinel/`),
- nach der Installation unter `/usr/local/share/doc/caddy-sentinel/`,
- im Panel unter *Einstellungen › Über & Lizenzen*.

Erzeugt wird die Liste beim Release-Build von [`tools/licenses`](tools/licenses). Das Werkzeug liest die Module, die tatsächlich eingebaut werden, mit `go list -deps` aus. Weil `CADDY_VERSION=latest` und `UPGRADE_WAF=1` die Versionen beim Bauen ändern, passt die Liste so immer zum Build. Findet das Werkzeug für ein neues Modul keine Lizenz, meldet die CI eine Warnung. Dann gehört das Modul in `tools/licenses` (Tabelle `borrow` oder `extra/`).

**Externe Daten, die nicht mitgeliefert werden.** GeoIP-Datenbanken und Threat-Feeds lädt der Betreiber selbst. Es gelten die Bedingungen der Anbieter:

| Quelle | Bedingungen | Pflicht für den Betreiber |
|---|---|---|
| DB-IP Lite (Country/ASN) | [CC BY 4.0](https://db-ip.com/db/lite.php) | Quellenangabe „IP Geolocation by DB-IP“ mit Link, wo die Daten angezeigt werden – das Panel blendet sie automatisch in der Seitenleiste ein |
| MaxMind GeoLite2 | GeoLite2 EULA (Konto nötig) | Quellenangabe „This product includes GeoLite2 data created by MaxMind …“ – ebenfalls automatisch; Datenbank regelmäßig aktualisieren (EULA) |
| Spamhaus DROP | kostenlos nach den [DROP-Bedingungen](https://www.spamhaus.org/drop/terms/) | Liste nicht weitergeben; den Namen „Spamhaus“ nicht werblich verwenden |
| abuse.ch Feodo Tracker | CC0, auch kommerziell ([Bedingungen](https://abuse.ch/terms-of-use/)) | – |
| blocklist.de, Emerging Threats, FireHOL Level 1, Tor-Exit-Liste | Bedingungen der Anbieter | vor kommerzieller Nutzung prüfen |

Beiträge werden unter derselben Lizenz angenommen (Apache-2.0, Abschnitt 5).
