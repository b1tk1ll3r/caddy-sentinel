# Änderungen

Format: je Version ein Abschnitt `## vX.Y.Z`; der Release-Workflow übernimmt ihn als Release-Notizen.

## v1.10.3

### Behoben / verbessert

- **Firewall-Listen zurücknehmen:** Der Dialog „Auf die Firewall-Listen“ verwies vage auf „Angreifer › Firewall …“, also auf jede Adresse einzeln. Neu:
  - **Auf der Kampagnen-Karte** steht, wie viele Adressen die Gruppe auf die Listen gesetzt hat, mit dem Knopf „Von Firewall-Listen nehmen (N)“. Er setzt nur diese Adressen zurück, von Hand markierte bleiben.
  - **Im Reiter „Angreifer“** setzt „Bei allen … angezeigten auf „automatisch““ bei gewähltem Filter „immer sperren“ oder „nie sperren“ alle angezeigten Adressen zurück.
  - Der Dialog erklärt beide Wege und verlinkt direkt die gefilterte Liste (`#/threats?tab=list&manual=block`).
- **API:** Kampagnen-Aktion `unfirewall`, `POST /api/threats/manual/clear` und in der Kampagnenliste das Feld `firewall`.

## v1.10.2

### Behoben

- **TLS & Verschlüsselung – HSTS „aus“, obwohl die Site HSTS sendet:** Die Übersicht prüfte nur die Sentinel-Policy. Jetzt zählt auch `Strict-Transport-Security` aus der `header`-Direktive der Site, auch in `handle`/`route`-Blöcken, also z. B. die HSTS-Einstellung des Site-Formulars. Die Spalte zeigt „an (Policy)“ oder „an (Site)“, `max-age=0` zählt als aus.
- **Reiter zeigten den falschen aktiven Reiter**, z. B. unter *Angreifer*: Die Reiterleiste markiert den angeklickten Reiter jetzt selbst, auf allen Seiten.

## v1.10.1

### Behoben

- **ACME-Server ohne `ca` scheiterte erst beim Übernehmen:** „certificate lifetime (1104h0m0s) should be less than intermediate certificate lifetime (168h0m0s)“. Ohne `ca` nutzt Caddy die Standard-CA `local`, deren Intermediate nur 7 Tage gilt.
  - Das Site-Formular wählt beim Einschalten von ACME-Server bzw. „Interne CA“ jetzt die eigene CA aus den globalen Optionen vor und zeigt bei jeder CA ihre Intermediate-Laufzeit.
  - Formular und Editor prüfen Zertifikatslaufzeiten gegen die Intermediate-Laufzeit der gewählten CA und erklären den Fehler, bevor Caddy ihn meldet. Im Editor kommen die CAs aus der Haupt-Caddyfile, auch wenn die Site in einer anderen Datei steht.
- **Neue ACME-Server-Site im Formular:** Sie schaltet TLS auf „Interne CA“ und die www-Weiterleitung ab. Für interne Namen gibt es kein öffentliches Zertifikat.
- Fehlende `pki_url` bei Sperrangaben meldet das Formular als Fehler.

## v1.10.0

CAs und PKI-Sites vollständig im Panel bearbeiten.

### Neu

- ***Interne CA* – CAs anlegen, bearbeiten, entfernen:** „Neue CA“ und „CA bearbeiten …“ bearbeiten `pki { ca <id> { … } }` mit allen Optionen von Caddy: Name, Root- und Intermediate-Name (CN), Intermediate-Laufzeit, Erneuerungsfenster, Wartungsintervall, Root und Intermediate aus Dateien. Dazu kommt der globale Schalter `skip_install_trust`.
  - Mit Vorschau, Prüfung durch Caddy und Konflikterkennung.
  - Der Dialog rechnet den Erneuerungszeitpunkt aus und warnt bei unpassenden Laufzeiten der ACME-Server.
  - Kommentare und unbekannte Zeilen im CA-Block bleiben erhalten.
  - „CA entfernen …“ ist gesperrt, solange Sites die CA verwenden, und nennt die Stellen. Gezählt werden nur Dateien, die Caddy tatsächlich lädt.
  - Eine CA, die Caddy nur mit Standardwerten nutzt, lässt sich in die Caddyfile übernehmen.
- **Site-Formular:**
  - TLS „Interne CA“ jetzt mit Auswahl der CA, Zertifikatslaufzeit, `sign_with_root` und Sperrangaben (`internal_extended`).
  - Neuer Abschnitt „ACME-Server“ mit allen Optionen: CA, Laufzeit, Challenges, DNS-Resolver, Wildcards, `allow`/`deny` für Domains und IP-Bereiche, `sign_with_root`, Sperrangaben (`acme_server_extended`) und der Directory-URL.
  - Neuer Abschnitt „Verteilpunkt (CRL/OCSP)“ für `sentinel_pki` mit den Gültigkeiten von Sperrlisten und OCSP-Antworten.
  - Bestehende Blöcke werden erkannt, eigene CRL/OCSP-Adressen bleiben unverändert.
- **Admin-API des Panels:** `GET /api/pki/cas`, `POST /api/pki/ca` (Aktionen `create`, `update`, `delete`, `globals`).

### Intern

- Ablauf aus Vorschau, Prüfung, Übernehmen und Konflikterkennung für alle PKI-Dialoge zusammengefasst.

## v1.9.5

### Behoben

- **OpenID Provider – HTTP 400 an `/.sentinel/oidc/userinfo`:** Anwendungen, die Userinfo per POST mit dem Token im `Authorization`-Header abfragen, bekamen 400 („Content-Type application/x-www-form-urlencoded erwartet“). Betroffen waren Anfragen ohne Formular-Body, etwa ohne Content-Type oder mit `application/json`. OpenID Connect Core 5.3.1 erlaubt diese Form ausdrücklich, Sentinel nimmt sie jetzt an. Token- und Revoke-Endpunkt verlangen weiterhin das Formularformat, wie es der Standard vorschreibt.

## v1.9.4

### Behoben

- **Caddyfile-Editor:** Die Syntaxprüfung im Editor kannte die Erweiterungen von Sentinel nicht und warnte bei „Unbekannte globale Option `sentinel_pki`“, „Unbekannte Direktive `acme_server_extended`“ bzw. `sentinel_pki`, außerdem fälschlich bei `allow_wildcard_names` in `acme_server`. Jetzt kennt der Editor alle Erweiterungen mit Beschreibung, Vervollständigung und Prüfung der Unteroptionen, Tippfehler wie `crll` werden mit Vorschlag gemeldet. Neu dokumentiert sind außerdem `internal_extended` als Issuer und die pki-Optionen `renewal_window_ratio`, `maintenance_interval`, `install_trust` und `storage`.
- **Verteilpunkte ohne `sentinel`:** Sites, die nur `sentinel_pki` enthalten, zählen nicht mehr als „Sites ohne sentinel-Direktive“ und bekommen in der Gliederung kein „!“. „Sentinel einfügen“ lässt sie aus, denn Clients müssen Sperrlisten frei abrufen können.

## v1.9.3

Intermediates mit Sperrangaben. Handbuch Kapitel 8.8.3.

### Neu

- **Globale Option `sentinel_pki { intermediate <ca> { … } }`:** Sentinel erzeugt und erneuert die Intermediates einer CA selbst, mit Verweis auf die Sperrliste der Root sowie auf Wunsch auf OCSP und AIA. Clients mit Kettenprüfung (Windows, .NET, `certutil -urlfetch`) melden dann nicht mehr „Sperrstatus unbekannt“.
  - Sentinel erneuert sofort, wenn das aktive Intermediate die Angaben nicht trägt. Danach erneuert es rechtzeitig vor Caddys eigener Wartung, so dass Caddy nie ein Intermediate ohne Sperrangaben erzeugt.
  - Das neue Intermediate gilt ohne Reload für `tls internal`, `acme_server` und `acme_server_extended`. Bestehende Zertifikate bleiben gültig, das alte Intermediate bewahrt Sentinel samt Sperrliste auf.
- **Sperrliste und OCSP der Root:** Sie führen gesperrte Intermediates. Die Root beantwortet OCSP-Anfragen nach dem aktiven und dem abgelösten Intermediate.
- **Panel, *Interne CA*:**
  - Neue Tabelle „Intermediate dieser CA“ zeigt Angaben, Adressen und den nächsten Erneuerungstermin (auch den, den Caddy hätte), dazu „Ändern“ (mit Vorschau) und „Jetzt erneuern“.
  - Im *Intermediate-Verlauf* stehen die Sperrinfo und „Sperren“ für abgelöste Intermediates.
  - Frühere Intermediates aus dem Archiv des Sperr-Moduls erscheinen im Verlauf.
- **Admin-API:** `POST /sentinel/pki/<ca>/intermediate/renew`. Der Status enthält jetzt den Abschnitt `intermediate`, Sperren des aktiven Intermediates oder der Root lehnt die API ab (409).

### Geändert

- Datumsangaben im Panel zeigen das Jahr, wenn es nicht das laufende ist. Im Intermediate-Verlauf sahen „gültig von“ und „gültig bis“ sonst gleich aus.

## v1.9.2

### Behoben

- **`acme_server` und `acme_server_extended` für dieselbe CA in einer Konfiguration:** Der erweiterte Handler öffnete die CA-Datenbank über eine eigene Verwaltung. Lief für dieselbe CA noch ein `acme_server` (z. B. auf einer zweiten Site), scheiterte er an der Dateisperre von bbolt. Jetzt teilen sich beide die Datenbank über Caddys eigene Verwaltung. Auch die Umstellung zurück zu `acme_server` klappt per Reload.
- **Panel nach Updates mit veraltetem JavaScript:** Statische Dateien wurden eine Stunde zwischengespeichert, ohne Prüfung auf eine neue Fassung. Nach einem Update liefen deshalb alte Seiten-Skripte, z. B. fehlte unter *Interne CA* der Abschnitt „Sperrinformationen“. Jetzt prüft der Browser jede Datei per ETag nach (bei unveränderter Datei nur eine 304-Antwort).

### Neu

- **Warnung „Mehrere ACME-Server in einer Site“**, wenn in einer Site `acme_server_extended` zusätzlich zu `acme_server` steht, statt ihn zu ersetzen.

### Handbuch

- 8.8.2: Das Beispiel enthält jetzt `ca`. Ein Hinweis erklärt, dass `acme_server_extended` den `acme_server`-Block ersetzt und nicht ergänzt.

## v1.9.1

### Behoben

- **Update mit `acme_server` brach in der Vorabprüfung ab:** „CA database … is already locked“. Die Prüfung mit dem neuen Caddy lief im Datenverzeichnis des laufenden Caddy, und dessen `acme_server`-Datenbank ist gesperrt. Jetzt nutzt sie eigene Verzeichnisse (wie schon die Prüfung im Panel) und lässt auch Zertifikate und den Sentinel-Cache des laufenden Caddy unberührt.
- **`install.sh --skip-validate`** wird beim Update an `update.sh` weitergereicht.

## v1.9.0

Sperrangaben auch für Zertifikate per ACME. Handbuch Kapitel 8.8.2.

### Neu

- **`acme_server_extended`** im Caddy-Build:
  - Er ist Caddys ACME-Server mit denselben Optionen und derselben Datenbank, ACME-Konten bleiben. Dazu kommen die Sperroptionen von `internal_extended`: `no_rev_avail`, `pki_url`, `crl`, `ocsp`, `ca_issuers` und eigene Adressen.
  - Die Erweiterungen setzt er in jedes ACME-Zertifikat passend zum gerade signierenden Intermediate.
  - Er vermerkt ausgestellte Zertifikate für den OCSP-Responder.
  - Sperren ACME-Clients selbst (`revoke-cert`), erscheint das sofort in Sperrliste, OCSP und Panel.
  - Die Datenbank öffnet er erst mit der ersten Anfrage. Der Wechsel von `acme_server` gelingt deshalb per Reload.
- **Panel:** Tabelle „ACME-Server dieser CA“ mit Sperrangaben und Adressen sowie „Ändern“ mit Vorschau. Aus `acme_server` wird dabei `acme_server_extended`, alle Optionen bleiben.
- **Eigene Adresse für OCSP:** Neben der Adresse für Sperrlisten kann OCSP einen eigenen Host-Namen haben, für Sites und ACME-Server (z. B. `http://cdp.firma.lan` und `http://ocsp.firma.lan`). Sentinel legt beide Verteilpunkt-Sites an.
- **Release-Signatur unter Windows einrichten:** `scripts/setup-release-signing.ps1` erzeugt den Schlüssel, hinterlegt das Secret und trägt den öffentlichen Schlüssel ein. Die Release-Action entfernt CR aus dem Secret. Mit `.gitattributes` bleiben Shell-Skripte auch beim Checkout unter Windows bei LF.
- **Eigene Adressen wieder bearbeitbar:** Adressen in der Form `…/crl/{ca}/{ski}.crl`, `…/ocsp/{ca}` und `…/ca/{ca}/{ski}.crt` stellt das Panel weiter um, statt sie nur dem Editor zu überlassen.

## v1.8.0

Sperrinformationen für die interne CA: RFC 9608, Sperrliste (CRL) und OCSP. Handbuch Kapitel 8.8.1.

### Neu im Caddy-Build (Modul `sentinel/pkirev`)

- **Issuer `internal_extended`:** Er stellt Zertifikate aus Caddys interner CA aus wie `tls internal` und fügt je nach Einstellung hinzu:
  - `no_rev_avail`: die Erweiterung noRevAvail nach RFC 9608 (OID 2.5.29.56, nicht kritisch, Wert NULL). Schließt CRL und OCSP aus, wie es die RFC verlangt.
  - `crl`, `ocsp`, `ca_issuers` mit `pki_url`: CRL-Verteilpunkt, OCSP-Adresse und Ausstellerzertifikat (AIA).
  - Eigene Adressen mit `crl_distribution_point`, `ocsp_server` und `issuing_certificate_url`, darin werden `{ca}` und `{ski}` ersetzt.
  - Jede Variante hat einen eigenen Speicherbereich: Nach einem Wechsel stellt Caddy sofort passende Zertifikate aus.
- **Rotation der Intermediates:** Jede Sperrliste gehört zu genau einem Aussteller (`/crl/<ca>/<ski>.crl`). Der Issuer bewahrt jedes Intermediate samt Schlüssel im Caddy-Speicher auf. So bleiben Sperrlisten und OCSP-Antworten für Zertifikate früherer Intermediates bis zu deren Ablauf möglich. Wechselt das Intermediate während einer Ausstellung, wiederholt der Issuer sie mit den richtigen Adressen.
- **Handler `sentinel_pki` (Verteilpunkt):**
  - Er liefert die Sperrlisten (DER, signiert mit `x509.CreateRevocationList`, CRL-Nummer wächst auch über Neustarts) und einen OCSP-Responder nach RFC 6960 (GET und POST, Status gültig/gesperrt/unbekannt) aus, dazu Root- und Ausstellerzertifikat.
  - Gültigkeit von CRL (Standard 4h) und OCSP-Antworten (Standard 1h) ist einstellbar.
  - Nach jeder Sperre wird sofort neu signiert.
- **Admin-API `/sentinel/pki/`:**
  - Zertifikate sperren, auch eine vorläufige Sperre (certificateHold), die sich wieder aufheben lässt.
  - Sie liefert den Stand der Sperrlisten und Abrufzahlen.
  - Die Sperrliste liegt neben der CA im Caddy-Speicher. Instanzen mit gemeinsamem Speicher teilen sie, Änderungen laufen unter der Speichersperre.
  - Beim Sperren entfernt das Modul gespeicherte OCSP-Staples des Namens, damit Caddy nach einem Neustart sofort ein neues Zertifikat holt.
- **Fernverwaltung:** Der Agent lässt Lesezugriffe auf `/sentinel/pki/` zu. Sperren verlangt Vollzugriff.

### Neu im Panel (*Interne CA*)

- Abschnitt **„Sperrinformationen“**:
  - Sites der CA mit ihren Sperrangaben, Verteilpunkte, Sperrlisten je Aussteller (Nummer, Gültigkeit, Einträge, Download) und gesperrte Zertifikate.
  - Hinweise auf fehlende oder per HTTPS erreichbare Verteilpunkte, als Warnung auch in der Übersicht.
- **Site umstellen** per Dialog:
  - Keine Angabe, RFC 9608, CRL, OCSP oder CRL + OCSP, optional mit AIA.
  - Die Verteilpunkt-Site legt das Panel auf Wunsch an.
  - Vorschau mit Unterschieden und Prüfung durch Caddy, danach wird die Caddyfile als Version gespeichert.
  - CA, Laufzeit, `sign_with_root` und andere tls-Einstellungen bleiben.
- **Zertifikat sperren** aus der Detailansicht, mit Grund und Notiz:
  - Der Dialog erklärt, ob und wann die Sperre bei Clients ankommt, z. B. dass RFC-9608-Zertifikate nicht wirksam gesperrt werden können.
  - Das Audit-Log vermerkt die Sperre.
- Liste „Ausgestellte Zertifikate“ mit Spalte „Sperrinfo“. Die Details zeigen CRL- und OCSP-Adressen sowie wer wann aus welchem Grund gesperrt hat.

### Build

- govulncheck in CI und Release auf v1.11.0 angehoben. v1.1.4 stürzte bei Go 1.27 bei der Analyse ab („unexpected expr: *ast.KeyValueExpr“) und brach den Release ab.
- Go 1.27.5 (`toolchain go1.27.5` in allen go.mod) behebt GO-2026-7037, -7038, -7039, -7049, -7051 und -7052 in `net/http`, `encoding/json` und `mime/multipart`.
- Abhängigkeiten mit bekannten, erreichbaren Schwachstellen angehoben:
  - `golang.org/x/net` v0.64.0 (GO-2026-7051, -7052)
  - OpenTelemetry v1.47.0 (GO-2026-6974, -6975)
  - `github.com/klauspost/compress` v1.20.2 (GO-2026-6865)
- `github.com/smallstep/certificates` (Caddys interne CA) auf denselben Stand wie Caddys Hauptzweig (v0.30.3-0.20261105213751-6d5a251fbe01). Damit entfällt `go-jose/v3`, für dessen Schwachstellen GO-2026-6810 bis -6813 es keine Korrektur gibt. Die CA nutzt jetzt `go-jose/v4` v4.1.9.

### Hinweise

- Caddy (und bei entfernten Instanzen den Agenten) mit dieser Version bauen. Ohne das Modul zeigt das Panel einen Hinweis und bietet keine Umstellung an.
- Ob ein Client Sperren prüft, entscheidet der Client. Browser prüfen bei privaten CAs oft gar nicht oder nur weich. Windows, Java, .NET und OpenSSL/curl mit Sperrprüfung werten CRL und OCSP aus.
- Mit OCSP ersetzt Caddy ein gesperrtes eigenes Zertifikat von selbst, in der Regel innerhalb einer Stunde. Ohne OCSP geschieht das erst bei der nächsten Erneuerung.

## v1.7.0

Anmeldung ohne Passwort per E-Mail (Magic Link). Handbuch Kapitel 7.16.

### Neu: Ohne Passwort per E-Mail anmelden

- Zugangskonten mit E-Mail-Adresse melden sich auf Wunsch mit einem **Link oder achtstelligen Code aus der E-Mail** an. Das gilt für den Site-Login und die Anmelde-Adresse des OIDC-Servers, auch mit Rückkehr zur Anwendung.
- **Schalter in der Administration:** *Site-Login & Konten › Self-Service › „Anmeldung per E-Mail“* (Standard: aus) mit Gültigkeit von 5 bis 60 Minuten (Standard 15). Je Policy im Reiter „Anmeldung“ abschaltbar („Per E-Mail anmelden“). Ausschalten macht offene Links sofort ungültig.
- **Der zweite Faktor bleibt:** Konten mit Authenticator-App oder Passkey, Policies mit 2FA-Pflicht und OIDC-Anwendungen mit „2FA verlangen“ fragen ihn nach der E-Mail weiterhin ab.
- **Schutz:**
  - Link und Code gelten nur einmal und nur auf der Site und Policy der Anforderung.
  - Ein geöffneter Link meldet erst nach dem Klick auf „Jetzt anmelden“ an, damit Mail-Scanner ihn nicht verbrauchen.
  - Der Code gilt nur im anfordernden Browserfenster und ist nach 5 Fehlversuchen ungültig.
  - Die Antwort verrät nie, ob ein Konto existiert. Anfragen und E-Mails sind begrenzt.
  - Das Panel speichert nur Hashes. Sperren, Löschen oder Abmelden eines Kontos verwirft offene Links.
- **Konten ohne Passwort:** „Zugangskonto anlegen“ bietet bei eingeschalteter Funktion „ohne Passwort – nur per E-Mail-Link“. Die Kontenliste kennzeichnet diese Konten. Auf „Mein Konto“ entfällt „Passwort ändern“. Self-Service-Änderungen bestätigt das Konto mit dem 2FA-Code oder einer frischen Anmeldung. Backups mit solchen Konten lassen sich wiederherstellen.
- Anmeldeprotokoll: „Anmeldelink angefordert“, Anmeldung mit Methode „E-Mail-Link“ bzw. „E-Mail-Code“. Ereignis, wenn die E-Mail nicht verschickt werden kann. Warnung, wenn die Funktion ohne SMTP eingeschaltet ist.

### Hinweise

- Panel und Agenten gemeinsam aktualisieren: Ältere Agenten zeigen die Option nicht an, ältere Panels kennen die Schritte nicht.
- Die Sicherheit dieser Anmeldung hängt am Postfach. Für Konten mit weitreichenden Rechten einen zweiten Faktor einrichten oder die Option an der Policy abschalten.

## v1.6.0

Post-Quanten-Verschlüsselung sichtbar und steuerbar. Handbuch Kapitel 8.9.

### Neu: TLS & Verschlüsselung

- Neue Seite *Schutz › TLS & Verschlüsselung*: je Site die TLS-Einstellung (ML-KEM + klassisch, nur Post-Quanten, nur klassisch, kein HTTPS), der tatsächlich ausgehandelte Schlüsselaustausch (Anteil quantensicher/klassisch/HTTP, TLS-Version), HSTS-Status der Policy und Hinweise zur Härtung; https-Backends mit ML-KEM-Status und Zertifikatsprüfung.
- **„Nur Post-Quanten“ per Klick:** setzt `protocols tls1.3` und `curves x25519mlkem768` im tls-Block der Site (bestehende tls-Einstellungen bleiben), mit Vorschau, Caddy-Prüfung, Liste der betroffenen Clients und Version im Editor-Verlauf; „Standard“ nimmt es zurück. Auch im Site-Assistenten wählbar.
- Agent: meldet TLS-Version und Schlüsselaustausch jeder Anfrage (exakte Zähler je Host, unabhängig von der Stichprobe; in den Anfrage-Details unter „Verschlüsselung“).
- Warnungen: Site mit `curves` ohne ML-KEM, Backend mit `tls_insecure_skip_verify`, Backend-Verbindung mit `tls_curves` ohne ML-KEM.

### Hinweise

- Caddy (ab v2.10, hier v2.11.9) bietet X25519MLKEM768 bereits standardmäßig an; ohne Änderung an der Caddyfile sind Verbindungen aktueller Browser schon quantensicher. Die Seite macht das prüfbar und warnt, wenn eine Konfiguration es abschaltet.
- Die TLS-Zahlen beginnen mit dem Update (Agenten älterer Versionen melden keine).

## v1.5.1

Sicherheits- und Korrektheitsrelease zum externen Audit von v1.5.0. Schwerpunkt: Firewall-Listen als sicherheitskritische Veröffentlichung, Agent-Verhalten bei fehlendem oder veraltetem Zustand, einheitliche Prüfung von Massensperren. Handbuch Kapitel 1.2, 6.5, 6.9, 6.10, 9.7, 10.7, 11.4, 12 und 13.

### Wichtig beim Update – geänderte Voreinstellungen

- **Agent ohne Zustand antwortet mit 503** (vorher: ungeprüft durchlassen). Betrifft nur den allerersten Start ohne Cache-Datei und ohne erreichbares Panel; ACME-Prüfungen kommen durch. Altes Verhalten: globale Option `fail_open`. `fail_closed` ist damit überflüssig und wird ignoriert.
- **`sentinel <policy-id>` fällt nicht mehr zurück.** Fehlt die genannte Policy auf einer Instanz (gelöscht oder einer anderen Instanz zugeordnet), antwortet die Site mit 503 statt mit der Host- oder Standard-Policy. Die Seite „Sites“ zeigt dann „Policy fehlt“ – vor dem Update prüfen.
- **Firewall-Listen werten nur Belege im Zeitraum aus, nichts aus dem IDS-Probebetrieb und Belege einer einzelnen entfernten Instanz nur, wenn die Liste sie nennt.** Läuft das Panel ohne eigenes Caddy, müssen die vertrauenswürdigen Instanzen in jeder Liste eingetragen werden, sonst bleibt sie leer. Bestehende Historien werden einmalig dem Tag ihrer letzten Sichtung zugeordnet. Neue Adressen warten (abschaltbar) auf die Scanner-Prüfung.
- **Windows-Firewall:** jede Liste hat eine eigene Regelgruppe „Caddy Sentinel <Listen-ID>“; der erste Lauf entfernt die Regeln der alten gemeinsamen Gruppe „Caddy Sentinel“. **MikroTik:** Import über die Zwischenliste `<name>-new`, ohne `on-error`.
- **Rollen:** „immer/nie sperren“ für Firewall-Listen und Kampagnen-Aktionen brauchen jetzt die Rolle Bearbeiter (neue Berechtigung „firewall“); Support setzt weiter einzelne Sperren.
- **Releases müssen signiert sein:** `install.sh` und `caddy-sentinel-update` laden ohne Signaturschlüssel nichts mehr (nur mit `--skip-signature`), die Release-Action bricht ohne Schlüssel ab. **Vor dem Veröffentlichen von v1.5.1 den Signaturschlüssel einrichten** (docs/INSTALL.md, „Signaturschlüssel für Releases einrichten“).
- Builds verwenden die in `go.mod`/`go.sum` festgelegten Versionen (jetzt für alle Module eingecheckt; Caddy v2.11.9, Coraza v3.8.1, CRS v4.25.0); „latest“ nur noch ausdrücklich (`UPGRADE=1 ./build.sh`, Release-Eingabe).

### Agent (Caddy-Modul)

- `max_state_age <dauer>` global und pro Site: Hat der Agent so lange nichts vom Panel gehört, antworten Sites mit 503 (Aktion `stale_state`). Das Alter überlebt Neustarts (Zeit der Cache-Datei).
- WAF im Block-Modus: Anfragen, die sich nicht vollständig prüfen lassen (Body-Lese- oder Spool-Fehler), werden abgelehnt (400, Aktion `waf_error`) statt durchgereicht.
- Gerätefreigabe: Gruppen und Ablauf gelten je Gerät; mehrere Geräte hinter einer Adresse leihen sich keine Gruppe und keine Gültigkeit mehr. Die Oberfläche weist bei „nur Gerät“/„Gerät oder Anmeldung“ darauf hin, dass die Adresse freigegeben wird, nicht das Gerät.
- Neue Blockseiten „Vorübergehend nicht verfügbar“ und „Anfrage nicht prüfbar“.

### Panel: Zustand für die Agenten

- Ein Zustand, dem Sperren, Widerrufe, befristete Einträge oder Geräte fehlen würden (Datenbank-Lesefehler), wird nicht veröffentlicht; die Agenten behalten den letzten vollständigen, das Panel versucht es alle 10 Sekunden erneut und warnt.

### Firewall-Listen

- Schutzlisten, die sich nicht lesen lassen, lassen die Liste scheitern (503 + `Retry-After`) – nie eine Liste ohne Schutzprüfung.
- Geschützt sind zusätzlich alle von den Agenten gemeldeten Schnittstellen-Adressen der Instanzen und die Adressen des Panel-Servers; Instanz-Adressen werden 30 Tage gespeichert und gelten auch direkt nach einem Panel-Neustart.
- „Nie sperren“ ohne Obergrenze; Netze, die einen privaten/reservierten Bereich berühren, und Netze größer als /16 bzw. /32 erscheinen nie.
- Auf eine Instanz begrenzte Sperren stehen nur auf Listen dieser Instanz.
- Historie je Tag: höchster Score (auch zwischen zwei Speicherungen abgeklungene Spitzen) und IDS-Sperren pro Adresse und Instanz-Bereich.
- Forschungsscanner: Art der Erkennung (bestätigt/vermutet/keiner/fehlgeschlagen), vier parallele Prüfungen, ungeprüfte zuerst, fehlgeschlagene nach einer Stunde erneut; gilt auch für aktive Sperren.
- Cache mit kanonischem Schlüssel, Export-Generation (jede Änderung an Sperren, Listen, Geräten, Einstellungen wirkt sofort), nur ein Aufbau je Liste gleichzeitig, Grenze 64 MiB, `ETag`/304.
- Vorschau zeigt, wie viele Kandidaten warum ausgelassen wurden.
- firewalld: Listenname im XML-Kommentar kann das Dokument nicht mehr ungültig machen.

### Kampagnen und Massensperren

- Kampagnen-Sperren, „Netz sperren“ und „Auf Firewall-Listen“ prüfen jede Adresse wie eine manuelle Sperre (eigene Adresse, „Nie sperren“, vertrauenswürdig, befristete Freigaben, DNS-Resolver, Instanzen/Panel, Netzgröße). Dauer 0 bis 365 Tage, auch bei manuellen Sperren (negative Werte abgelehnt).
- Alles in einer Transaktion; die Antwort nennt Ausgelassenes mit Grund.
- Aktionen gelten nur der angezeigten Gruppe (Mitglieder-Hash) – geänderte Gruppen müssen neu bestätigt werden (409). Hinweis in der Oberfläche, dass Kampagnen Heuristiken sind.

### Angreifer-Historie

- Schlägt das Schreiben fehl, gehen keine Zähler verloren: Die Änderungen werden beim nächsten Mal genau einmal nachgetragen.
- Der IDS-Probebetrieb verschickt keine Bot-Challenges mehr.
- Warnung, wenn die Angriffsregeln (Krawl) nicht geladen werden konnten.

### Sicherung

- Format-Version 3; Wiederherstellung prüft die Version (neuere werden abgelehnt) und **die ganze Datei vor dem ersten Schreibzugriff** mit denselben Regeln wie die Oberfläche. Ungültige Einträge → nichts übernommen, Liste der Gründe. `dry_run` prüft nur. Teilfehler beim Einspielen → HTTP 207 statt 200, alle Fehler gelistet.
- Lässt sich beim Erstellen ein Bereich nicht lesen, bricht die Sicherung ab statt unvollständig zu sein.
- Neu: `caddy-sentinel -backup-db <datei>` – konsistente Online-Kopie der ganzen Datenbank (VACUUM INTO, mit Integritätsprüfung) für die vollständige Wiederherstellung.

### Panel und API

- JSON-Anfragen: genau ein Wert, keine Daten danach, Größenprüfung auch bei Chunked-Bodys.
- Request-Bodys müssen innerhalb von zwei Minuten ankommen (Schutz gegen langsam sendende Clients, ohne Long-Polls und Live-Ansichten zu begrenzen).
- Passwortprüfung (Have I Been Pwned): Antworten werden streng geprüft – leere, abgeschnittene, übergroße oder falsch formatierte Antworten gelten als Fehler (mit „Fail closed“ wird das Passwort dann abgelehnt). Eigene Spiegel nur per https (http nur im eigenen Netz), keine Weiterleitung auf http, derselbe Schutz vor Metadaten-Zielen auch hinter einem Proxy. Lokale Hash-Dateien werden beim Speichern auf Format und Sortierung geprüft.
- Monitore: abgebrochene Antworten sind kein „OK“; ein Schlüsselwort hinter der Lesegrenze (1 MiB) wird als solches gemeldet.
- Caddyfile-Arbeitsbereich: symbolische Links können nicht aus dem Konfigurationsverzeichnis führen (Lesen und Schreiben); mehrere Dateien werden erst alle vorbereitet und dann umbenannt – ein Fehler lässt alle unverändert.

### Entwicklung

- `go.sum` für alle Module eingecheckt; CI prüft `go mod verify` und dass `go.mod`/`go.sum` aufgeräumt sind, Panel-Tests laufen mit `-race`, Go-Version aus `go.mod`, `govulncheck` in fester Version.
- Regressionstests für alle umgesetzten Befunde (`sentinel/failsafe_test.go`, `panel/internal/core/audit151_test.go`, u. a.).

## v1.5.0

### Neu: Angreifer-Historie, Firewall-Listen, Angriffsregeln, Kampagnen

Alles läuft im Panel und ohne neue Abhängigkeiten; nach außen gehen nur die DNS-Abfragen auf dem IP-Steckbrief und die optionale Online-Kennwortprüfung, beide abschaltbar. Handbuch Kapitel 6.8 bis 6.11 und 10.10.

- **Firewall-Listen** (*Schutz › Firewall-Listen*):
  - Sentinel stellt seine Angreifer als Sperrlisten bereit, die Firewalls selbst abholen. Jede Liste hat eigene Filter (Score, Zeitraum, Sperren, IPv4/IPv6 mit /64-Zusammenfassung, Höchstzahl, Instanzen, erlaubte Abrufer) und einen eigenen Token (in der URL, als Bearer-Token oder als Basic-Auth-Passwort).
  - Formate: txt, cidr, csv, json, CrowdSec, nftables (Tabelle oder nur Sets), ipset, firewalld, MikroTik, Windows-Firewall (PowerShell), Check Point IoC und nginx.
  - Anleitungen mit fertigen Befehlen für nftables, iptables/ipset, ufw, firewalld, CrowdSec, Palo Alto, FortiGate, Check Point, Cisco Secure Firewall, Sophos, Juniper SRX, OPNsense, pfSense/pfBlockerNG, MikroTik, Windows, nginx, HAProxy, pf und andere Sentinel-Installationen. Dazu eine Vorschau und die Anzeige des letzten Abrufs.
  - Nie auf einer Liste: öffentliche DNS-Resolver, „Nie sperren“, vertrauenswürdige Netze, Caddy-Instanzen, freigegebene Geräte, Adressen mit „nie sperren“. Private Bereiche und Forschungsscanner nur auf ausdrücklichen Wunsch.
- **Angreifer-Historie** (*Schutz › Angreifer*):
  - Jede auffällige Adresse bleibt mit höchstem Score, Angriffen, Pfaden, Land, AS und rDNS erhalten (Standard 90 Tage).
  - „Lage & Neu“ zeigt erstmals gesehene Angriffsarten, Länder, Netze und Scan-Skripte sowie eine Heatmap der Angriffe je Wochentag und Stunde.
  - In der Liste gibt es pro Adresse „immer sperren“ und „nie sperren“ für die Firewall-Listen.
- **Kampagnen:** Adressen mit demselben Angriff, denselben Pfaden, demselben User-Agent, Netz oder Netzbetreiber erscheinen als eine Gruppe. Mit einem Klick lässt sich die Gruppe in Caddy sperren, ihr Netz sperren oder alles auf die Firewall-Listen setzen.
- **Angriffsregeln:** rund 3.100 Regeln aus Krawl (MIT) benennen CVE-Exploits, Webshells, Injection, Traversal und die Suche nach `.env`, `.git` oder Zugangsdaten.
  - Fehlgeschlagene oder blockierte Versuche geben dem IDS Punkte (neue Signale „Exploit-Versuch“, Gewicht 40, und „Suche nach sensiblen Dateien“, Gewicht 15).
  - Vom Backend normal beantwortete Pfade werden nur benannt.
  - Konverter: `tools/krawlconv`.
- **Forschungsscanner** (Censys, Shodan, Shadowserver …) werden per Reverse-DNS mit Gegenprobe oder am Netzbetreiber erkannt und stehen nicht auf den Firewall-Listen, solange sie nur scannen.
- **IP-Steckbrief:**
  - Angreifer-Historie mit erkannten Angriffen (Beschreibung, CVE, MITRE ATT&CK).
  - DNS-Abfragen: Netzblock und AS (Team Cymru), Abuse-Kontakt (Abusix), DroneBL, Spamhaus ZEN. Ein eigener DNS-Server ist einstellbar.
  - „Melden …“ bereitet eine Missbrauchsmeldung als E-Mail vor.
- **Passwortregeln** (*Einstellungen › Passwortregeln*) für alle in Sentinel gesetzten Passwörter:
  - rund 260.000 häufige Passwörter eingebaut (SecLists, MIT, offline)
  - eigene Sperrwörter, kein Benutzername
  - optional Have I Been Pwned per k-Anonymität, über einen eigenen Spiegel oder gegen eine lokale Hash-Datei
- **Lücken in Diagrammen:** Übersicht und Schutzmaßnahmen markieren Zeiträume, in denen sich keine Caddy-Instanz gemeldet hat.
- **JSON-Logs:** `SENTINEL_LOG_FORMAT=json` bzw. `-log-format json` für Loki, Graylog, Elasticsearch.
- Die öffentlichen DNS-Resolver sperrt das IDS nie automatisch.

### Wichtig beim Update

- Die Historie beginnt mit dem Update. „Neu diese Woche“ zeigt in der ersten Woche alles als neu.
- Durch die Angriffsregeln sammeln Scanner schneller Punkte. Wer eigene Anwendungen mit Pfaden wie `/actuator/…` oder `/server-status` betreibt, die mit 4xx antworten, kann die Gewichte „Exploit-Versuch“ und „Suche nach sensiblen Dateien“ in der Policy senken. Der Testmodus des IDS zeigt vorab, wer gesperrt würde.
- Die Passwortregeln gelten sofort für neu gesetzte Passwörter: Häufige Passwörter werden abgelehnt. Bestehende Passwörter bleiben gültig.

## v1.4.0

### Neu: Geräte-Freigabe

Sites lassen sich jetzt auf bekannte Endgeräte beschränken, ohne feste IP-Adressen zu pflegen (Handbuch Kapitel 7.15).

- **Client `sentinel-device`** für Windows (amd64, arm64) und Linux (amd64, arm64) als eigene Release-Dateien
  (`sentinel-device-vX.Y.Z-<os>-<arch>[.exe]`). `install` richtet ihn als Windows-Dienst „Caddy Sentinel Device“
  bzw. als gehärteten systemd-Dienst ein. Es gibt keine Rückfragen und feste Exit-Codes, damit er sich per
  Softwareverteilung (z. B. Empirum) ausrollen lässt. Der Client meldet sich je Site getrennt über IPv4 und IPv6
  bei `https://<site>/.sentinel/device`, ohne Proxy, und meldet sich bei Adresswechseln sofort neu. Befehle:
  `status`, `once` und `uninstall`. Anleitung: `client/README.md`.
- **Freigegeben wird die Absenderadresse**, so wie Caddy sie sieht, für eine einstellbare Zeit nach der letzten
  Meldung (Vorgabe 5 Minuten). IPv6 wird als /64 freigegeben. Danach ist die Adresse von selbst wieder gesperrt.
  Die meldende Caddy-Instanz lässt sofort durch, alle anderen nach dem nächsten Zustand (meist 1–2 s).
  Agenten ohne Verbindung zum Panel verwerfen die Liste nach Ablauf der Gültigkeit.
- **Pro Policy** (Reiter „Zugriff“): „nur Gerät“ (ersetzt die Anmeldung), „Gerät und Anmeldung“ oder „Gerät oder
  Anmeldung“, optional nur für Geräte bestimmter Gruppen. Pfad-Regeln mit eigener Anmeldung verlangen sie
  weiterhin. Der Testmodus der IP-Regeln gilt auch hier. Request-Fluss, Testanfrage und „Übertragen“ kennen
  die neue Stufe.
- **Geräte verwalten** unter *Site-Login & Konten › Geräte*:
  - Geräte mit Token anlegen. Das Panel zeigt das Token einmal an, zusammen mit fertigen Installationsbefehlen.
  - Alternativ einen gemeinsamen Registrierungsschlüssel ausgeben. Neue Geräte warten dann auf Freigabe;
    Übersicht und Benachrichtigungen melden sie.
  - Geräte sperren, freigeben, umbenennen, Token erneuern und entfernen.
  - Die Liste zeigt Adressen, Client-Version und den Zeitpunkt der letzten Meldung. Teilen sich mehrere Geräte
    oder Clients eine Adresse (NAT), zeigt sie einen Hinweis.
  - Neue Adressen erscheinen im Anmeldeprotokoll.
- Schutz:
  - Tokens werden nur als Hash gespeichert.
  - Fehlversuche sind je Adresse (IPv6: /64) begrenzt, Selbstregistrierungen ebenso. Höchstens 200 Geräte
    können gleichzeitig warten.
  - Gesperrte Adressen können sich nicht melden.
  - Meldet sich ein Gerät gleichzeitig von vielen Adressen, entsteht ein Ereignis (das Token könnte kopiert
    worden sein).
- Sicherung und Wiederherstellung enthalten Geräte und Einstellungen.

### Wichtig beim Update

- Panel und Caddy-Modul gemeinsam aktualisieren: Ein älteres Modul kennt den Gerätemodus nicht und würde eine
  Policy im Gerätemodus ohne Geräteprüfung durchlassen. Die Geräte-Freigabe erst einschalten, wenn alle
  Caddy-Instanzen auf v1.4.0 sind. Solange eine verbundene Instanz ein älteres Modul hat, warnt die Übersicht
  kritisch.
- Spiegel des Release-Downloads müssen die neuen Dateien `sentinel-device-*` mit ausliefern (sie stehen auch in
  `SHA256SUMS`).

## v1.3.0

Sicherheitsrelease nach einem vollständigen Audit (Modul, Panel, Anmeldung, Oberfläche, Betrieb): 51 Funde,
davon 8 hoch, keiner kritisch – alle behoben oder entschärft. **Allen Installationen wird das Update empfohlen.**

### Wichtig beim Update

- **Eigener Benutzer für das Panel (systemd).** Das Panel läuft als `caddy-sentinel` (Zusatzgruppe `caddy`), die
  Datenbank liegt in `/var/lib/caddy-sentinel/data` (0700). Caddy kann sie nicht mehr lesen, auch nicht über eine
  Caddyfile mit `file_server`. Agent-Token, Prüf-Kopien und GeoIP bleiben am bisherigen Ort; die Caddyfile muss
  nicht geändert werden. `caddy-sentinel-update` stellt automatisch um (ein Update mit dem alten Skript braucht
  dafür zwei Aufrufe, der Installationsbefehl einen); `--rollback` stellt auch das alte Layout wieder her.
  Zertifikate und Interne CA liest das Panel jetzt über den lokalen Agenten (ohne private Schlüssel);
  „Vollständig prüfen“ öffnet keine Log- und Schlüsseldateien mehr und nennt sie unter „Nicht geprüft“.
- Sicherungen, die die Skripte anlegen (`Caddyfile.vor-sentinel-<Zeit>`, `vor-rollback-<Zeit>/`), liegen jetzt in
  `/var/backups/caddy-sentinel/` (nur root). Die systemd-Units liegen im Quellbaum unter `deploy/systemd/`.
- **Caddys Admin-API nur noch als Unix-Socket (systemd).** `/run/caddy/admin.sock` (0660, Gruppe `caddy`) über
  `CADDY_ADMIN` in der Caddy-Unit; `localhost:2019` ist zu. Das Update stellt um und startet Caddy neu; die
  Caddyfile bleibt unverändert. Eigene Skripte, die `localhost:2019` nutzen, brauchen
  `caddy reload --address unix//run/caddy/admin.sock` bzw. `curl --unix-socket /run/caddy/admin.sock`. Eine
  globale Option `admin` in der Caddyfile hat Vorrang (die Skripte warnen); das Panel lehnt Konfigurationen ab, die
  die Admin-API dorthin verlegen, wo es Caddy nicht mehr erreicht. Agent-Server ebenso, außer bei
  `admin http://…` im `sentinel`-Block.
- **Docker:** neue `compose.yml` und Images gemeinsam übernehmen – das Docker-Gateway gilt nicht mehr als
  vertrauenswürdiger Proxy, das Panel hängt Caddys Daten- und Log-Volume nicht mehr ein, Caddy bekommt das
  Konfigurationsvolume nur lesend, die Prüf-Kopien liegen im neuen Volume `sentinel-staging` (für Caddy nur lesend).
- **Signierte Releases:** `SHA256SUMS` wird per SSH signiert (`SHA256SUMS.sig`). Ist ein Schlüssel eingebaut,
  prüfen install.sh und `caddy-sentinel-update` die Signatur zwingend (Notausgang `--skip-signature`); Spiegel
  müssen `SHA256SUMS.sig` mit ausliefern. Einrichtung des Schlüssels: `docs/INSTALL.md`.
- `caddy-sentinel-update` geht über die `VERSION`-Datei nicht mehr auf eine ältere Version zurück; dafür ist
  `--version` nötig.
- Neu: `--verify-attestation` (bzw. `SENTINEL_VERIFY_ATTESTATION=1`) prüft bei Installation und Update die
  Herkunft des Release-Archivs mit `gh attestation verify`.
- **Gruppen als voller DN** (`CN=…,OU=…,DC=…`) in Policies, Pfadregeln, OIDC-Anwendungen und Panel-Rollen
  passen jetzt nur noch auf genau diese AD-Gruppe, nicht mehr auf jede gleichnamige Gruppe. Ein reiner Name
  (`IT-Admins`) passt wie bisher auf jede gleichnamige Gruppe. Site-Sitzungen von vor dem Update tragen nur
  Gruppennamen: Wer auf einer Seite mit DN-Einträgen „kein Zugriff“ sieht, meldet sich einmal neu an. Dasselbe
  gilt für Zugangstokens und OIDC-Anwendungen von AD-Konten: Die DNs kennt Sentinel erst nach der nächsten
  Anmeldung des Kontos.
- **OAuth-Anbieter mit eingestelltem Benutzernamen-Claim** weichen nicht mehr auf andere Claims aus. Fehlt der
  Claim oder ist die E-Mail-Adresse unbestätigt, wird die Anmeldung abgelehnt.
- **OIDC-Server:** `sub` ist jetzt eine feste, zufällige Kennung je Konto. Bestehende Konten behalten ihren
  Namen als `sub`; neu angelegte Konten bekommen eine neue Kennung, auch wenn ein früheres Konto gleich hieß.
- Passwörter dürfen höchstens 72 Byte lang sein (Grenze von bcrypt); längere wurden bisher unbrauchbar gespeichert.
- Ein neues Panel-Passwort und das Zurücksetzen der 2FA beenden auch die API-Tokens des Kontos.

### Sicherheit

- **Caddy-Modul:** `@inspectFile` ließ sich per Zeilenfortsetzung einschleusen (Programmausführung) und
  `setenv` änderte Caddys Umgebung – beides wird abgewiesen. Pfadregeln, Ratelimits und Honeypots prüfen
  kanonische Pfade (Groß/Klein, Pfad-Parameter wie `/;x/admin`); WAF-„block“- und Challenge-„always“-Regeln
  gelten als verschärfend. `NeverBan` gilt auch für lokale Ratelimit-Sperren. Challenge-Token und
  Pass-Cookie sind an Policy, Host und Schwierigkeit gebunden. Offene Weiterleitung über `{path}`,
  Cache-Control auf dem Login-Redirect, WAF-Umgehung per `Content-Type: application/grpc` und große
  PUT-Formulare auf Login-Seiten behoben. Warnung bei unverschlüsselter Verbindung zu einem entfernten Panel.
- **Panel und Agents:** Zeitraum-Abfragen und Telemetrie sind begrenzt (kein Speicherüberlauf durch Leser
  oder ein Agent-Token). Hintergrundaufgaben fangen Abstürze ab (präparierte ACME-Datenbank einer
  Fern-Instanz). Telemetrie eines Agents wird bereinigt: Sperrdauer höchstens `MaxBanSeconds`, nie dauerhaft;
  Zeitstempel im Aufbewahrungsfenster; Feldlängen, Aktionen, Agent-Liste und Host-Listen begrenzt;
  Steuerzeichen werden als `%XX` gespeichert.
- **Benachrichtigungen:** Pfade und Hosts aus Anfragen werden für Discord, Slack, Teams und Gotify maskiert,
  Discord löst keine Erwähnungen mehr auf. Drosselung je IP statt je Host; Alarme ab Schwere „Hoch“ haben eine
  eigene Warteschlange.
- **Leser:** Header-Matcher (`@api header X-Api-Key …`), Zugangsdaten in CEL-Ausdrücken und in Monitor-/Feed-URLs
  werden geschwärzt (Fluss-Ansicht, Caddyfile, Suche). Geteilte Ansichten erst ab Bearbeiter; „CRS-Regel
  ausnehmen“ per Link nur für eine einzelne Regel-ID. Die Übertragungs-Vorschau ist begrenzt.
- **Backup-Restore:** Zugangstokens nur für Konten, die der Restore anlegt; befristete Einträge mit denselben
  Prüfungen wie in der Oberfläche, globale Listen nur zusammen mit den Einstellungen; scrypt-Parameter
  begrenzt; nur ein Restore gleichzeitig.
- **Anmeldung:** Passkey-Einrichtung mit einem alten Ticket, nachdem der Inhaber einen zweiten Faktor
  eingerichtet hat, wird abgewiesen. Fehlversuche bei Codes werden vor der Prüfung gezählt (keine parallelen
  Versuche über das Limit). Das Kontolimit gilt für `DOMÄNE\name` und `name@…` gemeinsam, das Adresslimit für
  IPv6 je /64. Abmelden beendet auch die OIDC-Refresh-Tokens der Sitzung. Gesperrte und gelöschte
  Verzeichniskonten sowie abgeschaltete Anmeldequellen verlieren den Panel-Zugriff (auch API-Tokens).
  Namenskonflikte zwischen AD und anderen Quellen werden beim Panel-Login abgewiesen. Benutzte
  Aktionslinks bleiben nach einem Neustart benutzt. Die Ersteinrichtung liest nach Abschluss keine Anfragen mehr.
- **Sperren aus der Telemetrie entfernter Instanzen** gelten nur auf der meldenden Instanz, solange keine zweite
  Instanz (oder die lokale) dieselbe IP meldet; manuelle Sperren gelten wie bisher überall. Die Liste der Sperren
  zeigt den Geltungsbereich.
- **Fernverwaltung „read“:** Der Agent schwärzt Geheimnisse der laufenden Konfiguration, bevor sie den Server
  verlassen – ein übernommenes Panel erfährt keine DNS-Tokens oder Zugangsdaten. Der Agent spricht die Admin-API
  auch über einen Unix-Socket und folgt ohne eigene Angabe Caddys `CADDY_ADMIN`.
- **Abmelden** auf Site-Logins nur noch per Formular mit Token; ein bloßer Link (auch von fremden Seiten) zeigt
  eine Bestätigung.
- Die Zertifikatsüberwachung liest auch Zertifikate aus einem eigenen `storage` (Datenbank, S3 …), nie Schlüssel.
- **Feeds** hinter einem HTTP-Proxy: link-lokale Ziele (Metadaten-Dienste) bleiben gesperrt.
- **„Als curl kopieren“** kodiert Steuerzeichen, die beim Einfügen im Terminal Befehle auslösen konnten.
- **Skripte:** install.sh und update.sh schreiben als root nie mehr durch Symlinks in Verzeichnisse, die Caddy
  beschreiben kann (Rollback, Eintragen von `sentinel`, Agent-Token). Das Panel schreibt Caddyfiles und
  Prüf-Kopien ebenfalls nur über neu angelegte Dateien.
- **Lieferkette:** `govulncheck` in CI und vor jedem Release (Abbruch bei erreichbaren Schwachstellen); lokale und
  Docker-Builds verwenden standardmäßig die aktuellen Caddy-/Coraza-Versionen statt der in `go.mod`; der
  CodeMirror-Build ist auf Commit-Hashes festgelegt.
- Dashboard-Warnung, solange das Panel noch als `caddy` läuft oder sein Datenverzeichnis für andere lesbar ist.

### Behoben

- Mit Caddy ab 2.11 lehnte die Admin-API über einen Unix-Socket (Docker, neue systemd-Installation) alle
  Anfragen des Panels ab („client is not allowed to access from origin 'http://caddy-admin'“). Das Panel schickt
  über Sockets keinen Origin-Header mehr.

## v1.2.0

### Neu

- **Sentinel als OIDC-Server** (OpenID Provider) für Anwendungen, die OpenID Connect sprechen (Grafana, Nextcloud,
  Gitea/Forgejo, Proxmox, Portainer …). Anmeldung mit AD, Zugangskonten und den eingerichteten OAuth-Anbietern,
  mit zweitem Faktor (App oder Passkey), Sperren und Anmeldeprotokoll wie beim Site-Login.
  - Authorization-Code-Flow mit PKCE (S256), Discovery, JWKS, Userinfo, Token-Widerruf und Abmelden
    (RP-initiated Logout); Signatur RS256 oder ES256, Schlüsselrotation.
  - Pro Anwendung: exakte Redirect-URIs, erlaubte Gruppen/Benutzer und Anmeldemethoden, zweiter Faktor,
    Zustimmungsseite, Refresh-Tokens mit Rotation und Widerruf der ganzen Freigabe bei Wiederverwendung.
  - Die Endpunkte liegen auf einer eigenen Caddy-Site (Anmelde-Adresse); deren Policy bestimmt Anmeldemethoden,
    Netze und Ratelimits. Das Panel muss für Benutzer und Anwendungen nicht erreichbar sein.
  - Einrichtung unter *Site-Login & Konten › OIDC-Server*, Handbuch Kapitel 7.14.

### Verbessert

- Vertrauenswürdige Quellen erreichen Sentinels eigene Seiten (Anmeldung, Kontoseite, OIDC) statt des Backends.
- Wird ein OAuth-Anbieter abgeschaltet oder entfernt, enden die Site-Sitzungen seiner Konten sofort.

## v1.1.0

Produktionsreifer Stand mit umfassender Sicherheitsprüfung und überarbeiteten Diagrammen.

### Wichtig beim Update

- **Alle Site-Benutzer melden sich einmal neu an.** Sitzungen signiert jetzt das Panel (Ed25519); ältere
  Sitzungs-Cookies gelten nicht mehr. Auch Panel-Sitzungen werden nur noch als Hash gespeichert.
- **Mehrere Server: zuerst das Panel aktualisieren, dann die Agents.** Neue Agents erwarten vom Panel signierte
  Sitzungen.
- **Docker:** neue `compose.yml` übernehmen. Sie bringt ein festes Netz (`SENTINEL_NET`, Standard `172.31.77`),
  ein eigenes Volume für das Agent-Token und eines für `/var/log/caddy`. Danach beide Container neu starten.
- **Sicherungen** sind jetzt mit Passwort verschlüsselt; ältere unverschlüsselte Sicherungen lassen sich weiter
  einspielen.
- Unveränderte Werte der automatisch angelegten Standard-Policy werden einmalig angepasst (Honeypots,
  Ratelimit 1200/min). Eigene Änderungen bleiben.
- **GitHub, Google, gitlab.com, Microsoft „common“:** Benutzer- und Gruppennamen dieser Anbieter tragen jetzt die
  Anbieter-ID als Präfix (`github:meine-org`). Erlaubte Gruppen in Policies entsprechend anpassen. Ohne erlaubte
  E-Mail-Domains öffnen diese Anbieter nur noch Sites, die Gruppen/Benutzer festlegen oder den Anbieter ausdrücklich
  als Anmeldemethode auswählen. Bestehende Konten dieser Anbieter entstehen beim nächsten Login neu (2FA neu einrichten).
- Pfade mit `..;`-Segmenten, Backslash oder NUL beantwortet Sentinel mit 400.
- Leser und Support sehen Caddyfile und Konfiguration ohne Geheimnisse; eigene WAF-Einstellungen im WAF-Tester nur
  noch für Bearbeiter. Fernverwaltung „read“ kann keine Caddyfiles mehr adaptieren.

### Sicherheit

- Pfade werden vor allen Regeln normalisiert (`/a/../b`, `//b`) – Login und Pfad-Regeln lassen sich nicht mehr
  über solche Pfade umgehen.
- Eigene WAF-Regeln (auch „Nach dem CRS“) dürfen nur Regel-Direktiven enthalten; `@inspectFile` ist in Release-Builds
  nicht enthalten.
- Rollen: Leser können Caddyfiles nicht mehr über Caddy prüfen lassen; globale „vertrauenswürdige“ Einträge nur
  durch Administratoren.
- Site-Sitzungen signiert nur das Panel; jede Caddy-Instanz hat ein eigenes Geheimnis für Challenge-Cookies und
  OAuth-Starts; Benachrichtigungs-Links signiert ein Schlüssel, der das Panel nie verlässt.
- „Abmelden“ widerruft die Sitzung auf allen Instanzen; SSO-Cookies gelten höchstens so lange wie die Sitzungsdauer
  jeder einzelnen Site.
- Sentinel-Cookies und `sst_`-Zugriffstokens erreichen nie das Backend.
- Query-Strings im Protokoll werden geschwärzt (Tokens, Passwörter, OAuth-Codes, Signaturen; Reset-Links).
- „2FA zurücksetzen“ entfernt auch Wiederherstellungscodes und Passkeys; abgelaufene Konten können sich weder am
  Panel anmelden noch ihr Passwort zurücksetzen; kein lokales Passwort für OIDC-Konten.
- OIDC: E-Mail-Adressen zählen nur bestätigt (`email_verified`) als Identität bzw. für erlaubte Domains.
- Fail-closed: Lässt sich eine einschränkende Pfad-Regel oder eine blockierende WAF nicht übernehmen, antwortet die
  Policy mit 503 statt ungeschützt zu öffnen.
- Panel hinter einem Proxy: Client-IP nur aus `SENTINEL_TRUSTED_PROXIES`; Login-Sperre pro IP und pro Konto.
- Passwort-Reset-Mails nur für Hosts, die als Site in Caddy stehen (kein Host-Header-Missbrauch).
- „Als curl kopieren“ quotet alle Werte des Requests – ein präparierter Pfad wird beim Einfügen ins Terminal nicht
  mehr als Befehl ausgeführt.
- CSV-Export schützt vor Formel-Injection in Tabellenprogrammen.
- Strengere Content-Security-Policy (`base-uri`, `form-action`, `object-src`); zusätzliche systemd-Härtung des Panels.
- `update.sh` sichert und restauriert keine symbolischen Links (Schutz vor untergeschobenen Links in `/etc/caddy`)
  und schickt `GITHUB_TOKEN` nur an GitHub.
- Agent-Token für `install.sh` per `SENTINEL_AGENT_TOKEN` statt als sichtbares Argument.
- Docker: Container ohne Linux-Capabilities (Caddy nur `NET_BIND_SERVICE`), Panel mit `no-new-privileges`;
  das Panel vertraut `X-Forwarded-For` nur noch dem eigenen Caddy.
- Releases: GitHub-Actions auf Commit-SHAs festgelegt, signierter Herkunftsnachweis der Archive,
  Installationsskript aus dem Release statt aus dem Hauptzweig.
- Pfad-Regeln lassen sich nicht mehr über abweichende Auflösung im Backend umgehen: `..;` (Tomcat/Jetty), `\`
  (Windows) und NUL werden abgelehnt; einschränkende Regeln greifen auch bei anderer Groß-/Kleinschreibung und mit
  Pfad-Parametern; die ACME-Ausnahme gilt nur für echte Challenge-Token.
- Eine API-Schlüssel-Regel im Testmodus schaltet den Login nicht mehr ab.
- Identitäts-Header werden auf allen Sites und in jeder Schreibweise entfernt (`Remote_User` → FastCGI).
- Anmeldeseite folgt „nur aus freigegebenen Netzen“ und Sperren ihres Ziels; Login-CSRF über `Origin: null`
  abgewehrt; OAuth-Fehler nur als feste Texte; API-Schlüssel der Pfad-Regeln erreichen das Backend nicht;
  Referer ohne Query im Protokoll (mit Query-Bericht geschwärzt).
- WAF-Regeltext wird genau wie von Coraza zerlegt – eine Kommentarzeile mit `\` am Ende kann keine
  Engine-Direktive (z. B. `SecAuditLog`) mehr einschleusen.
- Zweiter Faktor: Konten mit Passkey oder Wiederherstellungscodes bekommen nirgends eine neue App-Einrichtung
  angeboten; Panel-2FA gilt auch bei OAuth-Anmeldung; Self-Service von OAuth-Konten nur nach frischer Anmeldung.
- Fehlversuche werden vor der Passwortprüfung gezählt (keine parallelen Rateversuche über das Limit), Login-Anfragen
  sind in Größe und Namenslänge begrenzt, unbekannte Benutzernamen kosten dieselbe Zeit.
- AD-Panelkonten verlieren Sitzungen und API-Tokens, wenn sie gesperrt oder aus den Panel-Gruppen entfernt werden
  (Prüfung alle 30 Minuten); API-Tokens externer Konten laufen nach höchstens 90 Tagen ab.
- Manuelle Sperren: höchstens /16 bzw. /32 für Nicht-Administratoren, nie die eigene Adresse oder „Nie sperren“.
- Wiederangelegte Zugangskonten erben keine alten Sitzungen; OAuth-Anmeldungen lassen sich nicht mehr durch
  massenhaft gestartete Flows abbrechen; Monitore und Feeds erreichen keine Cloud-Metadaten-Dienste.
- Die WAF hält große geprüfte Bodys nicht mehr vollständig im Speicher.

### Neu

- **Passkeys (WebAuthn)** als zweiter Faktor im Site-Login – Einrichtung beim ersten Login oder auf der Kontoseite.
- **Verschlüsselte Sicherung** (AES-256-GCM, Schlüssel per scrypt).
- **Konfliktschutz im Editor**: Übernehmen einer inzwischen geänderten Datei wird gemeldet statt überschrieben.
- **Antwortprüfung der WAF** (optional, nur melden; auch gzip/zstd) und wahlweise Ablehnung zu großer Bodys (413).
- **IPv6-Sperren** für das /64-Netz (einstellbar); „Nie sperren“ gilt auch für lokale Ratelimit-Sperren.
- **Plausibilitätswarnungen** für Einstellungen, die gespeichert sind, aber nicht wirken können.
- **Handbuch** (`docs/HANDBUCH.md`) für alle Funktionen.
- Lizenzdateien (Apache-2.0), `THIRD_PARTY_LICENSES.txt` im Release, im Docker-Image und im Panel.

### Verbessert

- Bedrohungserkennung: 404, 400, 401/403 bei GET und WAF-Treffer im Erkennungsmodus zählen je Pfad einmal in
  10 Minuten, Ratelimit-Treffer einmal pro Minute – Seiten, die dieselbe Adresse abfragen, sperren ihre Besucher
  nicht mehr.
- Standard-Policy: keine Honeypots auf Pfaden echter Anwendungen (`/wp-login.php`, `/phpmyadmin`); allgemeines
  Ratelimit 1200 Anfragen/Minute.
- Aufbewahrung der Einzel-Requests 7 Tage (vorher 3), Stunden-Aggregate mindestens 8 Tage.
- Diagramme: eine Farbe pro Bedeutung auf allen Seiten (für Farbfehlsichtigkeit geprüft, hell und dunkel),
  runde Achsenwerte, Balken mit Abstand, gebündelte Änderungs-Markierungen, Hinweis bei leerem Zeitraum.
- Übersicht: gleiche Warnungen zusammengefasst und eingeklappt, Eingriffe nach blockierend/nicht blockierend
  unterschieden, keine leeren Flächen neben Diagrammen; Sperr-Meldungen bei Angriffswellen gebündelt.
- Rollback stellt auch Caddyfile und `/etc/default/caddy-sentinel` wieder her (`--keep-config` verhindert das).
- Telemetrie: Stapel mit ID, keine Doppelzählung bei Wiederholung, begrenzte Stapelgröße.
- Installation legt `/var/log/caddy` an und verbindet Caddy automatisch mit dem Panel.

### Behoben

- 502 bei Logins hinter `reverse_proxy` (Request-Body wurde von der WAF verbraucht).
- Prüflimit der WAF unter 128 KiB ließ sich nicht speichern.
- Panel-Shutdown dauerte bis zu 15 Sekunden.
- Zahlreiche Anzeige- und Rechtefehler in der Oberfläche (Knöpfe ohne Berechtigung, falsche Links, Texte).
