# sentinel-device – Geräte-Client für Caddy Sentinel

`sentinel-device` meldet ein Gerät (PC, Notebook, Server) regelmäßig bei einer
oder mehreren Sites, die Caddy Sentinel schützt. Sentinel gibt daraufhin die
IP-Adresse frei, **von der die Meldung bei Caddy ankommt** – für Sites, deren
Policy die Geräte-Freigabe nutzt („Gerät statt Login“, „Gerät und Login“ oder
„Gerät oder Login“).

Wichtig zum Verständnis:

- Maßgeblich ist die **Quell-IP der Meldung**, nicht eine vom Gerät angegebene
  Adresse. Hinter NAT wird also die öffentliche Adresse des Routers bzw. der
  Firewall freigegeben – und damit alle Geräte dahinter. Die mitgesendeten
  lokalen Adressen (`local_ips`) dienen nur der Anzeige im Panel.
- Der Client meldet sich je Server **getrennt über IPv4 und IPv6**, damit beide
  Adressen des Geräts freigegeben werden (Browser nutzen bevorzugt IPv6).
  Scheitert eine Familie (z. B. kein IPv6 im Netz), ist das kein Fehler,
  solange die andere funktioniert.
- Der Client nutzt **keinen HTTP-Proxy** (auch nicht aus `HTTPS_PROXY` oder den
  Windows-Einstellungen): Über einen Proxy käme die Meldung von der Adresse des
  Proxys, nicht von der des Geräts. Gehen die Browser über einen Proxy, gilt
  dessen Adresse – dann ist Geräte-Freigabe nicht das passende Mittel.
- Ändern sich die lokalen Adressen (WLAN-Wechsel, VPN, Docking-Station), meldet
  sich der Client sofort neu.

Eine einzige Binärdatei für alles: `sentinel-device` (Linux) bzw.
`sentinel-device.exe` (Windows). Sie läuft als Windows-Dienst oder als
systemd-Dienst.

## Registrierungswege

Im Panel gibt es zwei Wege, ein Gerät bekannt zu machen:

1. **Gerät im Panel anlegen** – das Panel erzeugt ein Geräte-Token
   (`sdv1_…`), das bei der Installation mit `--token` übergeben wird. Das Gerät
   ist sofort freigegeben (sofern im Panel aktiv).
2. **Gemeinsamer Registrierungsschlüssel** – das Panel erzeugt einen Schlüssel,
   der für viele Geräte gleich ist und mit `--key` übergeben wird. `install`
   erzeugt dann auf dem Gerät selbst ein zufälliges Token (32 Byte aus
   crypto/rand), speichert es in der Konfiguration und sendet bei jeder Meldung
   Token und Schlüssel. Das Panel legt das Gerät bei der ersten Meldung als
   **„wartet auf Freigabe“** an; nach der Freigabe durch einen Admin ist es
   aktiv. Der Schlüssel eignet sich gut für die Softwareverteilung: ein Paket
   für alle Geräte, die Freigabe erfolgt im Panel.

Bei erneuter Installation mit derselben URL bleibt das vorhandene Token
erhalten – das Gerät muss also nicht erneut freigegeben werden. Mehrere URLs
mit demselben Schlüssel (mehrere Caddy einer Sentinel-Installation) bekommen
dasselbe Token, das Gerät erscheint im Panel nur einmal.

## Installation unter Windows

Voraussetzung: Windows 10/11 oder Windows Server 2016 und neuer, 64 Bit
(`windows-amd64`) oder ARM (`windows-arm64`). Datei aus dem Release laden, z. B.
`sentinel-device-v1.4.0-windows-amd64.exe`, und in einer **Eingabeaufforderung
bzw. PowerShell „Als Administrator ausführen“** aufrufen:

```bat
sentinel-device-v1.4.0-windows-amd64.exe install --url https://intranet.firma.de --key REG-SCHLUESSEL-AUS-DEM-PANEL
```

oder mit einem im Panel angelegten Gerät:

```bat
sentinel-device-v1.4.0-windows-amd64.exe install --url https://intranet.firma.de --token sdv1_…
```

`install`

1. prüft die Administratorrechte (sonst Exit-Code 3),
2. kopiert sich nach `%ProgramFiles%\Caddy Sentinel Device\sentinel-device.exe`,
3. legt `%ProgramData%\Caddy Sentinel Device\` an, beschränkt das Verzeichnis
   auf SYSTEM und Administratoren (Besitzer Administratoren, Vererbung
   unterbrochen – entspricht
   `icacls <dir> /inheritance:r /grant:r *S-1-5-18:(OI)(CI)F *S-1-5-32-544:(OI)(CI)F`)
   und schreibt dort `config.json` (bei `--ca-file` zusätzlich `ca.pem`),
4. richtet den Dienst **CaddySentinelDevice** („Caddy Sentinel Device“) ein:
   Start automatisch (verzögert), Konto LocalSystem, Wiederherstellung „Dienst
   nach 10 s neu starten“ bei Absturz und bei Beendigung mit Fehler,
5. registriert die Ereignisquelle `CaddySentinelDevice` und startet den Dienst,
6. sendet zur Kontrolle eine erste Meldung und zeigt das Ergebnis (wie `once`;
   ein Fehler dabei bricht die Installation nicht ab).

Erneut ausführen aktualisiert alles (Binärdatei, Konfiguration, Dienst) und
startet den Dienst neu; läuft der Dienst aus der Zieldatei, wird er vorher
gestoppt.

### Softwareverteilung (z. B. Empirum)

`install` und `uninstall` laufen ohne Rückfragen und liefern klare Exit-Codes:

| Exit-Code | Bedeutung |
|---|---|
| 0 | Erfolg (bei `once`: mindestens ein Server meldet „active“) |
| 1 | Fehler (Meldung auf stderr; bei `once`: kein Server „active“) |
| 2 | Aufruf falsch (unbekannte Option, fehlender Wert, Token-Format, http ohne `--allow-http` …) |
| 3 | keine Administrator-/Root-Rechte |

Die Verteilung läuft üblicherweise als SYSTEM – das genügt. Beispiel für ein
Paket mit der EXE und (optional) dem Zertifikat der internen CA im
Paketverzeichnis, als `install.cmd`:

```bat
@echo off
"%~dp0sentinel-device-v1.4.0-windows-amd64.exe" install ^
  --url https://intranet.firma.de --key REG-SCHLUESSEL-AUS-DEM-PANEL ^
  --url https://owa.firma.de ^
  --ca-file "%~dp0firma-root-ca.pem" > "%TEMP%\sentinel-device-install.log" 2>&1
exit /b %ERRORLEVEL%
```

Als einzelne Befehlszeile (z. B. direkt im Paket hinterlegt):

```bat
"<Paketverzeichnis>\sentinel-device-v1.4.0-windows-amd64.exe" install --url https://intranet.firma.de --key REG-SCHLUESSEL-AUS-DEM-PANEL
```

Die CA-Datei wird bei der Installation nach `%ProgramData%\Caddy Sentinel
Device\ca.pem` kopiert, das Paketverzeichnis wird danach nicht mehr gebraucht.
Ist die interne CA ohnehin per GPO im Windows-Zertifikatspeicher verteilt, ist
`--ca-file` nicht nötig.

Deinstallation (`uninstall.cmd`):

```bat
"%ProgramFiles%\Caddy Sentinel Device\sentinel-device.exe" uninstall --purge
exit /b %ERRORLEVEL%
```

Die installierte EXE kann sich nicht selbst löschen, solange sie läuft; sie
startet dafür einen verborgenen `cmd.exe`, der sie zwei Sekunden nach
Programmende entfernt (Rückfallebene: Löschen beim nächsten Neustart).
`uninstall` kann auch mit der EXE aus dem Paket aufgerufen werden.

**Update** auf eine neue Version: neue EXE ohne Parameter mit `install`
aufrufen – die vorhandene Konfiguration wird übernommen, nur Binärdatei und
Dienst werden erneuert:

```bat
"%~dp0sentinel-device-v1.5.0-windows-amd64.exe" install
```

## Installation unter Linux

Voraussetzung: systemd (z. B. Debian 12/13, Ubuntu 22.04+, RHEL 9), amd64 oder
arm64.

```sh
wget https://github.com/b1tk1ll3r/caddy-sentinel/releases/download/v1.4.0/sentinel-device-v1.4.0-linux-amd64
chmod +x sentinel-device-v1.4.0-linux-amd64
sudo ./sentinel-device-v1.4.0-linux-amd64 install --url https://intranet.firma.de --key REG-SCHLUESSEL-AUS-DEM-PANEL
```

`install` kopiert die Datei nach `/usr/local/bin/sentinel-device`, schreibt
`/etc/sentinel-device/config.json` (Verzeichnis 0700, Datei 0600, root),
erzeugt `/etc/systemd/system/sentinel-device.service` und führt
`systemctl daemon-reload`, `enable` und `restart` aus.

Der Dienst läuft gehärtet als dynamischer, unprivilegierter Benutzer
(`DynamicUser=yes`, `ProtectSystem=strict`, keine Capabilities, nur
IPv4/IPv6/Netlink/Unix-Sockets, `SystemCallFilter=@system-service` …). Die
Konfiguration bekommt er per `LoadCredential=` von systemd – er selbst kann
`/etc/sentinel-device` nicht lesen. Der Status liegt in
`/var/lib/sentinel-device/status.json` (`StateDirectory=`).

Ohne systemd bricht `install` nach dem Kopieren von Binärdatei und
Konfiguration mit Exit-Code 1 und einem Hinweis ab; dann
`/usr/local/bin/sentinel-device run` als root mit dem vorhandenen Init-System
starten.

## Mehrere Server

Je `--url` gilt das folgende `--token` bzw. `--key`; fehlt es, gilt das zuletzt
angegebene:

```sh
# zwei Sentinel-Installationen mit eigenen Tokens
sentinel-device install --url https://a.firma.de --token sdv1_AAA… --url https://b.partner.de --token sdv1_BBB…

# mehrere Caddy derselben Installation – ein Schlüssel für alle
sentinel-device install --key REG-SCHLUESSEL --url https://intranet.firma.de --url https://owa.firma.de --url https://wiki.firma.de
```

Jeder Server (und jede Adressfamilie) läuft unabhängig: ein ausgefallener
Server bremst die anderen nicht.

## Kommandos

| Kommando | Zweck |
|---|---|
| `install --url URL (--token T \| --key K) [--url URL2 …] [--name NAME] [--ca-file DATEI] [--allow-http] [--log-level STUFE]` | installieren bzw. aktualisieren (Admin/root) |
| `install` (ohne `--url`) | vorhandene Konfiguration übernehmen, Binärdatei und Dienst aktualisieren; einzelne Optionen (`--name`, `--log-level` …) können dabei geändert werden |
| `uninstall [--purge]` | Dienst und Binärdatei entfernen; `--purge` auch Konfiguration und Status |
| `run` | im Vordergrund laufen (Strg+C beendet sauber); der Linux-Dienst nutzt das |
| `once` | je Server und Adressfamilie eine Meldung senden, Ergebnis als Tabelle |
| `status` | letzte Meldungen des Dienstes aus der Statusdatei anzeigen |
| `version`, `help` | Version bzw. Hilfe |

Optionen von `install`:

- `--url` – Basis-URL einer Site mit Sentinel (nur `https://`, ein
  abschließendes `/` ist egal). Gemeldet wird an `<url>/.sentinel/device`.
- `--token` – Geräte-Token aus dem Panel (`sdv1_` + 43 Zeichen).
- `--key` – Registrierungsschlüssel aus dem Panel.
- `--name` – Anzeigename im Panel (Standard: Rechnername).
- `--ca-file` – zusätzliche vertrauenswürdige CA (PEM), z. B. die interne CA;
  wird ins Konfigurationsverzeichnis kopiert. Der System-Zertifikatspeicher
  gilt immer zusätzlich.
- `--allow-http` – erlaubt `http://`-URLs (nur für Tests; Token wird dann
  unverschlüsselt übertragen, der Dienst warnt im Protokoll).
- `--log-level` – `debug`, `info` (Standard), `warn`, `error`.

Mit `--url` legt die Befehlszeile die Konfiguration vollständig fest (nicht
genannte Server, Name, CA werden entfernt); nur die Tokens bereits bekannter
URLs bleiben erhalten.

## Dateien

| | Linux | Windows |
|---|---|---|
| Programm | `/usr/local/bin/sentinel-device` | `%ProgramFiles%\Caddy Sentinel Device\sentinel-device.exe` |
| Konfiguration | `/etc/sentinel-device/config.json` (root, 0600) | `%ProgramData%\Caddy Sentinel Device\config.json` (nur SYSTEM/Administratoren) |
| CA (optional) | `/etc/sentinel-device/ca.pem` | `%ProgramData%\Caddy Sentinel Device\ca.pem` |
| Status | `/var/lib/sentinel-device/status.json` | `%ProgramData%\Caddy Sentinel Device\status.json` |
| Dienst | `/etc/systemd/system/sentinel-device.service` | Dienst `CaddySentinelDevice` |
| Protokoll | `journalctl -u sentinel-device` | Ereignisanzeige › Windows-Protokolle › Anwendung, Quelle `CaddySentinelDevice` |

`config.json`:

```json
{
  "servers": [
    {"url": "https://intranet.firma.de", "token": "sdv1_…", "enroll_key": "REG-SCHLUESSEL"},
    {"url": "https://b.partner.de", "token": "sdv1_…", "enroll_key": ""}
  ],
  "name": "PC-123",
  "ca_file": "/etc/sentinel-device/ca.pem",
  "allow_http": false,
  "log_level": "info"
}
```

Die Statusdatei enthält keine Tokens (Zeitpunkt, Status, freigegebene IP,
nächste Meldung, Fehler je Server und Familie).

## Protokoll und Zeitverhalten

`POST <url>/.sentinel/device`, JSON (höchstens 4 KiB):

```json
{"v":1,"token":"sdv1_…","enroll_key":"","name":"PC-123","hostname":"PC-123","os":"windows","arch":"amd64","version":"1.4.0","local_ips":["192.168.1.20","fe80::1"]}
```

User-Agent `sentinel-device/<version> (<os>; <arch>)`, TLS-Prüfung immer an,
keine Weiterleitungen, 15 s Zeitlimit je Anfrage, für jede Meldung eine neue
Verbindung.

| Antwort | nächste Meldung |
|---|---|
| 200 `active` | nach `interval` aus der Antwort (15 s … 3600 s; ist `interval` nicht kleiner als `valid`, nach `valid`/2) |
| 200 `pending` / `disabled` | nach `interval`, frühestens nach 60 s |
| 401 `unknown` (Token unbekannt, Schlüssel falsch) / 403 `off` (Funktion im Panel aus) | nach 5 min |
| 429 | nach `Retry-After`, sonst nach 60 s |
| Netzfehler, TLS-Fehler, 5xx | exponentiell 5 s, 10 s, 20 s … bis `interval`, ±10 % Zufall |
| andere 4xx (z. B. 404) | nach 5 min |

Zusätzlich prüft der Dienst alle 5 s die lokalen Adressen und meldet sich bei
einer Änderung sofort neu (höchstens alle 5 s; nicht während einer
429-Wartezeit und nicht bei `pending`/`disabled`/`unknown`/`off`).

## Fehlersuche

1. `sentinel-device status` (als Admin/root) zeigt die letzten Meldungen des
   Dienstes je Server und Familie. Sind die geplanten Meldungen überfällig,
   läuft der Dienst vermutlich nicht.
2. `sentinel-device once` sendet sofort je Server und Familie eine Meldung und
   zeigt Status, freigegebene IP und Meldung des Servers.
3. Protokoll: `journalctl -u sentinel-device -f` bzw. Ereignisanzeige (Quelle
   `CaddySentinelDevice`). Mehr Details mit `install --log-level debug`.

Typische Meldungen:

| Anzeige | Ursache / Abhilfe |
|---|---|
| `keine Verbindung über IPv6` | Gerät oder Server ohne IPv6 (oder kein AAAA-Eintrag). Unkritisch, solange IPv4 „aktiv“ ist. |
| `wartet auf Freigabe` | Gerät per Registrierungsschlüssel angelegt – im Panel freigeben. |
| `unbekannt (Token/Schlüssel)` | Token im Panel gelöscht/unbekannt oder Schlüssel falsch bzw. erneuert – neu installieren. |
| `im Panel ausgeschaltet` | Geräte-Freigabe ist in diesem Sentinel abgeschaltet. |
| `gesperrt` | Gerät im Panel gesperrt. |
| `zu viele Versuche` | Rate-Limit des Servers; der Client wartet `Retry-After` ab. |
| `certificate signed by unknown authority` | interne CA nicht vertraut – `--ca-file` angeben oder CA im System verteilen. |
| `Server leitet weiter …` | falsche Basis-URL (z. B. `http://` statt `https://`, anderer Hostname); Weiterleitungen werden bewusst nicht befolgt. |
| `HTTP 404 – Endpunkt fehlt` | Site ohne Sentinel oder Sentinel-Version ohne Geräte-Freigabe. |
| freigegebene IP ist nicht die erwartete | NAT, Proxy oder VPN: freigegeben wird immer die Adresse, die Caddy sieht. |

## Sicherheitshinweise

- **Das Token ist eine Zugangsberechtigung.** Wer es kennt, kann von seiner
  eigenen Adresse aus Meldungen senden und erhält dann dieselbe Freigabe wie
  das Gerät. Tokens nicht in Tickets, Wikis oder Paketbeschreibungen ablegen;
  in Softwareverteilungs-Paketen besser den Registrierungsschlüssel verwenden
  (das eigentliche Token entsteht dann auf dem Gerät).
- Der Registrierungsschlüssel erlaubt nur das Anlegen von Geräten, die auf
  Freigabe warten. Ist er in falsche Hände geraten, im Panel neu erzeugen;
  bereits freigegebene Geräte melden sich mit ihrem Token weiter.
- **Dateirechte:** Die Konfiguration ist nur für root bzw. SYSTEM und
  Administratoren lesbar – nicht lockern. Unter Linux liest der Dienst sie
  über systemd-Credentials, er selbst läuft ohne Rechte.
- **Gestohlenes oder verlorenes Gerät:** das Gerät bzw. Token im Panel
  **sperren oder löschen** – die Freigabe endet spätestens nach `valid`
  Sekunden ohne neue gültige Meldung.
- Eine Freigabe gilt für die Quell-IP: Hinter einem gemeinsamen NAT (Heimnetz,
  Hotel, Mobilfunk-CGNAT) sind damit auch andere Geräte freigegeben. Für
  sensible Sites deshalb „Gerät **und** Login“ wählen.
- `--allow-http` nur zum Testen verwenden.

## Bauen

```sh
cd client
go test ./...
CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -X github.com/b1tk1ll3r/caddy-sentinel/client/internal/device.Version=v1.4.0" \
  -o sentinel-device.exe .
```

`../scripts/build-release.sh` baut den Client für windows/amd64,
windows/arm64, linux/amd64 und linux/arm64 mit (`BUILD_CLIENT=only` baut nur
ihn); die Release-Dateien `sentinel-device-<version>-<os>-<arch>[.exe]` stehen
in `SHA256SUMS` und sind damit von der Release-Signatur erfasst.

Aufbau: `internal/device` (Protokoll, Zeitplan, Konfiguration, Statusdatei),
`internal/cli` (Kommandos, systemd- und Windows-Dienst), `main.go`.
