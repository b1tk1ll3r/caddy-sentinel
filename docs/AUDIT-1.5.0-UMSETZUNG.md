# Umsetzung des Audits von Caddy Sentinel v1.5.0

Stand: v1.5.1. Die Tabelle nennt für jeden Befund die Bewertung, was geändert wurde und welcher Test die neue Semantik festhält. „Grenze“ heißt: bewusst nicht (vollständig) umgesetzt, dokumentiert in Kapitel 13 des Handbuchs.

| Befund | Bewertung | Umsetzung | Test |
|---|---|---|---|
| H-01 Kaltstart ohne Zustand offen | zutreffend | Standard jetzt fail closed (503, ACME ausgenommen); `fail_open` für das alte Verhalten | `TestNoStateFailsClosed`, `TestFailClosedIsDefault` |
| H-02 kein maximales Zustandsalter | zutreffend | `max_state_age` global und pro Site; Alter überlebt Neustart (Cache-Zeit) | `TestMaxStateAge`, `TestCachedStateAge` |
| H-03 BuildState ignoriert DB-Fehler | zutreffend | Lesefehler bei Sperren, Widerrufen, befristeten Einträgen, Geräten → kein Publish, Retry, Warnung | `TestRebuildKeepsStateOnReadError` |
| H-04 explizite Policy fällt zurück | zutreffend | kein Fallback, 503 + Aktion `policy_missing`; Anzeige „Policy fehlt“ | `TestExplicitPolicyMissing` |
| H-05 WAF-Fehler im Block-Modus | zutreffend | unvollständig geprüfte Anfragen → 400 `waf_error`; Detect meldet | `TestWAFInspectionErrorBlocks` |
| H-06 Protector ignoriert Fehler | zutreffend | jeder Lesefehler → Liste scheitert (503 + Retry-After); „nie sperren“ ohne Limit | `TestFeedProtectorFailsClosed` |
| H-07 Remote-Telemetrie global | zutreffend | Belege je Tag mit Scope; Einzel-Instanz-Belege und begrenzte Sperren nur auf Listen dieser Instanz | `TestFeedScopedEvidence` |
| H-08 historische Bans/Peaks | zutreffend | Tabelle `threat_days`; nur Belege im Zeitraum; Sperren nur mit „Sperren aufnehmen“ | `TestFeedWindowSemantics` |
| H-09 DryRun exportiert | zutreffend | Probebetrieb schreibt keine Export-Belege, keine Challenges | `TestFeedIgnoresDryRun` |
| H-10 BanMany ohne Prüfung | zutreffend | zentrale `checkBanTarget` für Sperren, Kampagnen, „immer sperren“; Dauerprüfung; Recht „firewall“ (nicht Support) | `TestBanManyValidates`, `TestCampaignsAndActions` |
| H-11 IP-Gerätefreigabe ≠ Identität | zutreffend (Architektur) | Grenze: Hinweis in der Oberfläche und im Handbuch, Empfehlung „Gerät und Anmeldung“; mTLS/Geräteschlüssel für eine spätere Version | – |
| H-12 Gruppen je Netz vermischt | zutreffend | Mitglieder je Gerät mit eigenen Gruppen und Ablauf | `TestDeviceGroupsPerDevice` |
| H-13 Signatur optional | zutreffend | ohne Schlüssel kein Download (nur `--skip-signature`); Release-Action verlangt Schlüssel und Secret | Skripte, `release.yml` |
| M-01 Feed-Cache | zutreffend | kanonischer Schlüssel, Singleflight, 64-MiB-Grenze, ETag/304, begrenzte SQL-Abfrage | `TestFeedCacheGeneration` |
| M-02 Cache nicht invalidiert | zutreffend | Export-Generation bei jedem Rebuild und jeder listenrelevanten Änderung | `TestFeedCacheGeneration` |
| M-03 nur Agent-Verbindungsadresse | zutreffend | alle gemeldeten Adressen + Panel-Host, 30 Tage gespeichert (max. 64 je Instanz) | `TestFeedProtectsInstanceAddrs`, `TestInfraAddrsBounded` |
| M-04 nur Präfixanfang geprüft | zutreffend | Überlappung mit reservierten Bereichen; Netze > /16 bzw. /32 nie | `TestFeedReservedOverlap` |
| M-05 Scanner-Erkennung | zutreffend | Art (verified/heuristic/none/failed), Quarantäne bis zur Prüfung, gleiche Regel für Sperren, 4 parallele Worker | `TestFeedResearchAndUnchecked` |
| M-06 Windows/MikroTik nicht atomar | zutreffend | erst neu anlegen, dann alt entfernen; Gruppe je Liste; Fehler nicht verschluckt; Restlücke dokumentiert | `TestFirewallScriptsKeepOldOnError` |
| M-07 Kampagnen heuristisch | zutreffend | Aktion an Mitglieder-Hash gebunden (409), Hinweis „Heuristik“; Konfidenzwerte: Grenze | `TestCampaignsAndActions` |
| M-08 Teilausführung | zutreffend | eine Transaktion, Ergebnis mit ausgelassenen Einträgen und Grund | `TestBanManyValidates` |
| M-09 Deltas gehen verloren | zutreffend | fehlgeschlagene Deltas bleiben (max. 100 000) und werden genau einmal nachgetragen | `TestThreatFlushRetry` |
| M-10 Peak/Zeitfenster | zutreffend | Spitze zwischen Flushes erhalten; Tageswerte für Fenster | `TestFlushKeepsPeakBetweenFlushes`, `TestFeedWindowSemantics` |
| M-11 Krawl-Klassifikation | teilweise | Warnung bei defektem Regelsatz; Grenzen (erste Regel, kein Body, CVE ≠ Verwundbarkeit) dokumentiert | – |
| M-12 Backup kein DR | zutreffend | Backup bricht bei Lesefehlern ab; `-backup-db` für vollständige Online-Kopie; Handbuch trennt Export und DR | `TestBackupDB` |
| M-13 Restore ohne Validierung | zutreffend | ganze Datei vorab geprüft, nichts bei Fehler; `dry_run`; 207 bei Teilfehlern | `TestRestoreValidatesFirst` |
| M-14 Workspace-Symlinks | zutreffend | Auflösung der Links, Zweiphasen-Schreiben | `TestSymlinkEscape`, `TestWriteAllOrNothing` |
| M-15 JSON-Decoder | zutreffend | genau ein Wert, Größe auch bei Chunked | `TestReadJSONStrict` |
| M-16 keine Body-Fristen | zutreffend | 2 Minuten für Request-Bodys je Anfrage; Long-Polls unberührt | – |
| M-17 HIBP-Antworten | zutreffend | strenge Formatprüfung, Fehler statt „0 Treffer“; Hash-Datei-Prüfung | `TestRangeStrict`, `TestCheckFile` |
| M-18 HIBP-Mirror/Proxy | zutreffend | https (http nur intern), Redirect-Regel, `guardedProxy` | – |
| M-19 nicht reproduzierbar | zutreffend | `go.sum` aller Module, Builds aus go.mod, Go-Version aus go.mod, govulncheck fest, `go mod verify` in CI | CI |
| L-01 XML-Kommentar | zutreffend | Kommentartext normalisiert | `TestFirewalldCommentValid` |
| L-02 Monitor-Body | zutreffend | Lesefehler und Limit getrennt gemeldet | `TestMonitorTruncatedAnswer` |
| L-03 Backup-Version | zutreffend | Version 3, Bereich 1–3, verschlüsselt nur Version 1 | `TestRestoreValidatesFirst` |

Nicht Teil dieses Releases (Roadmap des Audits, Abschnitte 6 und 8): versionierte Export-Snapshots mit Diff und Freigabe, Abnehmer-Quittung, STIX/TAXII, kryptografische Geräteidentität, Panel-HA, verteilte Ratelimits, OpenAPI, SBOM. Sie stehen als Grenzen in Kapitel 13 des Handbuchs.
