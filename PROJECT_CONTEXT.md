# PROJECT_CONTEXT – lz-legacy-tls
Stand 2026-12-16 · erzeugt aus Issues, PRs, Doku, git log, Memory (keine Chats) · Verifikationsstatus je Punkt: getestet / nur gebaut / unklar

## Zweck, Zielgruppe, Reife, Version
- Öffnet Geräte-Weboberflächen (Encoder, KVMs, Switches, Kameras, USV-Karten), die nur TLS 1.0/1.1 mit CBC-SHA1 sprechen und von Chrome mit `ERR_SSL_VERSION_OR_CIPHER_MISMATCH` abgelehnt werden. Chrome spricht HTTP mit 127.0.0.1, eine lokale Brücke spricht altes TLS zum Gerät (README).
- Teile: Chrome-Erweiterung (Manifest V3) in extension/, Brücke host/legacy_tls_bridge.py (nur Python-Stdlib, Native-Messaging-Host oder CLI), install.sh (macOS, Linux; Chrome, Chromium, Brave, Edge, Vivaldi) (README).
- Zielgruppe: eigener Betrieb bei Lars (AV-Technik); öffentlich nutzbar, MIT-Lizenz (Repo, Memory: lz-legacy-tls).
- Reife: klein, 6 Commits seit 2026-11-04, Erweiterung wird entpackt geladen (kein Store) (README, git log).
- Version: 0.2.0 in extension/manifest.json und host/legacy_tls_bridge.py (VERSION); kein Release, kein Tag (gh release, git tag).

## Entscheidungen (Datum, Quelle, wer: Nutzer/KI)
- 2026-11-04: Brücke statt Browser-Einstellung, weil Chrome kein Flag mehr für altes TLS bietet (README).
- 2026-11-04: Feste Erweiterungs-ID `ldjkmfibbeaepcpekmkjefgieohjlcef` per Key im Manifest; privater Schlüssel verworfen, install.sh braucht keine Argumente (Memory, README).
- 2026-11-04: Jedes Gerät bekommt einen eigenen `*.localhost`-Namen, damit Cookies getrennt bleiben; Geräte behalten ihren lokalen Port (README, Commit 00d2203).
- Sicherheit: nur 127.0.0.1; fremde Origins und Nicht-Loopback-Hosts (DNS-Rebinding) werden abgelehnt; Gerätezertifikate werden nicht geprüft (README).
- Die Brücke schreibt Host/Origin/Referer, Location, Set-Cookie (Domain, Secure, SameSite) um und entfernt HSTS; WebSocket wird durchgereicht (README).
- 2026-11-25: Beispiel-IPs auf Dokumentationsnetz umgestellt (PR #2; Regel: Anlagen-IPs nicht ins Repo, Memory-Regel).
- 2026-12-16: README um Screenshots (PR #3) und Troubleshooting (Issue #4, PR #5) ergänzt; erster Durchlauf der Issue-to-Release-Pipeline aus lzm-operations (Issue #4).
- Installation in das Chrome-Profil führt Lars selbst aus, nicht Claude (Memory).

## Abgelehnt oder verworfen (mit Grund)
- Privater Signaturschlüssel für die Erweiterung: verworfen, fester Key im Manifest genügt (Memory).
- Eigenes TLS in der Erweiterung: unmöglich, Erweiterungen öffnen keine rohen TLS-Sockets, daher Helfer nötig (README).
- Keine "not planned"-Issues.

## Bekannte Bugs und Grenzen
- Windows: Brücke läuft per CLI, Installer für den Erweiterungs-Helfer fehlt (README, Memory).
- SSLv3/RC4-Geräte gehen nicht, das lokale OpenSSL/LibreSSL kann es nicht (README Troubleshooting).
- Gerätezertifikate ungeprüft; Verkehr zum Gerät bleibt schwach verschlüsselt (README, ausdrücklich so gewollt).
- Nach Installation muss Chrome einmal komplett neu gestartet werden (README).
- Erweiterung nur als entpackte Entwickler-Erweiterung, Chrome 116+ (README).

## Verifikationsstand je Kernfunktion
| Funktion | Stand | Beleg |
| --- | --- | --- |
| Brücke gegen TLS-1.0-Server und Native-Messaging-Protokoll | getestet | tests/test_bridge.py (startet echten TLS-1.0-Server), README "Tests"; kein CI im Repo (.github fehlt), Lauf lokal |
| Live gegen echtes Gerät (Haivision KB) | getestet (einmalig) | Memory: lz-legacy-tls, haivision-kb-mini |
| Popup, Geräteliste, Aktivitätslog | getestet (Screenshots gegen lokalen Testserver) | PR #3, docs/*.webp |
| install.sh unter Linux, Brave/Edge/Vivaldi | unklar | README behauptet Unterstützung, kein Testbeleg |
| Windows-Betrieb | unklar | Installer fehlt |
| Automatisches Umleiten bekannter Geräte | unklar | README beschreibt, kein eigener Testbeleg gefunden |

## Abhängigkeiten zu anderen LZ-Repos
- Haivision-KB-Anlage als realer Testfall (Memory: haivision-kb-mini); sonst keine Codeabhängigkeit.
- larszu/lz-icons liefert die vier Erweiterungs-Icons (Produktschlüssel `lz-legacy-tls`); hier nur kopiert, nie gezeichnet.

## Offene Punkte (Issues)
- Keine offenen Issues oder PRs. #4 (Troubleshooting) 2026-12-16 geschlossen.
- Aus Doku: Windows-Installer, CI für tests/, Release/Tag für 0.2.0 fehlen.

## Widersprüche Doku/Code
- Memory: Repo "privat"; GitHub zeigt PUBLIC mit MIT-Lizenz. Memory veraltet.
- Sonst keine gefunden. Issue #4 nennt `--version`; die Brücke bietet es (host/legacy_tls_bridge.py), das README erwähnt es nicht (nur Popup-Diagnose).
