# TATARUS AEGIS SENTINEL 1.4.0 — Fused Immunity

## Vollständige System- und Schutzdokumentation

**Entwickler:** Ralf Krümmel  
**Organisation:** KR Research Labs  
**Version:** `1.4.0 – Fused Immunity`  
**Zielplattform:** Windows 11 x64  
**Betriebsart:** 100 % lokal auf dem eigenen Rechner — **kein Cloud-Zwang, keine externe KI erforderlich**

---

## 1. Warum dieses Programm entwickelt wurde

Der Auslöser für **TATARUS AEGIS Sentinel** war ein realer Sicherheitsvorfall im Umfeld von Ralf Krümmel: Einem Bekannten wurde ein Fall von **Screenshot-Injektion (Spionagesoftware)** gemeldet.

Bei dieser Art von Angriff installiert sich ein Schädling oft nicht als auffällige einzelne Datei, die ein klassischer signaturbasierter Virenscanner sofort erkennt. Stattdessen schleust er seinen Code in einen bereits laufenden, scheinbar harmlosen Windows-Prozess ein, macht dort unbemerkt Bildschirmaufnahmen und sendet diese Daten nach außen.

Genau hier liegt die Grenze herkömmlicher Schutzprogramme: Sie suchen vor allem nach **bereits bekannten Dateimustern**. Ein unbekannter oder abgewandelter Angriff bleibt dadurch leicht unentdeckt.

**TATARUS AEGIS Sentinel** verfolgt deshalb einen anderen Ansatz: Es ist **kein einfacher Virenscanner**, sondern ein **adaptives digitales Immunsystem** kombiniert mit einem **fälschungssicheren forensischen Beobachter**. Es bewertet Programme nicht nur nach ihrem Namen, sondern nach ihrem **tatsächlichen Verhalten, ihrer zeitlichen Ereignisfolge und ihrem Systemkontext**.

---

## 2. Wie das Programm funktioniert — der Ablauf im Überblick

Sentinel läuft als nativer Windows-Hintergrunddienst (`TatarusAegisSentinel`, automatisch beim Systemstart unter `LocalSystem`) und benötigt im Alltag nur rund **15–20 MB Arbeitsspeicher**.

```mermaid
flowchart LR
    A["Windows-Sensoren\n(Polling + ETW + Sysmon)"] --> B["Sensor Fusion Engine\n& Event Bus"]
    B --> C["AI-Shield Core &\nNERVUS / TATARUS"]
    C --> D["Deterministic\nPolicy Gate"]
    D --> E["Enforcement Engine\n(Firewall / Suspend / Quarantäne)"]
    D --> F["Evidence Vault\n(SHA-256 + HMAC-Kette)"]
    F --> G["Live-Dashboard &\nSystem-Tray-Warnungen"]
```

### Schritt 1: Drei Sinnesorgane erfassen, was auf dem Computer passiert
Damit ein Immunsystem reagieren kann, muss es verdächtige Vorgänge überhaupt erst wahrnehmen. Sentinel verbindet dafür drei echte Windows-Datenquellen (**Sensor Fusion**):

1. **System-Snapshots (User-Mode-Polling):** Erfasst laufende Prozesse (inkl. SHA-256-Prüfsumme und digitaler Signaturprüfung), aktive TCP/UDP-Netzwerkverbindungen (IPv4 & IPv6), angeschlossene USB-/HID-Geräte, Autostart-Einträge (`Run`/`RunOnce`) und Speicherbereiche (`VirtualQueryEx`).
2. **Echtzeit-ETW (`Microsoft-Windows-Kernel-Process`):** Meldet Prozessereignisse direkt vom Windows-Ereignisstrom.
3. **NERVUS Sysmon Sensory Bridge (`EvtSubscribe`):** Liest sicherheitskritische Systemereignisse in Echtzeit über die offizielle Windows Event Log API (`wevtapi.lib`) aus:
   - **EID 1** — Prozessstart (`ProcessCreate`)
   - **EID 3** — Netzwerkverbindung (`NetworkConnect`)
   - **EID 5** — Prozessende (`ProcessTerminate`)
   - **EID 7** — Geladene Programmmodule / DLLs (`ImageLoad`)
   - **EID 8** — Prozessübergreifende Thread-Erstellung (`CreateRemoteThread`)
   - **EID 10** — Zugriff auf fremde Prozesse (`ProcessAccess` inkl. `GrantedAccess`-Zugriffsrechten)
   - **EID 25** — Manipulation von Prozessabbildern (`ProcessTampering`)

Alle Ereignisse werden mit einer eindeutigen **Prozessidentität (`PID` + exakter Windows-Erstellungszeit `FILETIME`)** verknüpft, damit Verwechslungen durch wiederverwendete Prozessnummern ausgeschlossen sind.

### Schritt 2: Kontextbewusste Vorbewertung (weniger Fehlalarme)
Auf einem normalen Windows-Rechner finden ständig harmlose Zugriffe statt — zum Beispiel prüft der Microsoft Defender (`MsMpEng.exe`) neu gestartete Programme, und jedes Programm lädt beim Start System-DLLs aus `C:\Windows\System32\`.

Der **`NervusSysmonAdapter`** trennt deshalb Alltagsrauschen sauber von echten Warnsignalen:
- **Niedrige Gewichtung (Routine):** Normale Prozessstarts/Enden, System-DLLs (`System32`, `SysWOW64`, `WinSxS`), rein lesende Prozesszugriffe und Zugriffe bekannter OS-/Sicherheitsdienste.
- **Erhöhte Gewichtung (verdächtig):** DLL-Ladevorgänge aus schreibbaren Benutzerpfaden (`Temp`, `Downloads`, `AppData`, `Public`, `ProgramData`), fremde Zugriffe mit Schreib- oder Thread-Erstellungsrechten (`PROCESS_VM_WRITE`, `PROCESS_VM_OPERATION`, `PROCESS_CREATE_THREAD`).
- **Hohe Gewichtung (kritisch):** Prozessübergreifendes `CreateRemoteThread` (**EID 8**) und Prozessmanipulation (**EID 25**).

### Schritt 3: Bewertung durch das digitale Immunsystem
Die zusammengeführten Ereignisse werden über den priorisierten **Event Bus** (verlustfrei, duplikatfrei) an den kombinierten Analysekern übergeben:
- **AI-Shield Core:** Führt einen Kausalgraphen (`Causal Nodes` / `Causal Edges`), prüft Sicherheitsregeln und pflegt eine kryptografische Audit-Kette.
- **TATARUS & NERVUS:** Bewertet zeitliche Ereignisfolgen pro Prozess getrennt (**prozessisolierte Bedrohungslast**), sodass ein auffälliger Prozess keinen unbeteiligten Nachbarprozess fälschlich belastet.
- **TACMR (Kontextgedächtnis):** Speichert validierte Erfahrungen manipulationssicher ab und widerruft Vertrauen sofort, wenn ein Kontext nicht mehr bestätigt ist.
- **Mycelia Feld-Anomalie:** Berechnet ein räumlich-zeitliches Anomaliefeld (deterministischer CPU-Modus im Echtzeitbetrieb, ~17× schneller als GPU bei 64×64; OpenCL für AMD-GPUs unterstützt).

Jeder Prozess durchläuft dabei klar definierte Immunzustände:
`S0_HOMEOSTASIS` (normal) → `S1_ORIENTATION` (leichte Abweichung) → `S2_SUSPICION` (Verdacht) → `S3_DEFENSE` (Abwehrbereitschaft) → `S4_CONTAINMENT` (Eindämmung) → `S5_RECOVERY` (Wiederherstellung).

### Schritt 4: Deterministisches Sicherheits-Gate (keine blindwütige KI)
Eine KI allein darf auf diesem Rechner **niemals eigenmächtig** einen Prozess beenden, Dateien löschen oder kritische Windows-Dienste (`lsass.exe`, `csrss.exe`, usw.) blockieren.

Das **Deterministic Policy Gate** prüft jede Entscheidung nach strengen Regeln:
- **`Observe`-Modus:** Alles wird bewertet, protokolliert und im Dashboard angezeigt — es erfolgen keine Eingriffe ins System.
- **`Protect`-Modus:** Bei **eindeutig bestätigten Regelverstößen** (z. B. Netzwerkverbindung zu einem laut `network_policy.json` gesperrten Ziel) setzt die **Enforcement Engine** die Schutzmaßnahme real auf Betriebssystemebene um.

---

## 3. Wonach Sentinel konkret sucht

| Bedrohungs- bzw. Verhaltensklasse | Wie Sentinel sie erkennt |
|---|---|
| **Code-Injektion / Remote Threads** | `Sysmon EID 8` (`CreateRemoteThread`) + `EID 10` mit `PROCESS_CREATE_THREAD` / `VM_WRITE` |
| **Verdächtiges DLL-Nachladen (Side-Loading / Hijacking)** | `Sysmon EID 7` aus schreibbaren Pfaden (`Temp`, `Downloads`, `AppData`, `Public`, `ProgramData`) |
| **Speicheranomalien (z. B. ungeklärter RWX-Speicher)** | `VirtualQueryEx`-Speicherscanner (`MemoryIntegrity`) |
| **Prozessmanipulation / Hollowing** | `Sysmon EID 25` (`ProcessTampering`) |
| **Unerlaubte Datenübertragung / Exfiltration** | Aktive TCP/UDP-Überwachung (IPv4/IPv6) + `Sysmon EID 3` + Richtlinienabgleich (`network_policy.json`) |
| **Kurzlebige Hilfs- & Spionageprozesse** | Kombination aus `ETW` (`Kernel-Process`) und `Sysmon EID 1/5` |
| **Autostart-/Persistenz-Änderungen** | Überwachung von `HKCU`/`HKLM` `Run` & `RunOnce` |
| **Ungewöhnliche Geräte / Fernwartung** | `SetupAPI`-Geräteüberwachung (USB/HID/Storage/Netzwerk) & Sitzungsstatus |

---

## 4. Was bei einem festgestellten Problem passiert

1. **Sofortige Einstufung & Protokollierung:** Das Ereignis wird mit Prozessname, `PID`, exakter Erstellungszeit (`FILETIME`), Risikowert, Immunzustand und Sensorquelle erfasst.
2. **Echte Schutzmaßnahme (im `Protect`-Modus bei bestätigtem Regelverstoß):**
   - **Netzwerkblockierung (`BLOCK_NETWORK`):** Legt eine anwendungsspezifische Windows-Firewall-Regel (`TAS130_*`) an, sodass **weitere Verbindungen des betroffenen Programms zum gesperrten Ziel vom Windows-Netzwerkstack abgewiesen werden** (`WSAEACCES`), ohne den Rest des Internets abzuschalten.
   - **Prozesseindämmung (`CONTAIN_PROCESS`):** Öffnet den Zielprozess handle-gebunden, prüft erneut `PID + FILETIME` gegen Verwechslungen und pausiert ihn (`NtSuspendProcess`). Kritische Systemprozesse sind strikt geschützt.
   - **Transaktionale Quarantäne (`QUARANTINE`):** Sichert Dateien mit einem **HMAC-authentisierten Write-Ahead-Log (WAL)** und prüft beim Zurücksetzen den SHA-256-Hash.
3. **Manipulationssichere Beweissicherung (`Evidence Vault`):**
   - Jedes Ereignis wird fortlaufend nummeriert in `C:\ProgramData\TATARUS AEGIS Sentinel\runtime\evidence_v2\vault_v2.jsonl` angehängt und über **SHA-256 + HMAC** verkettet.
   - Der kryptografische Schlüssel liegt **niemals im Klartext**, sondern wird über **Windows CNG & DPAPI** geschützt und versioniert (`kgen`).
   - Ein beschädigter oder nachträglich veränderter Vault wird beim Start erkannt, **unverändert erhalten** und löst einen sichtbaren Integritätsalarm aus.
4. **Sichtbarer Hinweis an dich (`sentinel_gui.exe` im System-Tray):**
   - Das Schild-Symbol unten rechts zeigt im Hover-Tooltip Modus & Immunstatus.
   - **Bestätigte Regelverstöße / Blockierungen** sowie **Integritätsfehler** erzeugen sofort ein Windows-Fehler-Popup (`NIIF_ERROR`).
   - **Hohe KI-Risiken** (`risk >= 0.55` oder `S3_DEFENSE`/`S4_CONTAINMENT`) erzeugen ein Warn-Popup (`NIIF_WARNING`, maximal 1× pro Prozessname alle 60 Sekunden — kein Spam durch harmlose Alltagsprogramme).
   - Ein Klick auf die Meldung öffnet direkt das **Live-Dashboard**.

---

## 5. Nachgewiesene Messergebnisse (reale Tests, keine Attrappen)

Alle Ergebnisse stammen aus realen Windows-11-x64- und Windows↔Ubuntu-WSL2-Testläufen mit dem unabhängigen Prüfstand **SENTINEL-ATLAS v1.5.0**:

- **Kontrollierte 4-Gruppen-Ablation (156 reale Läufe, Seed `202612241340`):**
  - Ohne Sysmon (`Polling only`): `0 / 3` `CreateRemoteThread`-Erkennungen, `0 / 3` Erfassung des 225-ms-Kurzlebensprozesses (`ATLAS-04`).
  - Mit vollständiger Sensorfusion (**`ETW + Sysmon + kontextbewusster Adapter`**): **`3 / 3` (100 %)** Erkennung von `CreateRemoteThread` (`ATLAS-06`, 146–365 ms), **`3 / 3` (100 %)** Erfassung von `ATLAS-04` und **`0 / 3` (0 %)** Fehlalarme beim legitimen Kontrollprozess `CTRL-01`.
- **`Protect`-Modus-Test mit 3 Kontrollprozessen (`CTRL-01`, `CTRL-02`, `CTRL-03`):**
  - **`0 / 3` Fehlalarme** auch bei „lauten“ legitimen Testprozessen (DLL-Load + RDP-/USB-Enumeration + Self-APC).
  - **Autonome reale Netzwerkblockierung** gegen Ubuntu WSL2 (`172.22.2.247:50571`): Verbindung 1 erfolgreich → Regel `TAS130_E_C_BCED_ED_50571` autonom erstellt → Verbindung 2 durch Windows blockiert (`WSAEACCES`).
  - **6 / 6** Cross-OS-Übertragungen per **SHA-256 + Nonce** bitgenau auf Ubuntu verifiziert.
- **Automatisierte Integritätstests (`v1.4.0`):**
  - `sentinel_tests.exe`: **`28 / 28 PASS`** (inkl. OpenCL RX 6500M `gfx1034`, numerische Abweichung `6,56e-09`)
  - `sentinel_vi_suite.exe`: **`12 / 12 PASS`** (inkl. 100 Neustarts + 10.001 Ereignisse + Schlüsselrotation + 4×250 parallele Einträge)
  - `sentinel_real_e2e.exe` & `sentinel_collector.exe --self-test`: **`PASS`**
- **Ressourcenverbrauch im Live-Betrieb:** rund **15–20 MB RAM** bei `0` verlorenen Events und `0` Vault-/Checkpoint-Fehlern.

---

## 6. Ehrliche Grenzen des aktuellen Stands

Transparenz ist Teil des Sicherheitskonzepts:
- **User-Mode + Sysmon (kein eigener unsignierter Kerneltreiber):** Auf diesem System werden bewusst keine experimentellen, unsignierten Kerneltreiber installiert. Systemnahe Telemetrie kommt sicher über Microsofts offizielles, signiertes **Sysmon (`SysmonDrv`)** und Windows-**ETW**.
- **Netzwerkblockierung:** Die `netsh`/Windows-Firewall-Regeln blockieren nachweislich ausgehende Verbindungen zu anderen Geräten (`WSAEACCES`). Reine Loopback-Verbindungen (`127.0.0.1`) umgehen diese Ebene und würden für vollständige Abdeckung einen signierten WFP-Treiber erfordern.
- **Kein Ersatz für Windows Defender:** Sentinel arbeitet **parallel** zu Microsoft Defender, Secure Boot, HVCI und UAC und deaktiviert keinen dieser Schutzmechanismen.
- **Verteilung an Dritte:** Für eine öffentliche Weitergabe sollte vorab ein offizielles Authenticode-Code-Signing-Zertifikat sowie eine HMAC-signierte `network_policy.json.hmac` ergänzt werden.

---

## 7. Bedienung im Alltag

- **Installation:** `TATARUS-AEGIS-Sentinel-1.4.0-x64.msi` (WiX Toolset) oder `installer\INSTALL_SENTINEL.ps1 -Mode Protect -InstallSysmon`.
- **Dashboard öffnen:** **Startmenü → `TATARUS AEGIS Sentinel`** oder Klick auf das Schild-Symbol im System-Tray.
- **Fenster schließen (`X`):** Minimiert die Oberfläche ins System-Tray — der Schutz läuft im Hintergrund weiter.
- **Sprache wechseln:** Button **`DE / EN`** oben rechts im Dashboard.
- **Deinstallation:** `installer\UNINSTALL_SENTINEL.ps1` (forensische Beweismittel unter `C:\ProgramData\TATARUS AEGIS Sentinel` bleiben standardmäßig erhalten; mit `-PurgeData` vollständig entfernen).
