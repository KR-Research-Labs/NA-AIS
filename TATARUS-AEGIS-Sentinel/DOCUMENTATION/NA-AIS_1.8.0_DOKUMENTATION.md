# NA-AIS 1.8.0 — Interactive Control Plane

## Vollständige System- und Schutzdokumentation

**Entwickler:** Ralf Krümmel  
**Organisation:** KR Research Labs  
**Produktname:** **NA-AIS** (*Neurobiologically Inspired Adaptive Artificial Immune System for Windows*, ehemals *TATARUS AEGIS Sentinel*)  
**Version:** `1.8.0 – Interactive Control Plane`  
**Zielplattform:** Windows 11 x64  
**Lizenz:** `GPL-3.0-only`  
**Repository:** https://github.com/kruemmel-python/TATARUS-AEGIS-Sentinel  
**Betriebsart:** 100 % lokal auf dem eigenen Rechner — **kein Cloud-Zwang, keine externe KI erforderlich**

---

## 1. Warum dieses Programm entwickelt wurde

Der Auslöser für **NA-AIS** war ein realer Sicherheitsvorfall im Umfeld von Ralf Krümmel: Einem Bekannten wurde ein Fall von **Screenshot-Injektion (Spionagesoftware)** gemeldet.

Bei dieser Art von Angriff installiert sich ein Schädling oft nicht als auffällige einzelne Datei, die ein klassischer signaturbasierter Virenscanner sofort erkennt. Stattdessen schleust er seinen Code in einen bereits laufenden, scheinbar harmlosen Windows-Prozess ein, macht dort unbemerkt Bildschirmaufnahmen und sendet diese Daten nach außen.

Genau hier liegt die Grenze herkömmlicher Schutzprogramme: Sie suchen vor allem nach **bereits bekannten Dateimustern**. Ein unbekannter oder abgewandelter Angriff bleibt dadurch leicht unentdeckt.

**NA-AIS** verfolgt deshalb einen anderen Ansatz: Es ist **kein einfacher Virenscanner**, sondern ein **adaptives digitales Immunsystem** kombiniert mit einem **kryptografisch abgesicherten forensischen Beobachter** und einer **interaktiven menschlichen Entscheidungsebene**. Es bewertet Programme nicht nur nach ihrem Namen, sondern nach ihrem **tatsächlichen Verhalten, ihrer gerichteten Kausalität und ihrem Systemkontext**.

---

## 2. Architektur & Dienste im Überblick

Seit `v1.8.0` arbeitet **NA-AIS** mit **drei getrennten Windows-Diensten** unter `LocalSystem` sowie der interaktiven System-Tray-Oberfläche im Benutzerkontext:

| Komponente | Rolle |
|---|---|
| **`NaAisService`** (`na_ais_service.exe`) | Hauptdienst: Sensor Fusion, Immun-Kern, `Deterministic Policy Gate`, `Enforcement Engine`, `Evidence Vault`, ECDSA-P256-Policy-Verifikation und Admin-Steuer-Pipe `\\.\pipe\NaAisControl` |
| **`NaAisCollector`** (`na_ais_collector.exe`) | Unabhängiger, HMAC-authentisierter forensischer Evidence-Collector (`\\.\pipe\NaAisCollector`) mit Anti-Replay-Schutz |
| **`NaAisWatchdog`** (`na_ais_watchdog.exe`) | Out-of-process Recovery-Watchdog: überwacht `service_heartbeat.txt` und setzt bei einem Absturz suspendierte Prozesse anhand des HMAC-signierten `suspended_ledger.tsv` identitätsgebunden fort |
| **`na_ais_gui.exe`** | Live-Dashboard, System-Tray-Warnungen und interaktiver Dialog **`Funde & Freigaben verwalten`** |

```mermaid
flowchart LR
    A["Windows-Sensoren\n(Polling + ETW + Sysmon)"] --> B["Sensor Fusion Engine\n& Event Bus"]
    B --> C["AI-Shield Core &\nNERVUS / TATARUS"]
    C --> D["Pre-Exec Allowlist &\nHard-Rule Policy Gate"]
    D --> E["Enforcement Engine\n(Firewall / Suspend+Ledger / Quarantäne)"]
    D --> F["Evidence Vault\n(SHA-256 + HMAC-Kette)"]
    F --> G["NaAisCollector\n(Anti-Replay)"]
    E --> H["NaAisWatchdog\n(Recovery Ledger)"]
    F --> I["Live-Dashboard &\nFunde / Freigaben UI"]
    I -- "Admin-only Pipe\nNaAisControl" --> D
```

### Schritt 1: Drei Sinnesorgane erfassen, was auf dem Computer passiert
1. **System-Snapshots (User-Mode-Polling):** Prozesse (inkl. SHA-256-Prüfsumme und digitaler Signaturprüfung), TCP/UDP-Netzwerkverbindungen (IPv4 & IPv6), USB-/HID-Geräte (`SetupAPI`), Autostart-Einträge (`HKCU`/`HKLM` `Run`/`RunOnce`) und Speicherbereiche (`VirtualQueryEx` + `DeltaTracker`).
2. **Echtzeit-ETW (`Microsoft-Windows-Kernel-Process`):** Prozessereignisse direkt vom Windows-Ereignisstrom.
3. **NERVUS Sysmon Sensory Bridge (`EvtSubscribe`):** Liest über `wevtapi.lib` in Echtzeit:
   - **EID 1 / 5** — Prozessstart / Prozessende
   - **EID 3 / 22** — Netzwerkverbindung / DNS-Anfrage
   - **EID 7** — Geladene Module / DLLs (`ImageLoad`)
   - **EID 8** — Prozessübergreifende Thread-Erstellung (`CreateRemoteThread`)
   - **EID 10** — Zugriff auf fremde Prozesse (`ProcessAccess` inkl. `CallTrace` / `UnbackedCallTrace`)
   - **EID 11 / 13** — Dateierstellung in schreibbaren Pfaden / Persistenz-Registry-Änderungen (`ImagePath`, `ServiceDll`, `Start`, `FailureCommand`, `Run`)
   - **EID 25** — Prozessmanipulation (`ProcessTampering`)

Alle Ereignisse werden mit einer eindeutigen **Prozessidentität (`PID` + `FILETIME` + normalisierter Pfad + `SHA-256`)** verknüpft. Fehlt der Hash in einem Event, löst ihn der Service einmalig gecacht (`max. 512` Einträge, nach `path + size + mtime`) über `sentinel::crypto::sha256_file` auf.

### Schritt 2: Bewertung durch das digitale Immunsystem
- **AI-Shield Core:** Führt einen gerichteten Kausalgraphen (`Causal Nodes` / `Causal Edges`) und eine kryptografische Audit-Kette.
- **TATARUS & NERVUS:** Bewertet zeitliche Ereignisfolgen pro Prozess getrennt (**prozessisolierte Bedrohungslast**). Wiederholte Einzelsignale derselben Domäne deckeln bei `S2_SUSPICION`; `S3_DEFENSE`/`S4_CONTAINMENT` erfordern Wirkungsnachweis oder ≥ 2 aktive Domänen.
- **TACMR (Kontextgedächtnis):** Speichert validierte Erfahrungen HMAC-geschützt ab.
- **Mycelia Feld-Anomalie:** Räumlich-zeitliches Anomaliefeld (deterministischer CPU-Fallback oder OpenCL GPU).

Immunzustände: `S0_HOMEOSTASIS` → `S1_ORIENTATION` → `S2_SUSPICION` → `S3_DEFENSE` → `S4_CONTAINMENT` → `S5_RECOVERY`.

### Schritt 3: Deterministisches Sicherheits-Gate & kryptografische Vertrauens­trennung
- **Asymmetrische Policy-Signierung (ECDSA P-256, Windows CNG):** `network_policy.json` wird vom Administrator mit einem separaten DPAPI-Privatschlüssel (`admin_policy_signing.dpapi`) und steigender Versionsnummer signiert. `NaAisService` benötigt nur den öffentlichen Schlüssel (`policy_trusted_keys.txt`) und lehnt ältere Versionen per Anti-Rollback (`policy_version.state`) sowie unsignierte Policies im `Protect`-Modus **fail-closed** ab.
- **Allowlist-Reihenfolge (`v1.7.1+`):**
  1. Identität & Verhalten bewerten.
  2. Persistente Benutzer-Freigabe (`ui_allowlist.json`, `SHA-256 + Pfad`, HMAC-geschützt) prüfen.
  3. **Harte Sicherheitsregeln (`hard_rule_triggered`) behalten immer Vorrang.**
  4. Maßnahme ausführen (`enforcer.execute(...)`).
  5. Tatsächliches Ergebnis unverändert in den Evidence Vault protokollieren.

---

## 3. Interaktive Fund- & Freigabeverwaltung (`v1.7.0` – `v1.8.0`)

Über den Button **`Funde verwalten…`** im Dashboard (Administratorrechte erforderlich) stehen zwei Tabs bereit:

- **Tab `Funde`:** Zeigt alle aktuellen, **nicht freigegebenen** Einträge (mit `PID`, Immunstatus, Risiko, `SHA-256`, Pfad) und drei Aktionen:
  1. **`Freigeben (SHA-256 + Pfad)`:** Speichert den Eintrag dauerhaft HMAC-geschützt in `C:\ProgramData\NA-AIS\config\ui_allowlist.json`. Er verschwindet sofort aus der Fundliste und wird fortan nicht mehr als Fund eingereiht (bleibt aber forensisch im Vault protokolliert).
  2. **`Quarantäne`:** Rechnet den aktuellen `SHA-256` unmittelbar vorab neu (`HASH_MISMATCH_ABORT` bei Abweichung), prüft die Prozessidentität auf dem konkreten Handle (`GetProcessTimes` + `QueryFullProcessImageNameW`), suspendiert über `enforcer.suspend_process(...)` (**inkl. Recovery-Ledger `suspended_ledger.tsv`**) und verschiebt die Datei transaktional in die Quarantäne.
  3. **`Quarantäne (Entfernen)`:** Identischer, vollständig reversibler Quarantänepfad nach expliziter Sicherheitsabfrage (**kein** direktes `std::filesystem::remove`).
- **Tab `Freigaben (N)`:** Listet alle aktiven dauerhaften Freigaben aus `live_state.json` auf. Mit **`Freigabe widerrufen`** (`REVOKE`) wird die Freigabe wieder aufgehoben und der Prozess erneut bewertet.

**Sicherheitsgrenze der Steuer-Pipe (`\\.\pipe\NaAisControl`):**
- Restriktive SDDL **`D:P(A;;GA;;;SY)(A;;GA;;;BA)`** (ausschließlich `SYSTEM` und `Administratoren`).
- Jede Aktion erfordert 64-Hex-`SHA-256` + gültigen Pfad ohne Traversal (`..`) und wird unveränderlich als `UI_CONTROL_ACTION` im Evidence Vault protokolliert.
- Geschützte Windows-/NA-AIS-Systemprozesse (z. B. `lsass.exe`, `svchost.exe`, `System (PID 4)`) werden hart abgewiesen.

---

## 4. Verzeichnis- & Dateistruktur

- **Binärdateien:** `C:\Program Files\NA-AIS\bin\` *(mit Authenticode `SHA-256` + RFC3161-Zeitstempel signiert via `installer/SIGN_BINARIES.ps1`)*
- **Konfiguration & Policies:** `C:\ProgramData\NA-AIS\config\`
  - `network_policy.json` + `.sig` (ECDSA P-256)
  - `policy_trusted_keys.txt` (öffentliche Policy-Schlüssel)
  - `ui_allowlist.json` + `.hmac` (dauerhafte UI-Freigaben)
  - `sysmon_sentinel_config.xml`
- **Laufzeit & Beweismittel:** standardmäßig `C:\ProgramData\NA-AIS\runtime\` *(ab `v1.8.0` per MSI-Property **`NA_AIS_RUNTIME_DIR`** frei wählbar, z. B. `NA_AIS_RUNTIME_DIR="H:\NA-AIS\runtime"`)*
  - `live_state.json` (Live-Telemetrie, Sensorstatus, `recent_assessments`, `allowlist`)
  - `evidence_v2\vault_v2.jsonl` + `.checkpoint` (SHA-256 + HMAC-Kette)
  - `collector\collector_vault.jsonl` + `collector_seq.state`
  - `quarantine\suspended_ledger.tsv` (absturzsicheres Recovery-Ledger für `NaAisWatchdog`)
  - `policy_version.state` (Anti-Rollback-Zähler)

---

## 5. Nachgewiesene Messergebnisse (`v1.8.0`)

| Prüfung / Suite | Ergebnis | Messwerte |
|---|---|---|
| `na_ais_tests.exe` | **`63 / 63 PASS`** | Inkl. `ECDSA-01..08`, `ALLOW-01..03`, `IPC-01..03`, `SEC-171-01..02`, `Mycelia OpenCL GPU (gfx1034)` (`diff=6.5603e-09`) |
| `na_ais_vi_suite.exe` | **`12 / 12 PASS`** | `100` Restarts / `10.001` Events, Vault-Korruptionsschutz, `VI-A04` PID-Reuse-Schutz, paralleler Vault (`4×250=1.000`) |
| `na_ais_real_e2e.exe` | **`PASS`** | Reale Loopback-TCP-Erfassung → automatisches `BlockNetwork` → Evidence Vault + Quarantine-WAL-Recovery |
| `na_ais_collector.exe --self-test` | **`PASS`** | `valid_env=1(OK)`, `replay_blocked=1`, `bad_hmac_blocked=1` |
| `na_ais_verify.exe` *(Live-Vault)* | **`VALID`** | `161.953` Records, `0` Gaps, `0` Hash-/HMAC-Fehler |
| Live-Dienststatus (`Protect`) | **`ACTIVE`** | `TICK=2793`, `RAM=26,97 MiB`, `POLICY=VALID_AUTHENTICATED`, `COLLECTOR=True`, `7/7` Sensoren `ACTIVE`, `allowlist=32` |
| Authenticode-Signaturen | **`Valid`** *(lokal)* | `CN=Ralf Krümmel, O=KR Research Labs, C=DE`, `RSA-3072`, `SHA-256`, `HasTS=True` |

Frühere Ablations- und Cross-OS-Tests (`SENTINEL-ATLAS v1.5.0`, 156 reale Läufe, Ubuntu-WSL2-Blockierung `TAS130_*`) sind unverändert in `VALIDATION/` und `NA-AIS_v1.8.0-Testresultate.md` nachzulesen.

---

## 6. Ehrliche Grenzen des aktuellen Stands

- **User-Mode + Sysmon (kein eigener unsignierter Kerneltreiber):** NA-AIS installiert keine unsignierten Kernel-Treiber und deaktiviert weder Microsoft Defender noch UAC, Secure Boot oder HVCI.
- **`System (PID 4)` ohne `SHA-256`:** Besitzt physisch keine `.exe`-Datei; manuelle UI-Aktionen werden daher bewusst fail-closed verweigert.
- **Selbst-signiertes Zertifikat:** Lokal vertraut (`Status=Valid`); für fremde PCs ist der Import des öffentlichen `.cer` oder ein öffentliches CA-Zertifikat (OV/EV / Azure Trusted Signing) erforderlich.
- **168-Stunden-Langzeittest:** Ausstehend (`NOT_RUN`).

---

## 7. Installation, Upgrade & Bedienung

- **MSI-Installation (`Observe`-Standard):** `NA-AIS-1.8.0-x64.msi` (mit eigenem NA-AIS-Logo und englischem `GPL-3.0-only`-Hinweis).
- **MSI mit `Protect`-Modus & eigenem Laufzeitpfad (Admin-PowerShell):**
  ```powershell
  msiexec.exe /i "NA-AIS-1.8.0-x64.msi" NA_AIS_MODE=Protect NA_AIS_RUNTIME_DIR="H:\NA-AIS\runtime"
  ```
- **Über Installationsskript:**
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -File "installer\INSTALL_SENTINEL.ps1" -Mode Protect
  ```
- **UI für Fund-/Freigabeverwaltung starten (Admin):**
  ```powershell
  Start-Process "C:\Program Files\NA-AIS\bin\na_ais_gui.exe" -Verb RunAs
  ```
- **Deinstallation:** Über *Einstellungen → Apps* oder `msiexec.exe /x <pfad\zu\NA-AIS-1.8.0-x64.msi>`. Forensische Daten unter `C:\ProgramData\NA-AIS\` bleiben zum Schutz der Beweismittel erhalten.
