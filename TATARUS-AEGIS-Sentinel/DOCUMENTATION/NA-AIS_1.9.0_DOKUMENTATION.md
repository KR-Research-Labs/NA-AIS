# NA-AIS 1.9.0 — Enterprise Foundations

## Vollständige System- und Schutzdokumentation

**Entwickler:** Ralf Krümmel · **Organisation:** KR Research Labs  
**Version:** `1.9.0 – Enterprise Foundations` *(ehemals TATARUS AEGIS Sentinel)*  
**Plattform:** Windows 11 x64 · **Lizenz:** `GPL-3.0-only`  
**Repository:** https://github.com/kruemmel-python/TATARUS-AEGIS-Sentinel  
**Betriebsart:** 100 % lokal — **kein Cloud-Zwang, keine externe KI erforderlich**

---

## 1. Kurzüberblick & Dienste

**NA-AIS** ist ein natives C++23 adaptives digitales Immunsystem für Windows, kombiniert mit einem kryptografisch verketteten Evidence Vault, asymmetrischer `ECDSA P-256`-Policy-Verifikation und einer interaktiven Control Plane für menschliche Entscheidungen.

| Komponente | Aufgabe |
|---|---|
| **`NaAisService`** (`na_ais_service.exe`) | Sensor Fusion (`Polling + ETW + Sysmon`), Immun-Kern (`TATARUS/NERVUS/AI-Shield/TACMR/Mycelia`), Pre-Exec-Allowlist, Policy Gate, Evidence Vault (inkl. **100 MiB Rotation** & **Off-Host-Pinning**), Admin-Steuer-Pipe `\\.\pipe\NaAisControl` |
| **`NaAisCollector`** (`na_ais_collector.exe`) | Unabhängiger, HMAC-authentisierter forensischer Kollektor (`\\.\pipe\NaAisCollector`) mit Anti-Replay-Schutz |
| **`NaAisWatchdog`** (`na_ais_watchdog.exe`) | Out-of-process Recovery-Watchdog (`suspended_ledger.tsv`, HMAC-authentisiert) |
| **`na_ais_gui.exe`** | Live-Dashboard mit **`NA-AIS Gesamt`** RAM/CPU-Anzeige (`~51–58 MB`, `~1.5%` CPU), Tray-Warnungen & 4-Tab-Dialog (**`Funde`**, **`Freigaben`**, **`Quarantäne`**, **`Policy`**) |

---

## 2. Was in `v1.9.0` neu ist

1. **Automatische Evidence-Vault-Rotation (`forensics/evidence_vault.*`):** Rotiert ab `100 MiB` in eigenständig verifizierbare Segmente mit signiertem `VAULT_ROTATION_ANCHOR`.
2. **Off-Host Evidence Pinning:** Exportiert alle 40 Ticks einen HMAC-authentisierten Checkpoint-Anker nach `runtime\offhost_pin.json` (spiegelbar auf NAS/Netzlaufwerk).
3. **4-Tab-Control-Plane in der UI (`gui/main.cpp`):**
   - **`Funde`:** `Freigeben (SHA-256 + Pfad)`, `Quarantäne`, `Quarantäne (Entfernen)` *(reversibel, mit `SHA-256`-Recheck & Handle-Identitätsprüfung)*.
   - **`Freigaben (N)`:** Dauerhaft gespeicherte `(SHA-256 + Pfad)`-Einträge + **`Freigabe widerrufen`** (`REVOKE`).
   - **`Quarantäne (N)`:** Aktuelle Quarantäne-Einträge + **`Wiederherstellen`** (`RESTORE`, mit `SHA-256`-Prüfung).
   - **`Policy (ECDSA)`:** Live-Anzeige von Status, Version, `Key-ID`, gesperrten Ports & IPs.
4. **Selbst-Rauschdämpfung & `[ScreenCaptureContext]`:** Eigene Routine-Writes (`\programdata\na-ais\runtime\`) der NA-AIS-Dienste landen nicht mehr in `recent_assessments`; `ImageLoad` von `dxgi.dll`, `gdi32full.dll` und `windowscodecs.dll` wird als `[ScreenCaptureContext]` markiert.
5. **Fleet-Aggregator (`tools/fleet_status.ps1`):** Bündelt `live_state.json` mehrerer Endpoints in einer einheitlichen Tabelle.
6. **Dynamisches `installer/UNINSTALL_SENTINEL.ps1`:** Ermittelt den installierten ProductCode dynamisch aus der Registry.
7. **GitHub-Actions-CI (`.github/workflows/na_ais_ci.yml`):** Automatischer Release-Build (`/W4 /WX`) + alle 4 Testsuiten.

---

## 3. Sicherheits- & Vertrauensgrenzen

- **Allowlist-Reihenfolge:** Identität & Verhalten → Allowlist prüfen → **Harte Sicherheitsregeln haben immer Vorrang** → Policy Gate / Enforcement → unverändertes Ergebnis protokollieren.
- **Steuer-Pipe (`\\.\pipe\NaAisControl`):** SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` (`SYSTEM` & `Administratoren`), strikter 64-Hex-`SHA-256`, kein Traversal (`..`), geschützte Windows-/NA-AIS-Prozesse hart gesperrt, jede Aktion im Vault auditiert (`UI_CONTROL_ACTION`).
- **Ehrliche Grenzen:** User-Mode-Schutz (Microsoft Defender bleibt aktiv), `System (PID 4)` ohne Datei-Hash bleibt fail-closed gesperrt, aktuell lokal selbst-signiertes Zertifikat (`CN=Ralf Krümmel, O=KR Research Labs, C=DE`).

---

## 4. Teststand (`v1.9.0`, alle `EXIT=0`)

- `na_ais_tests.exe`: **`65 / 65 PASS`** *(inkl. `ECDSA-01..08`, `ALLOW-01..03`, `IPC-01..04`, `SEC-171-01..02`, `PIN-01`)*
- `na_ais_vi_suite.exe`: **`12 / 12 PASS`**
- `na_ais_real_e2e.exe`: **`PASS`**
- `na_ais_collector.exe --self-test`: **`PASS`**
- **Signierte MSI:** `release/NA-AIS-1.9.0-x64.msi` (`2,05 MB`, SHA-256: `0bf312d1ae7f63787686ac90f08baa7a43bf98e5bb4c471456bfa0606dae3295`)

### Installation / Upgrade (Admin-PowerShell)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "installer\INSTALL_SENTINEL.ps1" -Mode Protect
Start-Process "C:\Program Files\NA-AIS\bin\na_ais_gui.exe" -Verb RunAs
```
Optional mit eigenem Laufzeitpfad:
```powershell
msiexec.exe /i "NA-AIS-1.9.0-x64.msi" NA_AIS_MODE=Protect NA_AIS_RUNTIME_DIR="H:\NA-AIS\runtime"
```
