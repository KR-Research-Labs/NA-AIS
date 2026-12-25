# NA-AIS (v1.6.0) — PowerShell 5.1 Befehlsreferenz

**NA-AIS** = *Neurobiologically Inspired Adaptive Artificial Immune System for Windows* (ehemals *TATARUS AEGIS Sentinel*).

Alle Befehle in dieser Datei sind für **Windows PowerShell 5.1** (`powershell.exe`) geprüft und enthalten **keine** PowerShell-7-spezifische Syntax (`&&`, `||`, `??`, `?:`).

> [!IMPORTANT]
> **Update-Regel (`AGENTS.md`):** Für Updates keine einzelnen `.exe`-Dateien manuell per `Copy-Item` überschreiben, sondern immer eine **vollständig neu gebaute MSI** (`release\NA-AIS-1.6.0-x64.msi`) installieren.

---

## 1. Dienste prüfen, starten & stoppen

### Status aller zugehörigen Dienste anzeigen *(ohne Admin lesbar)*
```powershell
Get-Service -Name NaAisService, NaAisCollector, NaAisWatchdog, sysmon64 -ErrorAction SilentlyContinue |
  Format-Table Name, Status, StartType -AutoSize
```
Zeigt den aktuellen Zustand (`Running`/`Stopped`) und den Starttyp (`Automatic`/`Manual`) des Hauptdienstes, des Evidence-Collectors und von Sysmon.

### Dienste starten *(Administrator erforderlich)*
```powershell
Start-Service -Name sysmon64
Start-Service -Name NaAisCollector
Start-Service -Name NaAisService
```

### Dienste sauber stoppen *(Administrator erforderlich)*
```powershell
Stop-Service -Name NaAisService
Stop-Service -Name NaAisCollector
```
> [!WARNING]
> **Kein `Stop-Service -Force` oder hartes Beenden (`taskkill /F`)** im Normalbetrieb verwenden. Ein sauberer Stopp lässt den Dienst noch seinen letzten `Evidence Vault`-Checkpoint und die `TACMR`/`SDK`-Snapshots atomar wegschreiben.

---

## 2. Live-Status & Telemetrie (`live_state.json`)

### Kompakte Übersicht ausgeben *(ohne Admin)*
```powershell
$j = Get-Content "C:\ProgramData\NA-AIS\runtime\live_state.json" -Raw | ConvertFrom-Json
"VERSION   : $($j.version) ($($j.codename))"
"MODE      : $($j.mode) | STATE: $($j.immune_state) | TICK: $($j.tick)"
"RAM       : $($j.working_set_kb) KB ($([Math]::Round($j.working_set_kb / 1024, 2)) MiB)"
"POLICY    : $($j.policy_status)"
"COLLECTOR : $($j.collector_online)"
"VAULT     : records=$($j.evidence_vault.records) | kgen=$($j.evidence_vault.key_generation) | status=$($j.evidence_vault.integrity_status) | w_err=$($j.evidence_vault.write_errors) | cp_err=$($j.evidence_vault.checkpoint_errors)"
"ETW       : $($j.etw_sensor.health) (ev=$($j.etw_sensor.events))"
"SYSMON    : $($j.sysmon_sensor.health) (ev=$($j.sysmon_sensor.events), drop=$($j.sysmon_sensor.dropped))"
"FUSION    : poll=$($j.sensor_fusion.polling_events) | sysmon=$($j.sensor_fusion.sysmon_events) | drop=$($j.sensor_fusion.fusion_dropped)"
"SENSORS   : $($j.sensor_health_summary | ConvertTo-Json -Compress)"
```

### Aktuelle vier Bewertungsgrößen je Prozess anzeigen *(ohne Admin)*
```powershell
$j = Get-Content "C:\ProgramData\NA-AIS\runtime\live_state.json" -Raw | ConvertFrom-Json
$j.recent_assessments |
  Select-Object -Last 10 id, process, pid, state, proc_state, risk, tatarus, proc_load, mycelia, kind, executed, outcome |
  Format-Table -AutoSize
```

### GUI starten *(ohne Admin)*
```powershell
Start-Process "C:\Program Files\NA-AIS\bin\na_ais_gui.exe"
```
Für den Hintergrundstart im System-Tray:
```powershell
Start-Process "C:\Program Files\NA-AIS\bin\na_ais_gui.exe" -ArgumentList "--minimized"
```

---

## 3. Forensische Logs (`vault_v2.jsonl`) auswerten

### Letzte `S2` / `S3` / `S4`-Einträge roh anzeigen *(ohne Admin)*
```powershell
Get-Content "C:\ProgramData\NA-AIS\runtime\evidence_v2\vault_v2.jsonl" |
  Where-Object { $_ -match 'pstate=S[234]_' } |
  Select-Object -Last 20
```

### Lesbar mit lokaler Uhrzeit formatieren *(ohne Admin)*
```powershell
Get-Content "C:\ProgramData\NA-AIS\runtime\evidence_v2\vault_v2.jsonl" |
  Where-Object { $_ -match 'pstate=S[34]_' } |
  Select-Object -Last 50 |
  ForEach-Object {
    $e = $_ | ConvertFrom-Json
    $t = [DateTimeOffset]::FromUnixTimeMilliseconds([int64]$e.ts).ToLocalTime().ToString('dd.MM.yyyy HH:mm:ss')
    "[$t] #$($e.seq) $($e.type) | $($e.payload)"
  }
```

### Nur `Cross-process RWX impact correlated` oder `UnbackedCallTrace` filtern *(ohne Admin)*
```powershell
Get-Content "C:\ProgramData\NA-AIS\runtime\evidence_v2\vault_v2.jsonl" |
  Where-Object { $_ -match 'Cross-process RWX impact correlated|UnbackedCallTrace' } |
  Select-Object -Last 30
```

### Integrität der `vault_v2.jsonl` mit `na_ais_verify.exe` prüfen *(ohne Admin)*
```powershell
& "C:\Program Files\NA-AIS\bin\na_ais_verify.exe" "C:\ProgramData\NA-AIS\runtime\evidence_v2\vault_v2.jsonl"
```
Prüft Sequenznummern-Lücken und die SHA-256-Hashkette. Mit optionalem Hex-Schlüssel als 2. Argument wird zusätzlich HMAC geprüft:
```powershell
& "C:\Program Files\NA-AIS\bin\na_ais_verify.exe" "<pfad\zu\vault.jsonl>" "<pfad\zu\vault.key>"
```

### Collector-Vault prüfen *(ohne Admin)*
```powershell
Get-Content "C:\ProgramData\NA-AIS\runtime\collector\collector_vault.jsonl" -Tail 10
```

---

## 4. Policy signieren & prüfen (ECDSA P-256, empfohlen ab v1.6.2)

> [!IMPORTANT]
> Ab **`NA-AIS v1.6.2`** ist die Policy-Signierung **asymmetrisch** per nativem Windows-CNG **ECDSA P-256** vollständig vom `LocalSystem`-Vault-Schlüssel getrennt. Der Administrator signiert mit einem eigenen DPAPI-geschützten Privatschlüssel; **`NaAisService`** benötigt nur den öffentlichen Schlüssel in `policy_trusted_keys.txt` (+ Anti-Rollback via `policy_version.state`).

### 1) ECDSA-P256-Schlüsselpaar erzeugen *(Administrator)*
```powershell
& "C:\Program Files\NA-AIS\bin\na_ais_service.exe" `
  --keygen-policy "C:\Users\ralfk\.na_ais\admin_policy_signing.dpapi" `
  "C:\ProgramData\NA-AIS\config\policy_trusted_keys.txt"
```

### 2) Policy mit Version signieren *(Administrator)*
```powershell
& "C:\Program Files\NA-AIS\bin\na_ais_service.exe" `
  --sign-policy-ecdsa "C:\ProgramData\NA-AIS\config\network_policy.json" `
  "C:\Users\ralfk\.na_ais\admin_policy_signing.dpapi" 1
```
*(Erzeugt `network_policy.json.sig` atomar. Bei jeder Änderung die Versionsnummer hochzählen: `1` → `2` → `3` …)*

### 3) Signatur & Anti-Rollback prüfen *(jederzeit möglich — braucht nur den öffentlichen Schlüssel)*
```powershell
& "C:\Program Files\NA-AIS\bin\na_ais_service.exe" `
  --verify-policy-ecdsa "C:\ProgramData\NA-AIS\config\network_policy.json" `
  "C:\ProgramData\NA-AIS\config\policy_trusted_keys.txt" `
  "C:\ProgramData\NA-AIS\runtime\policy_version.state"
```

---

## 5. Recovery-Watchdog (`na_ais_watchdog.exe`)

Überwacht `service_heartbeat.txt` und `quarantine\suspended_ledger.tsv`. Falls `na_ais_service.exe` hängt oder abgestürzt ist, hebt der Watchdog suspendierte Prozesse identitätsgebunden (`PID + creation_time_ft`) per `NtResumeProcess` auf.

### Einmalige Prüfung ausführen *(Administrator für Systemprozesse)*
```powershell
& "C:\Program Files\NA-AIS\bin\na_ais_watchdog.exe" `
  --runtime-dir "C:\ProgramData\NA-AIS\runtime" `
  --stale-ms 15000 `
  --once
```

### Sofortige Notfall-Wiederherstellung aller suspendierten Prozesse *(Administrator)*
```powershell
& "C:\Program Files\NA-AIS\bin\na_ais_watchdog.exe" `
  --runtime-dir "C:\ProgramData\NA-AIS\runtime" `
  --recover-now
```
> [!CAUTION]
> Nur verwenden, wenn Prozesse durch einen abgestürzten/gestoppten Dienst fälschlich suspendiert geblieben sind. Jede Aktion wird in `runtime\watchdog_recovery.log` protokolliert.

### Watchdog-Log ansehen *(ohne Admin)*
```powershell
Get-Content "C:\ProgramData\NA-AIS\runtime\watchdog_recovery.log" -Tail 30 -ErrorAction SilentlyContinue
```

### Dauerhafte Überwachung starten *(Administrator)*
```powershell
& "C:\Program Files\NA-AIS\bin\na_ais_watchdog.exe" `
  --runtime-dir "C:\ProgramData\NA-AIS\runtime" `
  --stale-ms 15000 `
  --poll-ms 2000
```

---

## 6. CLI-Optionen von `na_ais_service.exe` & `na_ais_collector.exe`

### `na_ais_service.exe` (Auswahl wichtiger Parameter)
| Parameter | Wirkung |
|---|---|
| `--mode Observe\|Alert\|Protect\|Containment\|Recovery` | Betriebsmodus (Standard & Empfehlung: **`Observe`**) |
| `--ticks <N>` | Nach `N` Ticks sauber beenden (Tests / Batch) |
| `--interval-ms <ms>` | Polling-Intervall in Millisekunden (Standard: `250`) |
| `--runtime-dir <pfad>` | Laufzeitverzeichnis für Vault, Keys, Checkpoints, Heartbeat |
| `--net-policy <pfad>` | Pfad zu `network_policy.json` |
| `--sign-policy <pfad>` | Erzeugt `<pfad>.hmac` mit dem aktiven `KeyManager`-Schlüssel |
| `--verify-policy <pfad>` | Prüft Schema und HMAC-Signatur der Policy |
| `--allow-unsigned-pilot` | **Nur Labor:** erlaubt unsignierte Policy im `Protect`-Modus |
| `--no-etw` / `--no-sysmon` | Deaktiviert ETW bzw. Sysmon (für isolierte Tests) |
| `--gpu` | Aktiviert optionales Mycelia-OpenCL-Backend |
| `--rotate-key` | Rotiert auf die nächste DPAPI-Schlüsselgeneration |
| `--scm` | Start im Windows Service Control Manager |
| `--install-service` / `--uninstall-service` | Dienst manuell registrieren/entfernen *(Admin)* |

> [!CAUTION]
> `--allow-unsigned-pilot` deaktiviert den Fail-Closed-Schutz für `Protect`/`Containment` und sollte **niemals** im Normalbetrieb genutzt werden.

### `na_ais_collector.exe`
```powershell
& "C:\Program Files\NA-AIS\bin\na_ais_collector.exe" --self-test
```
Weitere Optionen: `--runtime-dir <pfad>`, `--dir <pfad>`, `--key-dpapi <pfad>`, `--scm`.

---

## 7. Sysmon-Konfiguration laden *(Administrator erforderlich)*

```powershell
& "C:\WINDOWS\sysmon64.exe" -c "H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\sysmon_sentinel_config.xml"
```
> [!WARNING]
> Nur die aktuelle Projekt-Konfiguration laden (ohne `EID 26 FileDeleteDetected`-Sturm). Keine fremden/experimentellen Regeln ohne vorherigen `Observe`-Test aktivieren.

---

## 8. Installation, Upgrade & Deinstallation *(Administrator erforderlich)*

### MSI installieren / upgraden (empfohlen, Standardmodus `Observe`)
```powershell
Start-Process msiexec.exe -ArgumentList '/i', '"H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\NA-AIS-1.6.0-x64.msi"', 'NA_AIS_MODE=Observe' -Wait
```

### Über Skript installieren (optional inkl. Sysmon)
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\INSTALL_SENTINEL.ps1" -Mode Observe -InstallSysmon
```

### MSI deinstallieren (Beweismittel unter `ProgramData` bleiben erhalten)
```powershell
Start-Process msiexec.exe -ArgumentList '/x', '"H:\AI_Secure\TATARUS-AEGIS-Sentinel\release\NA-AIS-1.6.0-x64.msi"' -Wait
```
> [!NOTE]
> `installer\UNINSTALL_SENTINEL.ps1` verweist aktuell noch intern auf `1.4.0-x64.msi`. Für **v1.6.0** daher direkt den obigen `msiexec.exe /x`-Befehl verwenden.

> [!CAUTION]
> **Warnung zu `Remove-Item -Recurse -Force "C:\ProgramData\NA-AIS"` / `-PurgeData`:** Löscht unwiderruflich alle forensischen Beweismittel (`vault_v2.jsonl`), Checkpoints, Schlüssel (`keys\*.dpapi`), `TACMR`- und `SDK`-Zustände. Vorher immer extern sichern!

---

## 9. Automatisierte Tests, Validierung & Soak-Test

### Unit-Tests (`46 / 46`) *(ohne Admin)*
```powershell
& "H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release\na_ais_tests.exe"
```

### End-to-End & Robustness-Suiten *(ohne Admin)*
```powershell
& "H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release\na_ais_vi_suite.exe"
& "H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release\na_ais_real_e2e.exe"
& "H:\AI_Secure\TATARUS-AEGIS-Sentinel\build\Release\tatarus_sdk_integration_test.exe"
```

### Isolierte `Protect`-Validierung (`4 / 4`) *(ohne Admin)*
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "H:\AI_Secure\TATARUS-AEGIS-Sentinel\testlab\RUN_ISOLATED_PROTECT_VALIDATION.ps1"
```

### 168-Stunden-Soak-Test starten *(ohne Admin, schreibt nach `VALIDATION\soak_runs\`)*
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "H:\AI_Secure\TATARUS-AEGIS-Sentinel\testlab\RUN_SOAK_168H.ps1" -Hours 168 -IntervalSeconds 60
```
Kurzer Funktionstest (z. B. 30 Sekunden):
```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "H:\AI_Secure\TATARUS-AEGIS-Sentinel\testlab\RUN_SOAK_168H.ps1" -DurationSeconds 30 -IntervalSeconds 5
```

---

## 10. Eigenständigen Release-Build & neue MSI erstellen

> [!IMPORTANT]
> In PowerShell 5.1 immer **`C:\Program Files\CMake\bin\cmake.exe`** explizit angeben, damit nicht versehentlich eine MSYS2-`cmake.exe` aus `PATH` genutzt wird.

```powershell
Set-Location "H:\AI_Secure\TATARUS-AEGIS-Sentinel"
& "C:\Program Files\CMake\bin\cmake.exe" -S . -B build -A x64
if ($LASTEXITCODE -ne 0) { throw "CMake Configure fehlgeschlagen ($LASTEXITCODE)" }
& "C:\Program Files\CMake\bin\cmake.exe" --build build --config Release --target ALL_BUILD
if ($LASTEXITCODE -ne 0) { throw "Release-Build fehlgeschlagen ($LASTEXITCODE)" }
& ".\build\Release\na_ais_tests.exe"
if ($LASTEXITCODE -ne 0) { throw "Unit-Tests fehlgeschlagen ($LASTEXITCODE)" }
powershell.exe -NoProfile -ExecutionPolicy Bypass -File ".\installer\BUILD_MSI.ps1"
if ($LASTEXITCODE -ne 0) { throw "MSI-Build fehlgeschlagen ($LASTEXITCODE)" }
Get-FileHash -Algorithm SHA256 ".\release\NA-AIS-1.6.0-x64.msi"
```

---

## 11. Temporäre Firewall-Regeln prüfen & aufräumen *(Administrator erforderlich)*

### Von Sentinel erzeugte `TAS130_*`-Regeln anzeigen
```powershell
netsh advfirewall firewall show rule name=all | Select-String -Pattern 'TAS130_'
```

### Alle `TAS130_*`-Regeln entfernen *(nur im Notfall / nach Tests)*
```powershell
$rules = netsh advfirewall firewall show rule name=all | Select-String -Pattern 'TAS130_[A-Za-z0-9_]+'
foreach ($line in $rules) {
  if ($line.Line -match 'TAS130_[A-Za-z0-9_]+') {
    netsh advfirewall firewall delete rule name="$($matches[0])"
  }
}
```
> [!WARNING]
> Entfernt aktive Sentinel-Netzwerkblockierungen. Nur verwenden, wenn du bewusst eine Blockierung zurücknehmen willst oder nach isolierten Tests aufräumst.
