# Benutzerhandbuch — TATARUS AEGIS SENTINEL v1.6.0 – Integrated Immunity

## 1. Installation (Windows 11 x64, empfohlener Weg)

In einer **als Administrator gestarteten PowerShell (`pwsh`)** (empfohlener Erststart im sicheren **`Observe`**-Modus):

```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File "H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\INSTALL_SENTINEL.ps1" -Mode Observe -InstallSysmon
```

Alternativ direkt per WiX-MSI (`release\TATARUS-AEGIS-Sentinel-1.6.0-x64.msi`, Standardmodus **`Observe`**, `1,32 MB`, SHA-256 `60e04f2cab34bb29f55589ede68c6fe809ceed45a358b3d4e2a649f4fbedc600`, inkl. `TatarusAegisCollector` & `TatarusAegisWatchdog`) oder portabel über `release\TATARUS-AEGIS-Sentinel-1.6.0-Windows-x64.zip` (`START_OBSERVE.cmd`, `START_PROTECT.cmd`, `START_GUI.cmd`).

## 2. Live-Status prüfen

```powershell
Get-Service TatarusAegisSentinel, sysmon64 | Format-Table Name, Status, StartType
$j = Get-Content "C:\ProgramData\TATARUS AEGIS Sentinel\runtime\live_state.json" -Raw | ConvertFrom-Json
"VERSION : $($j.version) ($($j.codename))"
"MODE    : $($j.mode) | TICK: $($j.tick) | RAM: $([Math]::Round($j.working_set_kb/1024,2)) MiB"
"SENSORS : $($j.sensor_health_summary | ConvertTo-Json -Compress)"
"SDK 4.0 : $($j.tatarus_sdk | ConvertTo-Json -Compress)"
```

## 3. Hinweise

- `TatarusAegisSentinel` und `sysmon64` starten automatisch im Hintergrund (`Protect`-Modus).
- Das vollständige offizielle **`TATARUS-Research` SDK v4.0.0** (`RobotMind`, `CortexOrchestrator` Phase 11–15, `IMAGINATIO`, `NERVUS`, `TACMR`) arbeitet 100 % lokal (ohne Cloud, ohne externes LLM) im abgesicherten **Shadow-Modus** (`shadow_only: true`).
- Die native GUI (`sentinel_gui.exe`) läuft im **System-Tray** (DE/EN-Umschaltung, Live-Status, deduplizierte Warn-Toasts).
- Die `KernelLab`-MSI (`TATARUS-AEGIS-Sentinel-1.6.0-KernelLab-x64.msi`) lädt keine unsignierten Treiber automatisch.
