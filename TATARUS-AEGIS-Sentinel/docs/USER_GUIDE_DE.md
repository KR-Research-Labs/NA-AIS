# Benutzerhandbuch — NA-AIS v1.6.0

**NA-AIS** (*Neurobiologically Inspired Adaptive Artificial Immune System for Windows*, ehemals *TATARUS AEGIS Sentinel*).

## 1. Installation (Windows 11 x64, empfohlener Weg)

In einer **als Administrator gestarteten PowerShell** (empfohlener Erststart im sicheren **`Observe`**-Modus):

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\INSTALL_SENTINEL.ps1" -Mode Observe -InstallSysmon
```

Alternativ direkt per WiX-MSI (`release\NA-AIS-1.6.0-x64.msi`, Standardmodus **`Observe`**, `1,32 MB`, SHA-256 `683976f9a1d12f6b165521489c0eab788cbfe1e30c3c231e1e6556f74a5e8ae3`).

Installiert werden drei automatische Windows-Dienste:
- **`NaAisService`** (`na_ais_service.exe`)
- **`NaAisCollector`** (`na_ais_collector.exe`)
- **`NaAisWatchdog`** (`na_ais_watchdog.exe`, `--require-hmac`)

## 2. Live-Status prüfen (PowerShell 5.1)

```powershell
Get-Service NaAisService, NaAisCollector, NaAisWatchdog, sysmon64 | Format-Table Name, Status, StartType
$j = Get-Content "C:\ProgramData\NA-AIS\runtime\live_state.json" -Raw | ConvertFrom-Json
"VERSION   : $($j.version) ($($j.codename))"
"MODE      : $($j.mode) | TICK: $($j.tick) | RAM: $([Math]::Round($j.working_set_kb/1024,2)) MiB"
"COLLECTOR : $($j.collector_online) | POLICY: $($j.policy_status)"
"SENSORS   : $($j.sensor_health_summary | ConvertTo-Json -Compress)"
```

## 3. Hinweise

- Vor der ersten Installation von **NA-AIS** eine eventuelle Alt-Installation (*TATARUS AEGIS Sentinel*) sauber über die Systemsteuerung / Apps deinstallieren.
- Die native GUI (`C:\Program Files\NA-AIS\bin\na_ais_gui.exe`) läuft im **System-Tray** (DE/EN-Umschaltung, Live-Status, vier getrennte Bewertungsgrößen).
- Vollständige PowerShell-5.1-Befehlsreferenz: [`commands.md`](../commands.md).
