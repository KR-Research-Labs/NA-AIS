---
description: Release- and update-workflow rules for TATARUS-AEGIS-Sentinel
---

# TATARUS-AEGIS-Sentinel – Update- & Release-Regeln

- **Keine manuellen PowerShell-Kopierbefehle für Updates vorschlagen:** Nach Code- oder Konfigurationsänderungen niemals `Copy-Item`-Skripte zum manuellen Überschreiben von `C:\Program Files\TATARUS AEGIS Sentinel\bin` ausgeben.
- **Immer direkt vollständigen Release-Build inkl. MSI liefern:**
  1. `ALL_BUILD` im `Release`-Profil mit Windows-CMake (`C:\Program Files\CMake\bin\cmake.exe`) neu bauen.
  2. `build\Release\sentinel_tests.exe` ausführen und ein `FAIL=0`-Ergebnis prüfen.
  3. `installer\BUILD_MSI.ps1` ausführen, damit `release\TATARUS-AEGIS-Sentinel-1.6.0-x64.msi` stets die neuesten Binaries und `installer\sysmon_sentinel_config.xml` enthält.
  4. MSI-Pfad, Dateigröße und SHA-256 im Ergebnis melden.
- **Standardmodus `Observe` beibehalten:** Neue Builds und MSI-Pakete standardmäßig im `Observe`-Modus ausliefern (`SENTINEL_MODE=Observe`).
