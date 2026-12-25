# NA-AIS v1.7.1 – Security Fix Release: Testresultate

**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**System:** Windows 11 x64 (`MSVC`, `/W4 /WX`, 0 Warnungen, Release-Build `x64`)  
**MSI-Paket:** `release/NA-AIS-1.7.1-x64.msi` (`1,38 MB`)  
**SHA-256 (MSI):** `f184cd929effbed95c9b839f4cc7b1b5088a27fc97f596b88cd2d49dde619caa` *(gespeichert in `release/RELEASE_SHA256SUMS_NA_AIS_v171.txt`)*  

---

## 1. Behobene Sicherheitsprobleme aus dem `v1.7.0`-Review

### Finding 1 (Hohe Priorität): Allowlist wurde nach `enforcer.execute(...)` angewendet
- **Problem in `v1.7.0`:** In `service/main.cpp` wurde erst `enforcer.execute(...)` aufgerufen und danach `ui_allowlist.is_allowed(...)` geprüft und `assessment` mit `ALLOW` überschrieben.
- **Fix in `v1.7.1`:**
  1. `ui_allowlist.is_allowed(ev.sha256_hex, ev.image_path)` wird **vor** `enforcer.execute(...)` geprüft.
  2. **Harte Sicherheitsregeln (`assessment.hard_rule_triggered`) behalten immer Vorrang** — eine UI-Freigabe überschreibt sie niemals.
  3. Das **tatsächliche** Ergebnis von `enforcer.execute(...)` wird unverändert übernommen und in `vault_v2.jsonl` protokolliert.

### Finding 2 (Hohe Priorität): `ControlAction::Remove` war nicht ausreichend identitätsgebunden
- **Problem in `v1.7.0`:** Direktes `std::filesystem::remove(req.path, rm_ec)` ohne erneuten `SHA-256`-Check und ohne handle-gebundene Prozess-Identitätsprüfung.
- **Fix in `v1.7.1`:**
  1. **`std::filesystem::remove(...)` komplett entfernt.**
  2. **Pre-Action-`SHA-256`-Recheck:** Unmittelbar vor jeder `QUARANTINE`- und `REMOVE`-Aktion wird der aktuelle Datei-Hash via `sentinel::crypto::sha256_file` + `constant_time_equal` gegen `req.sha256_hex` geprüft — bei Abweichung sofort `HASH_MISMATCH_ABORT`.
  3. **Handle-gebundene Prozessprüfung (kein TOCTOU):** `HANDLE` wird einmal geöffnet (`PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SUSPEND_RESUME`), auf **demselben Handle** werden `GetProcessTimes` (`creation_time_ft`) und `QueryFullProcessImageNameW` (normalisierter Pfad) verifiziert, und nur bei exaktem Match wird auf **demselben Handle** `NtSuspendProcess` ausgeführt.
  4. **`ControlAction::Remove` nutzt ausschließlich die kontrollierte, reversible Quarantänetransaktion** (`enforcer.quarantine_file(..., "UI_MANUAL_REMOVE_QUARANTINE")`).
  5. **UI (`gui/main.cpp`):** Button & Bestätigungsdialog ehrlich auf **`Quarantäne (Entfernen)`** angepasst.

---

## 2. Automatisierte Testsuiten (alle `EXIT=0`)

| Testsuite | Ergebnis | Wichtige Messwerte |
|---|---|---|
| `na_ais_tests.exe` | **`62 / 62 PASS`** | Alle 60 bisherigen Tests + **`SEC-171-01` & `SEC-171-02`**; `Mycelia OpenCL GPU (gfx1034)` (`diff=6.5603e-09`) |
| `na_ais_vi_suite.exe` | **`12 / 12 PASS`** | `100` Restarts / `10.001` Events, Vault-Korruptionsschutz, `VI-A04` PID-Reuse-Schutz, Transactional Quarantine, paralleler Vault (`4×250=1.000`) |
| `na_ais_real_e2e.exe` | **`PASS`** | Reale Loopback-TCP-Erfassung (`127.0.0.1:53593`) → automatisches `BlockNetwork` → Evidence Vault + Quarantine-WAL-Recovery |
| `na_ais_collector.exe --self-test` | **`PASS`** | `valid_env=1(OK)`, `replay_blocked=1(REPLAY_OR_SEQUENCE_REGRESSION)`, `bad_hmac_blocked=1(HMAC_AUTHENTICATION_FAILED)` |

### Neue Sicherheitstests in v1.7.1

| Test-ID | Beschreibung | Ergebnis |
|---|---|---|
| `SEC-171-01` | Pre-Action-`SHA-256`-Prüfung erkennt manipulierte Datei (TOCTOU-Schutz) | **`PASS`** |
| `SEC-171-02` | Pre-Execution-Allowlist überschreibt niemals harte Sicherheitsregeln (`hard_rule_triggered`) | **`PASS`** |

---

## 3. Upgrade-Befehl (Admin-PowerShell)

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\INSTALL_SENTINEL.ps1" -Mode Protect
Start-Process "C:\Program Files\NA-AIS\bin\na_ais_gui.exe" -Verb RunAs
```

*(Für maximale Vorsicht vor der Langzeitvalidierung optional `-Mode Observe` wählen.)*
