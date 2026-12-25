# NA-AIS v1.9.4 — Testresultate & Abschluss der 4 Restprobleme

**Release:** `NA-AIS v1.9.4` (*Transactional Recovery & Zero-Fallback Hardening*)  
**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**Zielplattform:** Windows 11 x64 (`MSVC /W4 /WX`, C++23, Release, **0 Warnungen**)  
**Langzeittest (`SOAK-01`):** **`NOT_RUN_BY_REQUEST`**

---

## 1. Behobene 4 Restprobleme aus dem v1.9.3-Audit

| Problem | Status | Umsetzung | Test-Nachweis |
|---|---|---|---|
| **Vault-Rotation bei Schreibfehlern & fehlendes Vault** | **FIXED** | `forensics/evidence_vault.cpp`: Bei fehlgeschlagenem Anker-Write **kein** Durchlaufen in den regulären Append-Pfad; stattdessen Rollback (`rename(seg_path, vault_path_)`) bzw. `recovery_locked_ = true`. Fehlt das aktive Vault bei vorhandenem Checkpoint, sperrt `open_persistent()` sofort in `CorruptedPreserved` (`MISSING_OR_TRUNCATED_VAULT`) statt `OpenedNew`. | `VAULT-04`, `ROT-01..05` (PASS) |
| **Collector-Wiederherstellung bei Schreibfehlern** | **FIXED** | `collector/main.cpp`: `last_seq` wird erst **nach** erfolgreichem `FlushFileBuffers` von JSONL + atomarem `collector_seq.state` erhöht (Rollback bei Schreibfehler). Sequenzlücken werden als `GAP_DETECTED` erkannt und protokolliert. | `na_ais_collector --self-test` (`gap_detected=1(OK_GAP_DETECTED)`, PASS) |
| **Policy-Anti-Rollback (Klartext-Legacy-Fallback)** | **FIXED** | `config/network_policy.cpp`: Ungeschützte Klartext-Zustandsdateien werden Fail-Closed abgelehnt (erfordert `DPAPI-V1:`). | `POL-01`, `POL-02` (PASS) |
| **Circuit-Breaker-Recovery** | **FIXED** | `enforcement/enforcement_engine.cpp` (`rollback_all_suspended_locked`): Entfernt Prozesse bei `OpenProcess`-Fehler nur noch bei bestätigtem Prozessende (`ERROR_INVALID_PARAMETER`); behält temporäre Fehler für Retry und verwendet `matches_strict()`. | `CIRCUIT-01`, `WD-CRASH-01..04` (PASS) |

---

## 2. Lokale Testergebnisse (`TEMP/TMP=H:\AI_Secure\tmp`)

| Suite | Exitcode | Dauer | Ergebnis |
|---|---|---|---|
| `na_ais_tests.exe` | `0` | `5460 ms` | **PASS = 81 / 81** (`FAIL = 0`) |
| `na_ais_vi_suite.exe` | `0` | `14001 ms` | **PASS = 12 / 12** (`FAIL = 0`) |
| `na_ais_real_e2e.exe` | `0` | `3175 ms` | **PASS** (`127.0.0.1:56028`) |
| `na_ais_collector.exe --self-test` | `0` | `913 ms` | **PASS** (`gap_detected=1(OK_GAP_DETECTED)`) |
| `tatarus_sdk_integration_test.exe` | `0` | `4293 ms` | **PASS** |
| `na_ais_watchdog_crash_test.exe` | `0` | `2312 ms` | **PASS = 4 / 4** (`FAIL = 0`) |
| `SOAK-01` (168h) | — | — | **`NOT_RUN_BY_REQUEST`** |

---

## 3. Artefakte & Signatur

- Installer: `release/NA-AIS-1.9.4-x64.msi` (selbst-signiert: `CN=Ralf Krümmel, O=KR Research Labs, C=DE`)
- Prüfsummen: `release/RELEASE_SHA256SUMS_NA_AIS_v194.txt`
- Gepinnte Abhängigkeiten: `VALIDATION/DEPENDENCY_LOCK.json` (`TATARUS-Research` @ `399f7ceae98c94a5b98337b4cf2cf74923813c36`)
