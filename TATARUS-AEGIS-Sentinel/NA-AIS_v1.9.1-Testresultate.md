# NA-AIS v1.9.1 — Testresultate & Audit-Behebungsbericht

**Release:** `NA-AIS v1.9.1` (*Security & Forensic Reliability*)  
**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**Zielplattform:** Windows 11 x64 (`MSVC /W4 /WX`, Release, 0 Warnungen)  
**Hinweis:** Wie angefordert wurde der **168h-Langzeit-Soak-Test** (`SOAK-01`) **nicht** ausgeführt.

---

## 1. Behobene Audit-Befunde (v1.9.0 → v1.9.1)

| ID / Priorität | Befund | Status | Umsetzung |
|---|---|---|---|
| **4.1 / P0** | Vault-Rotation setzt `next_seq_ = 1` & `head_hash = Genesis` zurück (Collector-Sequenzregression) | **Behoben** | `forensics/evidence_vault.cpp`: global monotone Sequenznummer & ununterbrochene `prev_hash_hex`-Kette über Segmentrotationen hinweg. |
| **4.2 / P0** | Rotationsanker & `verify_jsonl_*` inkonsistent | **Behoben** | `prev_seq = rec.sequence - 1` vor Verkettung; `VAULT_ROTATION_ANCHOR` als Segmentanfang wird in `verify_jsonl_file` und `verify_jsonl_with_keys` strikt geprüft. |
| **4.3 / P0** | `na_ais_verify.exe` meldet ohne Key `VALID` mit `HMAC mismatches: 0` | **Behoben** | `tools/sentinel_verify.cpp`: eindeutige Ausgabe `VALID_AUTHENTICATED`, `VALID_HASH_CHAIN_ONLY` (`HMAC check: SKIPPED`) oder `INVALID_OR_TAMPERED`. |
| **4.4 / P1** | SHA-256-Nachauflösung nutzt nur Pfad/Größe/Zeit | **Behoben** | `service/main.cpp`: `sha_cache`-Schlüssel bindet `dwVolumeSerialNumber`, `nFileIndexHigh`, `nFileIndexLow`, Größe und `mtime` via `GetFileInformationByHandle`. |
| **4.5 / P1** | Quarantäne prüft `expected_sha256_hex` nicht gegen Live-Hash vor WAL & Move | **Behoben** | `enforcement/enforcement_engine.cpp` + `service/main.cpp`: optionaler `expected_sha256_hex`-Abgleich; bricht bei Abweichung mit `FailedIdentityMismatch` ab. |
| **4.6 / P1** | `ProcessIdentity` akzeptiert `creation_time_ft == 0` | **Behoben** | `core/sentinel_types.hpp`: `matches_strict(...)` erzwingt `pid != 0` und beidseitig `creation_time_ft != 0`. In `suspend_process` und `resume_process` (selber `HANDLE`) verankert. |
| **4.7 / P1** | Doppelte Suspendierung & fehlendes Rollback bei Quarantänefehler | **Behoben** | Idempotentes `suspend_process(...)`; sofortiges `enforcer.resume_process(req.pid)` in `service/main.cpp`, falls `quarantine_file(...)` nach Suspendierung fehlschlägt. |
| **4.8 / P1** | ECDSA-Anti-Rollback ignoriert Schreibfehler / beschädigte Zustandsdatei | **Behoben** | `config/network_policy.cpp`: strikt Fail-Closed bei fehlgeschlagenem `atomic_write_text` und korrupter `rollback_state_path`. |
| **PIN-02 / P1** | Off-Host-Pin ohne unabhängige HMAC-Prüfung (inkl. Bug `CP2|`-Präfix & Whitespace-JSON-Parsing) | **Behoben** | `EvidenceVault::verify_offhost_pin(...)` implementiert, `CP2|`-Payload an `create_checkpoint()` angeglichen, `extract_json_*` whitespace-tolerant gemacht. |
| **Fleet / P1** | `fleet_status.ps1` markiert veraltete Endpoints pauschal als `ONLINE` | **Behoben** | Parameter `-StaleSeconds 60` hinzugefügt → `STALE_OFFLINE`. |
| **CMake / P1** | Hartkodierte `H:/AI_Secure/...`-Pfade brechen CI | **Behoben** | `AI_SHIELD_DIR`, `TATARUS_DIR`, `OPENCL_INC_DIR` als konfigurierbare `CACHE PATH`-Variablen mit klarer `FATAL_ERROR`-Diagnose. |
| **GUI / P2** | RAM-Kennzeichnung & doppelte Service-Zählung im Fallback | **Behoben** | `gui/main.cpp`: als `WS` beschriftet; Service-Doppelzählung im Nicht-Admin-Fallback entfernt. |

---

## 2. Automatisierte Testergebnisse (alle lokal ausgeführt)

| Testsuite | Ergebnis | Details |
|---|---|---|
| **`na_ais_tests.exe`** | **PASS = 71 / 71** (`FAIL = 0`) | Inkl. neuer Audit-Regressionstests: `PIN-02`, `PID-STRICT-01`, `ROT-01`, `ROT-02`, `QTN-01`, `POL-01` sowie `SENT-A01..A10b` (OpenCL GPU `gfx1034`, `diff=6.5603e-09`). |
| **`na_ais_vi_suite.exe`** | **PASS = 12 / 12** (`FAIL = 0`) | 100 Neustarts + 10.001 Events, Key-Rotation, PID-Reuse, Transaktions-Quarantäne, Restore, Parallelität (`4x250=1.000`). |
| **`na_ais_real_e2e.exe`** | **PASS** | Live-Loopback (`127.0.0.1:59594`), `PolicyGate → BlockNetwork`, Evidence Vault, Quarantäne-WAL (`RECOVERY_REQUIRED`). |
| **`na_ais_collector.exe --self-test`** | **PASS** | `valid_env=1(OK)`, `replay_blocked=1(REPLAY_OR_SEQUENCE_REGRESSION)`, `bad_hmac_blocked=1(HMAC_AUTHENTICATION_FAILED)`. |
| **`tatarus_sdk_integration_test.exe`** | **PASS** | `obs=2 | pred=2 | benign=1 | violations=1 | sleep_cycles=1 | snapshot_roundtrip=OK`. |
| **`na_ais_watchdog_crash_test.exe`** | **PASS = 4 / 4** (`FAIL = 0`) | `WD-CRASH-01..04` (Crash-Recovery, Tampered HMAC, unauthentifizierte Legacy-Zeile, PID-Reuse-Schutz). |
| **`na_ais_verify.exe` (Live-Vault ohne Key)** | **VALID_HASH_CHAIN_ONLY** | `Records checked: 15827`, `Sequence gaps: 0`, `Hash mismatches: 0`, `HMAC check: SKIPPED (no key provided; chain-only check)`. |
| **168h-Soak-Test (`SOAK-01`)** | *Ausgelassen* | Auf Wunsch des Nutzers nicht gestartet (`testlab/RUN_SOAK_168H.ps1`). |

---

## 3. Offen / Extern (lokal nicht erzwingbar)

- **168h-Soak-Test (`SOAK-01`)**: erfordert 7 echte Tage Laufzeit.
- **Öffentliches CA-Code-Signing-Zertifikat**: aktuell lokal selbst-signiert (`CN=Ralf Krümmel, O=KR Research Labs, C=DE`).
- **WHQL-Kernel-Treiber**: erfordert Microsoft-HLK/Hardware-Dev-Center-Zertifizierung.
- **Unabhängige Linux/Windows-CI-Abhängigkeiten**: externe Repositories (`AI-Shield`, `TATARUS-Research`, `CC_OpenCl_Enterprise`) müssen im CI-Workflow bereitgestellt bzw. per `CMake`-Cache-Variable gemountet werden.

---

## 4. Release-Artefakte

- Installer: `release/NA-AIS-1.9.1-x64.msi` (signiert)
- Prüfsummen: `release/RELEASE_SHA256SUMS_NA_AIS_v191.txt`
- Upgrade im Administrator-PowerShell:
  ```powershell
  powershell -ExecutionPolicy Bypass -File H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\INSTALL_SENTINEL.ps1 -Mode Protect
  ```
