# NA-AIS v1.9.3 — Testresultate & Audit-Matrix

**Release:** `NA-AIS v1.9.3` (*Security, Forensic Integrity & Reproducible Release*)  
**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**Zielplattform:** Windows 11 x64 (`MSVC /W4 /WX`, C++23, Release, **0 Warnungen**)  
**Ausgangsstand:** `cd4efedaaebae6d6041dd1b0ecebfb1fe387366e` (GitHub Actions Run `51833536231`: **success**)  
**Langzeittest (`SOAK-01`):** **`NOT_RUN_BY_REQUEST`** (ausdrücklich nicht ausgeführt)

---

## 1. Audit-Matrix (Kernbefunde → Fix → Nachweis)

| Bereich | Status | Umsetzung / Datei | Test-Nachweis |
|---|---|---|---|
| Dienststart prüft vollständige Vault-Segmentkette | **FIXED** | `forensics/evidence_vault.cpp` (`open_persistent` ruft `verify_segment_chain_with_keys`) | `VAULT-01` (PASS) |
| Checkpoint Head-Hash-Vergleich bei gleicher Sequenz | **FIXED** | `forensics/evidence_vault.cpp` (`open_persistent`) | `VAULT-02` (PASS) |
| Path-Traversal / unsicherer Archivname im Rotationsanker | **FIXED** | `forensics/evidence_vault.cpp` (`is_safe_segment_filename`, `anchor.seq == prev_seq + 1`, `anchor.prev == prev_head`) | `VAULT-03` (PASS) |
| Crash-sichere Vault-Rotation mit `.rotation.intent` | **FIXED** | `forensics/evidence_vault.cpp` (`append` / `open_persistent`) | `ROT-01..05` (PASS) |
| Collector authentifiziertes Duplex-ACK nach `FlushFileBuffers` | **FIXED** | `collector/main.cpp` + `service/main.cpp` (`PIPE_ACCESS_DUPLEX`, `PIPE_REJECT_REMOTE_CLIENTS`, `ACK\|<seq>\|OK\|<hmac>`, atomares `collector_seq.state`) | `na_ais_collector --self-test` (PASS) |
| Handlegebundene Quarantäne (ohne unsicheren Cross-Volume-Fallback) & `ReadFile`-Fehlerprüfung | **FIXED** | `enforcement/enforcement_engine.cpp` (`FILE_SHARE_READ`, `BCrypt` inline, `SetFileInformationByHandle(FileRenameInfo)`, `CROSS_VOLUME_NOT_SUPPORTED`) | `QTN-01`, `VI-A05` (PASS) |
| Explizite Restore-Policy + `RESTORE_INTENT` WAL | **FIXED** | `enforcement/enforcement_engine.cpp` + `service/main.cpp` (`q_manifest_ok && mode != Containment`) | `REST-01`, `VI-A06` (PASS) |
| ControlPipe `PIPE_REJECT_REMOTE_CLIENTS` + Fail-Closed SDDL + `PING`/`RESUME` | **FIXED** | `service/control_pipe.cpp` | `IPC-01..05` (PASS) |
| Watchdog behält Ledger bei temporären `OpenProcess`-Fehlern | **FIXED** | `watchdog/main.cpp` (`KEEP_TRANSIENT_INACCESSIBLE`) | `WD-CRASH-01..04` (PASS) |
| DPAPI-geschützter Policy-Anti-Rollback-Zustand | **FIXED** | `config/network_policy.cpp` (`DPAPI-V1:`, `CRYPTPROTECT_LOCAL_MACHINE`) | `POL-01` (PASS) |
| File-ID-gebundener Sysmon-Trust-Cache | **FIXED** | `sensors/sysmon_bridge.cpp` (`path\|vol_serial\|file_index\|size\|mtime`) | `TRUST-01`, `TRUST-SYNC-01` (PASS) |
| Fleet-Freshness & Clock-Skew | **FIXED** | `tools/fleet_status.ps1` (`ONLINE`, `STALE_OFFLINE`, `FUTURE_CLOCK_SKEW`, `UNAUTHENTICATED_LOCAL_JSON`) | Script-Prüfung |
| Reproduzierbare CI-Abhängigkeiten & Pinning | **FIXED** | `.github/workflows/na_ais_ci.yml` (`TATARUS-Research` gepinnt auf `399f7ceae98c94a5b98337b4cf2cf74923813c36`), `VALIDATION/DEPENDENCY_LOCK.json` | GitHub Actions Run |
| 168h-Langzeit-Soak-Test (`SOAK-01`) | **`NOT_RUN_BY_REQUEST`** | Nicht gestartet | Ausdrücklich abgewählt |
| Öffentliches CA-Code-Signing / WHQL | **EXTERNAL / NICHT VORHANDEN** | Selbst-signiertes Zertifikat (`CN=Ralf Krümmel, O=KR Research Labs, C=DE`) | Signaturprüfung |

---

## 2. Lokale Testergebnisse (`TEMP/TMP=H:\AI_Secure\tmp`)

| Suite | Exitcode | Dauer | Ergebnis |
|---|---|---|---|
| `na_ais_tests.exe` | `0` | `7029 ms` | **PASS = 79 / 79** (`FAIL = 0`) |
| `na_ais_vi_suite.exe` | `0` | `14227 ms` | **PASS = 12 / 12** (`FAIL = 0`) |
| `na_ais_real_e2e.exe` | `0` | `3475 ms` | **PASS** (Loopback `127.0.0.1:53516`) |
| `na_ais_collector.exe --self-test` | `0` | `7444 ms` | **PASS** (Valid/Replay/Bad-HMAC) |
| `tatarus_sdk_integration_test.exe` | `0` | `920 ms` | **PASS** (`snapshot_roundtrip=OK`) |
| `na_ais_watchdog_crash_test.exe` | `0` | `2148 ms` | **PASS = 4 / 4** (`FAIL = 0`) |
| `SOAK-01` (168h) | — | — | **`NOT_RUN_BY_REQUEST`** |

---

## 3. Grenzen & Hinweise

- **Kein Langzeittest** (`SOAK-01` ausdrücklich nicht ausgeführt).
- **Selbst-signiertes Authenticode-Zertifikat** (keine öffentliche OV/EV-CA, kein WHQL-Kernel-Treiber).
- **User-Mode-Architektur:** Microsoft Defender, UAC, Secure Boot und HVCI bleiben unangetastet; kein Schutzversprechen gegen vollständige Kernel-/SYSTEM-/Admin-Kompromittierung.
- **Historischer Alt-Vault (v1.9.0):** Ein ggf. auf einem Bestandssystem existierender v1.9.0-Rotationsanker mit Off-by-One (`prev_seq` um 1 zu hoch) wird vom neuen `na_ais_verify.exe` weiterhin **ehrlich als `SEGMENT_LINK_MISMATCH`** gemeldet und niemals stillschweigend umgeschrieben.

---

## 4. Upgrade-Anleitung (lokal, Admin-PowerShell, Standard = `Observe`)

```powershell
powershell -ExecutionPolicy Bypass -File H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\INSTALL_SENTINEL.ps1 -Mode Observe
```
Für `Protect` nur mit gültiger ECDSA-signierter Policy und verifizierter Watchdog-Bereitschaft:
```powershell
powershell -ExecutionPolicy Bypass -File H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\INSTALL_SENTINEL.ps1 -Mode Protect
```
