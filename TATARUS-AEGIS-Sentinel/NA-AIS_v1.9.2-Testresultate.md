# NA-AIS v1.9.2 — Testresultate & Härtungsbericht

**Release:** `NA-AIS v1.9.2` (*Forensic Chain & Handle Hardening*)  
**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**Zielplattform:** Windows 11 x64 (`MSVC /W4 /WX`, Release, 0 Warnungen)  
**Hinweis:** Der **168h-Langzeit-Soak-Test** (`SOAK-01`) wurde wie angefordert **nicht** ausgeführt.

---

## 1. Behobene Punkte aus dem Nach-Audit v1.9.1 → v1.9.2

| # | Audit-Forderung | Status | Umsetzung |
|---|---|---|---|
| **1** | Vollständige Prüfung aller Archivsegmente inkl. fehlender Dateien | **Umgesetzt** | `forensics/evidence_vault.hpp/.cpp`: `verify_segment_chain` & `verify_segment_chain_with_keys` folgen `VAULT_ROTATION_ANCHOR` rückwärts über alle Segmente, prüfen `prev_seq`/`prev_head` gegen das tatsächliche Segmentende und erkennen `MISSING_PREV_SEGMENT` sowie Zyklen. `tools/sentinel_verify.cpp` nutzt automatisch die vollständige Kettenprüfung. |
| **2** | Transaktionssichere Vault-Rotation mit Crash-Recovery | **Umgesetzt** | Vor `rename(vault_path_, seg_path)` wird ein dauerhaftes `<stem>.rotation.intent` geflusht und erst nach erfolgreichem `FlushFileBuffers` des `VAULT_ROTATION_ANCHOR` entfernt. Beim Neustart sperrt ein verwaistes `.rotation.intent` ohne aktives Vault in `CorruptedPreserved` (`INCOMPLETE_ROTATION`). |
| **3** | Durchgehend handlegebundene Datei-Quarantäne & File-ID-Trust-Cache | **Umgesetzt** | `enforcement/enforcement_engine.cpp`: öffnet Zieldatei mit `GENERIC_READ | DELETE` und `FILE_SHARE_READ` (blockiert parallele Writer/Deleter), berechnet SHA-256 per `BCrypt` direkt auf demselben `HANDLE`, schreibt WAL `INTENT` und verschiebt via `SetFileInformationByHandle(FileRenameInfo)` auf **demselben Handle** (Fallback `MoveFileExW` nur bei `ERROR_NOT_SAME_DEVICE`). `sensors/sysmon_bridge.cpp`: `path_trust_cache_` nutzt jetzt `path|vol_serial|file_index|size|mtime`. |
| **4** | Recovery-Absicherung bei temporär unzugänglichen Prozessen | **Umgesetzt** | `watchdog/main.cpp`: entfernt Ledger-Einträge nur noch bei bestätigtem Prozessende (`ERROR_INVALID_PARAMETER`) oder PID-Reuse. Bei temporären `OpenProcess`-Fehlern bleibt der Eintrag erhalten (`KEEP_TRANSIENT_INACCESSIBLE`). |
| **5** | Authentifizierter Policy-Anti-Rollback-Zustand | **Umgesetzt** | `config/network_policy.cpp`: schützt die gespeicherte Mindestversion mit Windows DPAPI (`CRYPTPROTECT_LOCAL_MACHINE`, Präfix `DPAPI-V1:`), prüft das dauerhafte Schreiben und lehnt manipulierte/korrupte Zustandsdateien Fail-Closed ab. |
| **6** | GitHub-CI-Workflow | **Teilweise** | `na_ais_ci.yml` checkt nun `KR-Research-Labs/TATARUS-Research` automatisch aus und übergibt `-DTATARUS_DIR`. *Offen extern:* `AI-Shield` und die OpenCL-Header liegen noch nicht als öffentliches `KR-Research-Labs`-Repo vor. |

---

## 2. Automatisierte Testergebnisse

| Testsuite | Ergebnis | Details |
|---|---|---|
| **`na_ais_tests.exe`** | **PASS = 74 / 74** (`FAIL = 0`) | Neu: `ROT-03` (vollständige Multi-Segment-Prüfung), `ROT-04` (fehlende Archivdatei → `MISSING_PREV_SEGMENT`), `ROT-05` (verwaistes `.rotation.intent` → `INCOMPLETE_ROTATION`). |
| **`na_ais_vi_suite.exe`** | **PASS = 12 / 12** (`FAIL = 0`) | 100 Neustarts + 10.001 Events, Key-Rotation, PID-Reuse, Transaktions-Quarantäne, Restore, Parallelität. |
| **`na_ais_real_e2e.exe`** | **PASS** | Live-Loopback (`127.0.0.1:62006`), `PolicyGate → BlockNetwork`, Evidence Vault, Quarantäne-WAL. |
| **`na_ais_collector.exe --self-test`** | **PASS** | `valid_env=1(OK)`, `replay_blocked=1(REPLAY_OR_SEQUENCE_REGRESSION)`, `bad_hmac_blocked=1(HMAC_AUTHENTICATION_FAILED)`. |
| **`tatarus_sdk_integration_test.exe`** | **PASS** | `obs=2 | pred=2 | benign=1 | violations=1 | sleep_cycles=1 | snapshot_roundtrip=OK`. |
| **`na_ais_watchdog_crash_test.exe`** | **PASS = 4 / 4** (`FAIL = 0`) | `WD-CRASH-01..04`. |
| **`na_ais_verify.exe` (Live-Vault aus Altversion)** | **Befund bestätigt!** | `Segments checked: 2`, `Records checked: 608615`, `Sequence gaps: 0`, `Hash mismatches: 1`, `First error: SEGMENT_LINK_MISMATCH at vault_v2_seg_585400_1798222357270.jsonl (expected seq=585400, got 585399)` — der neue Verifier erkennt exakt den historischen Off-by-One-Rotationsanker der noch laufenden Altversion. |
| **168h-Soak-Test (`SOAK-01`)** | *Ausgelassen* | Auf Wunsch des Nutzers nicht ausgeführt. |

---

## 3. Release-Artefakte

- Installer: `release/NA-AIS-1.9.2-x64.msi` (signiert)
- Prüfsummen: `release/RELEASE_SHA256SUMS_NA_AIS_v192.txt`
- Upgrade lokal (Admin-PowerShell):
  ```powershell
  powershell -ExecutionPolicy Bypass -File H:\AI_Secure\TATARUS-AEGIS-Sentinel\installer\INSTALL_SENTINEL.ps1 -Mode Protect
  ```
