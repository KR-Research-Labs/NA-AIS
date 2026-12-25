# NA-AIS v1.7.0 – Interactive Control Plane: Testresultate

**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**System:** Windows 11 x64 (`MSVC`, `/W4 /WX`, 0 Warnungen, Release-Build `x64`)  
**MSI-Paket:** `release/NA-AIS-1.7.0-x64.msi` (`1,38 MB`)  
**SHA-256 (MSI):** `03e95f0d2e2c3f9f1d3f661fa71d1c169a86a454ae10b8e7e2a05174d3dfaacc` *(verifiziert in `release/RELEASE_SHA256SUMS_NA_AIS_v170.txt`)*  

---

## 1. Neue Funktionen in v1.7.0

1. **Persistente, HMAC-gesicherte UI-Allowlist (`policy/ui_allowlist.hpp/.cpp`):**
   - Gespeichert unter `C:\ProgramData\NA-AIS\config\ui_allowlist.json` (+ `.hmac`-Sidecar mit aktivem `KeyManager`-Schlüssel).
   - Strikte Bindung an **`SHA-256 + normalisierten Pfad`** (niemals nur Prozessname).
   - Fail-closed bei fehlender oder manipulierter Signatur.
2. **Admin-only Named-Pipe-IPC (`service/control_pipe.hpp/.cpp`):**
   - Pipe **`\\.\pipe\NaAisControl`** mit restriktiver SDDL `D:P(A;;GA;;;SY)(A;;GA;;;BA)` (ausschließlich `SYSTEM` und `Administratoren`).
   - Striktes Zeilenprotokoll (`ALLOW`, `QUARANTINE`, `REMOVE`, `RESUME`, `PING`), lehnt Pfad-Traversal (`..`), ungültige Hashes und geschützte Windows-/NA-AIS-Systemprozesse hart ab.
3. **Service- & Audit-Integration (`service/main.cpp`):**
   - Jede UI-Entscheidung wird unveränderlich in `vault_v2.jsonl` als `UI_CONTROL_ACTION` protokolliert.
   - `recent_assessments` in `live_state.json` exportiert nun zusätzlich `path` und `sha256`.
   - Dauerhaft freigegebene `(sha256, path)`-Einträge werden auch nach Dienst-Neustarts als `ALLOW` / `S1_ORIENTATION` bewertet.
4. **GUI-Dialog „Funde verwalten…“ (`gui/main.cpp`):**
   - Aktions-Buttons: **`Freigeben (SHA-256 + Pfad)`**, **`Quarantäne`**, **`Entfernen…`** (mit Sicherheitsabfrage).
   - Zeigt klares Feedback bei Erfolg/Fehler bzw. Hinweis auf erforderliche Administratorrechte.

---

## 2. Automatisierte Testsuiten (alle `EXIT=0`)

| Testsuite | Ergebnis | Wichtige Messwerte |
|---|---|---|
| `na_ais_tests.exe` | **`60 / 60 PASS`** | Alle 55 bisherigen Tests + **`ALLOW-01..03` & `IPC-01..02`**; `Mycelia OpenCL GPU (gfx1034)` (`diff=6.5603e-09`) |
| `na_ais_vi_suite.exe` | **`12 / 12 PASS`** | `100` Restarts / `10.001` Events, Vault-Korruptionsschutz, `VI-A04` PID-Reuse-Schutz, Transactional Quarantine, paralleler Vault (`4×250=1.000`) |
| `na_ais_real_e2e.exe` | **`PASS`** | Reale Loopback-TCP-Erfassung (`127.0.0.1:49193`) → automatisches `BlockNetwork` → Evidence Vault + Quarantine-WAL-Recovery |
| `na_ais_collector.exe --self-test` | **`PASS`** | `valid_env=1(OK)`, `replay_blocked=1(REPLAY_OR_SEQUENCE_REGRESSION)`, `bad_hmac_blocked=1(HMAC_AUTHENTICATION_FAILED)` |
| `tatarus_sdk_integration_test.exe` | **`PASS`** | `obs=2`, `pred=2`, `benign=1`, `violations=1`, `sleep_cycles=1`, `wm=1`, `mind_step=2`, `cortex=LOCAL_ZERO_LLM_SHADOW_READY`, `snapshot_roundtrip=OK` |

### Neue Unit-Tests in v1.7.0

| Test-ID | Beschreibung | Ergebnis |
|---|---|---|
| `ALLOW-01` | Persistente Allowlist speichert/lädt mit HMAC-Authentifizierung & Pfad-Normalisierung | **`PASS`** |
| `ALLOW-02` | Strikte `SHA-256 + Pfad`-Bindung lehnt fremden Hash, fremden Pfad und kurze Hashes ab | **`PASS`** |
| `ALLOW-03` | Manipulierte `ui_allowlist.json` schlägt unter HMAC-Prüfung fail-closed fehl | **`PASS`** |
| `IPC-01` | `ControlPipe`-Parser erzwingt 64-Hex-SHA-256, blockt Traversal (`..`) und kritische Systemprozesse (`lsass.exe`) | **`PASS`** |
| `IPC-02` | `ControlPipe`-SDDL beschränkt Zugriff strikt auf `SYSTEM (SY)` und `Administratoren (BA)` | **`PASS`** |

---

## 3. Live-Installation & Verifikation (`v1.7.0.0`)

- **Registry-Version:** `1.7.0.0` (`NA-AIS (Neurobiologically Inspired Adaptive Artificial Immune System)`)
- **Dienste:** `NaAisService`, `NaAisCollector`, `NaAisWatchdog`, `sysmon64` *(alle `Running` / `Automatic`)*
- **Aktive Named Pipes:** `\\.\pipe\NaAisControl` & `\\.\pipe\NaAisCollector`
- **ECDSA-Policy:** `VALID_AUTHENTICATED` (`version=1`, `key_id=0c9a1c37ba8d6493`, `4` Ports, `0` IPs)
- **Live-Vault (`na_ais_verify.exe`):** **`VALID`** (`68.150` Records geprüft, **`0` Sequence gaps**, **`0` Hash mismatches**, **`0` HMAC mismatches**)

### Live-Telemetrie (`C:\ProgramData\NA-AIS\runtime\live_state.json`)

| Messgröße | Wert |
|---|---|
| `version` | `1.7.0 (Interactive Control Plane)` |
| `mode` | **`Protect`** |
| `immune_state` | `S3_DEFENSE` |
| `tick` | `112` |
| `working_set` (RAM) | `21.056 KB` (**`20,56 MiB`**) |
| `policy_status` | **`VALID_AUTHENTICATED`** |
| `collector_online` | **`True`** |
| `evidence_vault` | `records=68083`, `kgen=1`, `status=OK`, `write_errors=0`, `checkpoint_errors=0` |
| `etw_sensor` | `ACTIVE` (`events=19`) |
| `sysmon_sensor` | `ACTIVE` (`events=699`, `dropped=0`) |
| `sensor_fusion` | `polling_events=149`, `sysmon_events=699`, `fusion_dropped=0` |
| `sensor_health_summary` | **`active=7`, `degraded=0`, `unavailable=0`, `all_ok=true`** |
| `recent_assessments` mit `path + sha256` | **`20 / 32`** |
