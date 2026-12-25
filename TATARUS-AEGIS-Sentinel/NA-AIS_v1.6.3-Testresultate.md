# NA-AIS v1.6.3 – Cryptographic Trust Separation: Testresultate

**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**System:** Windows 11 x64 (`MSVC`, Release-Build, CMake `x64`)  
**MSI-Paket:** `release/NA-AIS-1.6.3-x64.msi` (`1,35 MB`)  
**SHA-256 (MSI):** `a5a9a1e47c325a9450ee2e6e022449c99057283ab2f7bdb36064783fe1ea8c83` *(gespeichert in `release/RELEASE_SHA256SUMS_NA_AIS_v163.txt`)*  

---

## 1. Änderung in v1.6.3

- **Collector-Health-Fix (`service/main.cpp`):**
  - Ersetzt das `0 ms`-Polling (`WaitNamedPipeW(..., 0)`) durch **`WaitNamedPipeW(..., 50)`**.
  - Führt ein monotones **`last_collector_ok_ms`** (`GetTickCount64()`) mit einem **5-Sekunden-Grace-Window** nach dem letzten erfolgreichen `forward_authenticated_envelope(...)`-Versand bzw. Pipe-Check ein.
  - Wirkung: Kurze Pipe-Belegung führt nicht mehr zu falschem `collector_online: false` im `live_state.json`-Snapshot; ein echter Ausfall des Collectors (> 5 s) wird weiterhin ehrlich als `false` gemeldet.
- **Versionsanhebung auf `1.6.3`** in:
  - `core/sentinel_version.hpp`
  - `CMakeLists.txt`
  - `installer/Product.wxs`
  - `installer/BUILD_MSI.ps1`
  - `installer/INSTALL_SENTINEL.ps1`
  - `gui/main.cpp`

---

## 2. Automatisierte Testsuiten (`build\Release\`, v1.6.3)

| Testsuite | Ergebnis | Exit-Code | Wichtige Messwerte |
|---|---|---:|---|
| `na_ais_tests.exe` | **`55 / 55 PASS`** | `0` | Inkl. `ECDSA-01` bis `ECDSA-08` & `Mycelia OpenCL GPU (gfx1034)` (`gpu_mean=0.150846`, `cpu_mean=0.150846`, `diff=6.5603e-09`) |
| `na_ais_vi_suite.exe` | **`12 / 12 PASS`** | `0` | `100` Restarts / `10.001` Events, Vault-Korruptionsschutz, `VI-A04` PID-Reuse-Schutz, Transactional Quarantine, paralleler Vault (`4×250=1.000`) |
| `na_ais_real_e2e.exe` | **`PASS`** | `0` | Reale Loopback-TCP-Erfassung (`127.0.0.1:64667`) → automatisches `BlockNetwork` → Evidence Vault + Quarantine-WAL-Recovery |
| `na_ais_collector.exe --self-test` | **`PASS`** | `0` | `valid_env=1(OK)`, `replay_blocked=1(REPLAY_OR_SEQUENCE_REGRESSION)`, `bad_hmac_blocked=1(HMAC_AUTHENTICATION_FAILED)` |
| `tatarus_sdk_integration_test.exe` | **`PASS`** | `0` | `obs=2`, `pred=2`, `benign=1`, `violations=1`, `sleep_cycles=1`, `wm=1`, `mind_step=2`, `cortex=LOCAL_ZERO_LLM_SHADOW_READY`, `snapshot_roundtrip=OK` |

---

## 3. Live-Installation & Verifikation (`v1.6.3.0`)

- **Registry-Version:** `1.6.3.0` (`NA-AIS (Neurobiologically Inspired Adaptive Artificial Immune System)`)
- **Dienste:** `NaAisService`, `NaAisCollector`, `NaAisWatchdog`, `sysmon64` *(alle `Running` / `Automatic`)*
- **System-Tray:** `na_ais_gui.exe` aktiv (`PID 5592`, ~`9,5 MiB` RAM)
- **ECDSA-Policy:** `VALID_AUTHENTICATED` (`version=1`, `key_id=0c9a1c37ba8d6493`, `4` Ports, `0` IPs)
- **Live-Vault (`na_ais_verify.exe`):** **`VALID`** (`37.594` Records geprüft, **`0` Sequence gaps**, **`0` Hash mismatches**, **`0` HMAC mismatches**)

### Live-Telemetrie (`C:\ProgramData\NA-AIS\runtime\live_state.json`)

| Messgröße | Wert |
|---|---|
| `version` | `1.6.3 (Cryptographic Trust Separation)` |
| `mode` | **`Protect`** |
| `immune_state` | `S4_CONTAINMENT` |
| `tick` | `209` |
| `working_set` (RAM) | `22.032 KB` (**`21,52 MiB`**) |
| `policy_status` | **`VALID_AUTHENTICATED`** |
| `collector_online` | **`True`** *(mit `v1.6.3`-Fix: `WaitNamedPipeW(..., 50)` + `5000 ms` Grace-Window)* |
| `evidence_vault` | `records=37564`, `kgen=1`, `status=OK`, `write_errors=0`, `checkpoint_errors=0` |
| `etw_sensor` | `ACTIVE` (`events=17`) |
| `sysmon_sensor` | `ACTIVE` (`events=1194`, `dropped=0`) |
| `sensor_fusion` | `polling_events=255`, `sysmon_events=1194`, `fusion_dropped=0` |
| `sensor_health_summary` | **`active=7`, `degraded=0`, `unavailable=0`, `all_ok=true`** |
