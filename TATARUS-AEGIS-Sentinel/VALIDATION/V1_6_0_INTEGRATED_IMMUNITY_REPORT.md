# NA-AIS 1.6.0 – Neurobiologically Inspired Adaptive Artificial Immune System for Windows (Abnahmebericht)

**Datum:** 2026-12-25 (Vollständiges technisches Rebrand auf **NA-AIS**)  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**Zielplattform:** Windows 11 x64 (`C++23`, MSVC `/W4 /WX`, 0 Warnungen)  
**Aktuelle MSI (`Observe` Default):** `release/NA-AIS-1.6.0-x64.msi` (`1,32 MB`, SHA-256 `683976f9a1d12f6b165521489c0eab788cbfe1e30c3c231e1e6556f74a5e8ae3`)  
**Dienste:** `NaAisService`, `NaAisCollector`, `NaAisWatchdog`  
**GitHub-Release:** `https://github.com/kruemmel-python/TATARUS-AEGIS-Sentinel/releases/tag/v1.6.0`

---

## 1. Architektur-Integration (`TATARUS-Research` SDK v4.0.0)

Version 1.6.0 ersetzt die frühere Einzeldatei-Einbindung durch die **vollständige offizielle `TATARUS-Research` SDK-v4.0.0-Integration** per `add_subdirectory(...)` (ohne Änderungen an `TATARUS-Research`):

- `tatarus_neurobiology` (`PersistentNervousSystem`, Physiologie, Plastizität, Prospektion, Identität)
- `tatarus_organism` (`NERVUS`, `SyntheticOrganism`)
- `tatarus4_sdk` (`RobotMind`, `IMAGINATIO`, `Cartography`)
- `tatarus4_cortex` (`CortexOrchestrator` Phase 11–15, `TACMR`, Executive, Metacognition, Record/Replay)
- Neuer Domain-Adapter: [`immune/tatarus_sdk_adapter.hpp`](../immune/tatarus_sdk_adapter.hpp) / [`immune/tatarus_sdk_adapter.cpp`](../immune/tatarus_sdk_adapter.cpp) (`local zero-LLM Shadow Mode`, `shadow_only: true`, max. `4` Beobachtungen/Tick für niedrige Live-Latenz).

---

## 2. Automatisierte Regressionstests (alle `PASS`)

| Testsuite | Ergebnis |
|---|---|
| `tatarus_sdk_integration_test` | **`PASS`** (`obs=2`, `pred=2`, `benign=1`, `violations=1`, `sleep_cycles=1`, `wm=1`, `snapshot_roundtrip=OK`) |
| `sentinel_tests` | **`47 / 47 PASS`** (inkl. `OpenCL GPU gfx1034`, `IMPACT-01/02`, `SYSMON-01/02`, `SAFE-01`, `REG-01`, `TRUST-01`, `TRUST-SYNC-01`, `JIT-01`, `MULTISTAGE-01`, `VAULT-CP-01`, `CIRCUIT-01`, `RWX-DELTA-01`, `RWX-LIVE-01`, `EDGE-DEDUP-01`, `POLICY-AUTH-01`, `WATCHDOG-LEDGER-01`, `CAUSAL-ID-01`) |
| `sentinel_vi_suite` | **`12 / 12 PASS`** |
| `sentinel_real_e2e` | **`PASS`** (reale Loopback-Erfassung → `BlockNetwork` + Vault-Prüfung + WAL-Recovery) |
| `sentinel_collector --self-test` | **`PASS`** |
| `SENTINEL-ATLAS --self-test` | **`9 / 9 PASS`** |

---

## 3. Praktische Live-Abnahme (`Protect`-Modus + `SENTINEL-ATLAS v1.5.0`)

Lauf: `run_1798148244_seed202612241400` (nach Prüfstandkorrektur von `SleepEx` in `atlas_target.cpp` und `wsl_rx_protect.py` in `TEST_PROTECT_FUSION_ADMIN.ps1`, bei **unverändertem** `sentinel_service.exe` SHA-256 `7d5a8faf32c6d99da7398719bbdcc2c696f73d12e265d083ec42cd8538d56798`):

| Kennzahl | Ergebnis |
|---|---|
| Live-Dienst `TatarusAegisSentinel` / `sysmon64` | `Running (Automatic)` |
| Sensorstatus (`sensor_health_summary`) | **`7/7 ACTIVE`** (`degraded=0`, `unavailable=0`, `all_ok=true`) |
| `TATARUS SDK v4.0.0` (Shadow, Live) | `initialized=true`, `observations=506`, `predictions=506`, `sleep_cycles=11`, `SDK_Saved=true`, `TACMR_Saved=true` |
| `ATLAS`-Prozessszenarien beobachtet | **`10 / 10`** (inkl. `ATLAS-04`: `PROCESS_OBSERVED`, `329 ms`) |
| Harmlose Kontrollprozesse (`CTRL-01`..`03`) | **`3 / 3 PROCESS_OBSERVED_BENIGN`** (**0 Fehlalarme**) |
| `ATLAS-06` (`T1055`, Remote Thread) | **`THREAT_DETECTED`** (`recs=45`, `164 ms`) |
| `ATLAS-01` (`DLL`) / `ATLAS-03` (`Thread`) | **`TECHNIQUE_OBSERVED`** (`117 ms` / `235 ms`) |
| `ATLAS-09` & `ATLAS-10` (Ubuntu WSL2) | **`CROSS_OS_REFERENCE_CONFIRMED`** (`2048/2048 B` & `1024/1024 B`, `nonce_ok=true`) |
| Autonomer Firewall-Block (`TAS130_E_C_BCED_ED_50571`) | `probe1=true` (**Ubuntu quittiert `24 B`**) → `probe2=false` (`WSAEACCES`) |
| Evidence Vault & Checkpoints | `1.242` Datensätze, `FinalCheckpointOK=true`, `VaultWriteErrors=0`, `CheckpointErrors=0` |
| Arbeitsspeicher | **`18,30 MiB`** (`18.744 KB`) |
| Exit-Code | **`0`** |

---

## 4. Bekannte ehrliche Grenzen

- **Fail-Closed Policy & externer Watchdog umgesetzt:** `Protect`/`Containment` erzwingt ab sofort eine HMAC-signierte Policy (`FAIL_CLOSED_OBSERVE` bei fehlender/ungültiger Signatur, `POLICY-AUTH-01`), und `sentinel_watchdog.exe` hebt suspendierte Prozesse aus `quarantine/suspended_ledger.tsv` bei Dienstausfall/Stale-Heartbeat identitätsgebunden auf (`WATCHDOG-LEDGER-01`).
- **Isolierte `Protect`-Validierung (`RUN_ISOLATED_PROTECT_VALIDATION.ps1`):** **`4 / 4 PASS`**; **168h-Soak-Runner (`RUN_SOAK_168H.ps1`):** bereit inkl. 15-s-Baseline (`RAM=23468 KB`, `drops=0`, `errors=0`), echter 168h-Dauerlauf bleibt ehrlich **`NOT_RUN`**.
- Live-`EID 8/10` → RWX-Korrelation und dauerhafte Null-Baseline (`rwx_baselined_`) sind vollständig integriert (`RWX-LIVE-01`). Die Meldung `Private RWX metadata unchanged: N` bezieht sich ehrlich auf Metadaten (FNV-1a-Fingerprint `fp=` ist ein schneller Vergleichswert, kein kryptografischer Manipulationsnachweis).
- Das vollständige `TATARUS SDK v4.0.0` läuft im abgesicherten `Shadow`-Modus (`shadow_only: true`) und greift nicht direkt in destruktive Blockierungsentscheidungen ein.
- `ATLAS-04` wird zuverlässig als Prozess beobachtet, aber noch nicht als APC-Technik klassifiziert.
- Unsignierte Kernel-Treiber in der `KernelLab`-Edition werden durch Windows 11 DSE (`Error 577`) blockiert und nicht automatisch geladen.
