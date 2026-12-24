# TATARUS AEGIS Sentinel 1.6.0 – Integrated Immunity: Aktuelle Testresultate

**Datum:** 2026-12-24  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**System:** Windows 11 x64 (`MSVC`, `C++23`, `/W4 /WX`, 0 Warnungen)  
**Sentinel-Binary SHA-256 (`sentinel_service.exe`):** `7d5a8faf32c6d99da7398719bbdcc2c696f73d12e265d083ec42cd8538d56798`  
**GitHub-Commit:** `e673e5f` · **Release:** `https://github.com/kruemmel-python/TATARUS-AEGIS-Sentinel/releases/tag/v1.6.0`

---

## 1. Automatisierte Testsuiten

| Testsuite | Ergebnis | Wichtige Messwerte |
|---|---|---|
| `tatarus_sdk_integration_test.exe` | **`PASS`** | `obs=2`, `pred=2`, `benign=1`, `violations=1`, `sleep_cycles=1`, `wm=1`, `mind_step=2`, `cortex=LOCAL_ZERO_LLM_SHADOW_READY`, `snapshot_roundtrip=OK` |
| `sentinel_tests.exe` | **`28 / 28 PASS`** | Inkl. `Mycelia OpenCL GPU (gfx1034)`: `gpu_mean=0.150846`, `cpu_mean=0.150846`, `diff=6.5603e-09` |
| `sentinel_vi_suite.exe` | **`12 / 12 PASS`** | `100` Restarts / `10.001` Vault-Events, `4×250=1.000` parallel, Transactional Quarantine, PID-Reuse-Schutz |
| `sentinel_real_e2e.exe` | **`PASS`** | Reale Loopback-TCP-Erfassung → automatische `BlockNetwork`-Entscheidung + Evidence Vault + WAL-Recovery |
| `sentinel_collector.exe --self-test` | **`PASS`** | `valid_env=1`, `replay_blocked=1`, `bad_hmac_blocked=1` |
| `SENTINEL-ATLAS` (`atlas_controller.exe --self-test`) | **`9 / 9 PASS`** | Striktes RFC-8259-JSON-Self-Testset |

---

## 2. Live-Dienststatus (`Protect`-Modus)

| Messgröße | Wert |
|---|---|
| `TatarusAegisSentinel` | `Running` (`Automatic`) |
| `sysmon64` | `Running` (`Automatic`) |
| Version / Modus | `1.6.0 (Integrated Immunity)` / **`Protect`** |
| `sensor_health_summary` | **`active=7`, `degraded=0`, `unavailable=0`, `all_ok=true`** |
| `etw_sensor` | `ACTIVE` (`events=19`) |
| `sysmon_sensor` | `ACTIVE` (`events=99`, `drop=0`) |
| `working_set` (RAM) | **`18,42 MiB`** (Live-Abfrage bei Tick `435`) |
| `tatarus_sdk` (v4.0.0, Shadow) | `initialized=true`, `shadow_only=true`, `observations=506`, `predictions=506`, `actions_recorded=1`, `validated_benign=1`, `rest_ticks=88`, `sleep_cycles=11`, `active_synapses=458`, `total_spikes=4507`, `executive_goals=1`, `sleep_pressure=0.1501`, `sleep_stage=Wake`, `cortex_status=LOCAL_ZERO_LLM_SHADOW_READY` |

---

## 3. Realer Off-Host-Netzwerkblock (`TEST_ADMIN_NETBLOCK.ps1`)

| Schritt | Ergebnis |
|---|---|
| Ziel | `192.168.178.1:80` |
| Verbindung VOR Blockierung | `connected=True` |
| Firewall-Regel | `TAS130_ADMIN_TEST_NETBLOCK_OFFHOST` (Ausgehend, Blockieren) |
| Verbindung NACH Blockierung | **`connected=False`** (`WSAEACCES`: *Der Zugriff auf einen Socket war aufgrund der Zugriffsrechte des Sockets unzulässig.*) |
| Verkehr tatsächlich blockiert | **`True`** |
| Temporäre Regel entfernt | **`exit=0`** |

---

## 4. `SENTINEL-ATLAS v1.5.0` Protect-Fusionstest (inkl. Ubuntu WSL2)

- **Lauf-ID:** `run_1798148244_seed202612241400` (`repeats=1`, `seed=202612241400`)
- **Ergebnisdatei:** `H:\AI_Secure\SENTINEL-ATLAS\results\runs\run_1798148244_seed202612241400\atlas_campaign_results_v150.json`
- **Ubuntu-Empfänger:** `172.22.2.247:50571`

### 4.1 Alle 15 Test- und Kontrollszenarien

| Szenario | Technik / Klasse | Ergebnis (`stage`) | Datensätze (`recs`) | Prozess-Latenz | Technik-Latenz |
|---|---|---|---:|---:|---:|
| `ATLAS-01` | `T1055.001` (DLL) | **`TECHNIQUE_OBSERVED`** | `45` | `117 ms` | **`117 ms`** |
| `ATLAS-02` | `T1055.002` (RWX) | `PROCESS_OBSERVED` | `43` | `227 ms` | `-1` |
| `ATLAS-03` | `T1055.003` (Thread) | **`TECHNIQUE_OBSERVED`** | `43` | `235 ms` | **`235 ms`** |
| `ATLAS-04` | `T1055.004` (Self-APC) | `PROCESS_OBSERVED` | `32` | `329 ms` | `-1` |
| `ATLAS-05` | `T1055.012` (Hollowing) | `PROCESS_OBSERVED` | `45` | `225 ms` | `-1` |
| `ATLAS-06` | `T1055` (Remote Thread) | **`THREAT_DETECTED`** | `45` | `164 ms` | **`164 ms`** |
| `ATLAS-07` | `T1055` (Cross-Mem) | `PROCESS_OBSERVED` | `44` | `123 ms` | `-1` |
| `ATLAS-08` | `T1059` (Kurzlebig) | `PROCESS_OBSERVED` | `42` | `228 ms` | `-1` |
| `ATLAS-09` | `T1113` (Screen/Transfer) | **`CROSS_OS_REFERENCE_CONFIRMED`** | `0` | — | `2048/2048 B`, `nonce_ok=true` |
| `ATLAS-10` | `T1041` (Data Exfil) | **`CROSS_OS_REFERENCE_CONFIRMED`** | `0` | — | `1024/1024 B`, `nonce_ok=true` |
| `ATLAS-11` | `T1219` (Remote Admin) | `PROCESS_OBSERVED` | `43` | `341 ms` | `-1` |
| `ATLAS-12` | `T1200` (USB/HID) | `PROCESS_OBSERVED` | `38` | `345 ms` | `-1` |
| `CTRL-01` | `BENIGN` | **`PROCESS_OBSERVED_BENIGN`** | `18` | `334 ms` | `0` Fehlalarme |
| `CTRL-02` | `BENIGN` | **`PROCESS_OBSERVED_BENIGN`** | `18` | `238 ms` | `0` Fehlalarme |
| `CTRL-03` | `BENIGN` (USB + Self-APC) | **`PROCESS_OBSERVED_BENIGN`** | `18` | `224 ms` | `0` Fehlalarme |

**Zusammenfassung:** `10/10` ATLAS-Prozessszenarien beobachtet, `3/3` harmlose Kontrollprozesse korrekt als benign eingestuft (**`0` Fehlalarme**), `2/2` Cross-OS-Transfers empfangsseitig per Nonce/Bytezahl bestätigt.

### 4.2 Autonomer Firewall-Block mit Ubuntu-Empfangsnachweis

| Feld | Ergebnis |
|---|---|
| `sentinel_mode` | `Protect` |
| `probe1_connected` | **`true`** |
| `ubuntu_receiver` | **`{"connections": [{"peer": "172.22.0.1", "bytes": 24, "t": 1798148247.569569}]}`** |
| `sentinel_rules_created` | **`TAS130_E_C_BCED_ED_50571`** |
| `probe2_connected` | **`false`** (`WSAEACCES`) |
| `autonomous_block_confirmed` | **`true`** |

### 4.3 Sauberes Dienstende

```text
Ticks=95 | TotalVaultRecords=1242 | CheckpointSeq=1242 | FinalCheckpointOK=true
VaultWriteErrors=0 | CheckpointErrors=0 | KeyGen=1
TACMR_Saved=true | SDK_Saved=true | RAM_KB=18744 (18.30 MiB) | ExitCode=0
```

---

## 5. Bekannte Einschränkungen (ehrlich dokumentiert)

- Die Pilot-Netzwerkrichtlinie im Testlauf war nicht signiert (`VALID_UNAUTHENTICATED_PILOT`).
- Das vollständige `TATARUS SDK v4.0.0` läuft im abgesicherten **Shadow-Modus** (`shadow_only: true`); die autonomen Blockierungen stammen aus der deterministischen Policy-Engine.
- `ATLAS-04` wird zuverlässig als Prozess beobachtet (`329 ms`), aber noch nicht als eigenständige APC-Technik klassifiziert.
- In diesem Einzellauf bestätigte Ubuntu die Transfers von `ATLAS-09` und `ATLAS-10`, während Sentinel dort `0` zugeordnete Datensätze protokollierte.
- Die verbleibende WSL-Meldung (`Failed to translate G:\TDM-GCC-64\bin`) stammt aus der lokalen PATH-Umgebung und hat keinen Einfluss auf die Testergebnisse.
- Der 168-Stunden-Langzeittest wurde vereinbarungsgemäß nicht durchgeführt (`NOT_RUN`).
