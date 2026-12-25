# NA-AIS 1.6.0 – Neurobiologically Inspired Adaptive Artificial Immune System for Windows: Aktuelle Testresultate

**Datum:** 2026-12-25 (Vollständiges Rebrand auf **NA-AIS**, inkl. Write-Ahead-HMAC-Ledger, `NaAisWatchdog`-SCM-Dienst & identitätsgebundener Kausalität)  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**System:** Windows 11 x64 (`MSVC`, `C++23`, `/W4 /WX`, 0 Warnungen)  
**Aktuelle MSI (`Observe` Default):** `release/NA-AIS-1.6.0-x64.msi` (`1,32 MB`, SHA-256 `683976f9a1d12f6b165521489c0eab788cbfe1e30c3c231e1e6556f74a5e8ae3`)  
**Dienste:** `NaAisService`, `NaAisCollector`, `NaAisWatchdog`  
**Früherer GitHub-Release-Stand:** `e673e5f` · `https://github.com/kruemmel-python/TATARUS-AEGIS-Sentinel/releases/tag/v1.6.0`

---

## 1. Automatisierte Testsuiten

| Testsuite | Ergebnis | Wichtige Messwerte |
|---|---|---|
| `tatarus_sdk_integration_test.exe` | **`PASS`** | `obs=2`, `pred=2`, `benign=1`, `violations=1`, `sleep_cycles=1`, `wm=1`, `mind_step=2`, `cortex=LOCAL_ZERO_LLM_SHADOW_READY`, `snapshot_roundtrip=OK` |
| `sentinel_tests.exe` | **`47 / 47 PASS`** | Inkl. `Mycelia OpenCL GPU (gfx1034)` (`diff=6.5603e-09`), `IMPACT-01/02`, `SYSMON-01a/b`, `SYSMON-02`, `SAFE-01`, `REG-01`, `TRUST-01`, `TRUST-SYNC-01`, `JIT-01`, `MULTISTAGE-01`, `VAULT-CP-01`, `CIRCUIT-01`, `RWX-DELTA-01`, `RWX-LIVE-01`, `EDGE-DEDUP-01`, `POLICY-AUTH-01`, `WATCHDOG-LEDGER-01`, `CAUSAL-ID-01` |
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

---

## 6. Nachtrag 2026-12-25: Allowlist-freie Kausalanalyse, Safety-Fix & Live-Verifikation

- **Prozessnamen-Allowlist entfernt:** `is_trusted_os_or_av_source(...)` in `sensors/sysmon_bridge.cpp` sowie die `csrss.exe`-Ausnahme bei `EID 8` in `installer/sysmon_sentinel_config.xml` wurden entfernt.
- **Gerichtete Kausalität & `CallTrace`-Prüfung:** `EID 10`/`EID 8` attributieren an den `source`-Prozess (`target_pid`, `causal_edge`); `UNKNOWN(...)`-Frames in `CallTrace` setzen `unbacked_calltrace=true` und `is_impact_evidence=true`.
- **Impact- vs. Capability-Gating:** Wiederholte Einzelsignale derselben Domäne deckeln in `immune/tatarus_immune_core.cpp` bei `S2_SUSPICION`; `S3_DEFENSE`/`S4_CONTAINMENT` erfordern Wirkungsnachweis oder ≥ 2 aktive Domänen.
- **Safety-Fix (`SAFE-01`):** `EID 23/26 FileDelete` werden nicht mehr als `SensorId::Tamper` / `MutationKind::recovery_tamper` an den Ransomware-Detektor übergeben; `EID 26` ist in `sysmon_sentinel_config.xml` standardmäßig aus.
- **Strukturelle Registry-Präzision (`REG-01`):** Unter `Services\` gelten nur `EID 13 (SetValue)` auf `\ImagePath`, `\ServiceDll`, `\Start`, `\FailureCommand` als Persistenz-Impact – keine `\State\`-, `\Diag\`- oder `Tcpip\Parameters`-`CreateKey`-Events.
- **Frische Live-Installation (`25.12.2026 06:50`, `Observe`-Modus):** Live **`trust=TRUSTED_PUBLISHER`** auf Sysmon-Events bestätigt (`OmenCommandCenterBackground.exe -> sentinel_gui.exe` / `Explorer.EXE`, `UnbackedCallTrace`), **`0×`** Registry-/Temp-/FileDelete-Fehlalarme, durchgehend `DRY_RUN_OBSERVE`.
- **Zustands-Delta, Live-Korrelation & Deduplizierung (`44/44`):** Live-Korrelation von Sysmon `EID 8`/`EID 10` (`target_pid`) in den RWX-Delta-Tracker (`record_external_mem_access` / `has_recent_external_mem_access`), dauerhafte Null-Baseline (`rwx_baselined_`) auch bei initial `0` RWX-Regionen (`RWX-LIVE-01`), ehrliche Meldung `Private RWX metadata unchanged: N` (nicht-kryptografischer FNV-1a-Fingerprint `fp=`, keine pauschale Behauptung unveränderter Speicherinhalte), `RWX-DELTA-01` sowie `EID 10`-Same-Edge-Deduplizierung im 5-s-Fenster (`EDGE-DEDUP-01`). Die Erkennungsarchitektur ist damit bereit zum Einfrieren.
- **Härtungspaket (41/41):** Gemeinsamer Offline-Trust-Verifier (`WinVerifyTrust` + `CryptCATAdmin`) für Sysmon **und** RWX-Polling (`TRUST-01`, `TRUST-SYNC-01`), speicherbereichsgenaue CLR/JIT-Validierung per `VirtualQueryEx` ohne Pauschalausnahme (`JIT-01`), atomare Checkpoints + Auto-Recovery + `dwServiceSpecificExitCode` (`VAULT-CP-01`), Circuit-Breaker **inkl. automatischem Rollback** suspendierter Prozesse (`CIRCUIT-01`), Multi-Stage-Kill-Chain (`MULTISTAGE-01`) sowie `installer/SIGN_BINARIES.ps1`.
- **Betriebshärtung & Validierung (2026-12-25, `46/46 PASS`):**
  1. **Unabhängiger externer Recovery-Watchdog (`sentinel_watchdog.exe`):** Überwacht `service_heartbeat.txt` und `quarantine/suspended_ledger.tsv`, prüft `PID + creation_time_ft` gegen PID-Reuse und hebt hängengebliebene Suspendierungen bei Dienstausfall/Stale-Heartbeat automatisch per `NtResumeProcess` auf (`WATCHDOG-LEDGER-01` + isolierter Recovery-Test auf PID `20976` **`PASS`**).
  2. **Verpflichtend authentifizierte Enforcement-Policy (Fail-Closed):** In `Protect`/`Containment` lehnt `load_network_policy(..., require_authenticated=true)` unsignierte oder manipulierte Policies strikt ab (`POLICY-AUTH-01`) und stuft automatisch in den sicheren `Observe`-Modus zurück (`FAIL_CLOSED_OBSERVE:INVALID_OR_TAMPERED`).
  3. **Isolierte `Protect`-Validierung (`testlab/RUN_ISOLATED_PROTECT_VALIDATION.ps1`):** **`4 / 4 PASS`** (Fail-Closed-Downgrade, signierte Policy `VALID_AUTHENTICATED` im `Protect`-Modus, `sentinel_real_e2e.exe`, `sentinel_watchdog.exe --once`). Bericht: `VALIDATION/isolated_protect/isolated_protect_validation_20261225_072114.json`.
  4. **168-Stunden-Soak-Test-Harness (`testlab/RUN_SOAK_168H.ps1`):** Reproduzierbarer Runner implementiert; **15-s-Live-Baseline** erfolgreich (`tick=742`, `RAM=23468 KB`, `drops=0`, `errors=0`), **vollständiger 168h-Lauf ehrlich noch `NOT_RUN`**.
