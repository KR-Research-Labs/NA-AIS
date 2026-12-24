# SENTINEL-ATLAS v1.4.0 — Complete 12/12 Benign Stimulus & Causal Verification Report

**Entwickler:** Ralf Krümmel / KR Research Labs  
**Zielsystem:** `TATARUS-AEGIS-Sentinel` **v1.3.2** (nicht erhöht, Modus `Observe`, `--interval-ms 150`)  
**Sentinel-Binary SHA-256:** `1e78e20decdb964d6017f888c91d32df46b2395ffab892bfd108ac4a349d1380`  
**Finaler Sentinel-Snapshot SHA-256:** `3833153dc66360adaaa22dc059799bb21e08f7a21d2a0e0a10860e33b93e602c`  
**Ergebnisdatei:** [`results/atlas_campaign_results_v140.json`](file:///H:/AI_Secure/SENTINEL-ATLAS/results/atlas_campaign_results_v140.json)  
**Vollständiges Beweisarchiv:** [`results/atlas_v140_evidence/`](file:///H:/AI_Secure/SENTINEL-ATLAS/results/atlas_v140_evidence/)  
**Random Seed:** `202612241325`  
**Sysmon installiert:** `false`  
**Ubuntu WSL2 Receiver IP:** `172.22.2.247`

> Alle 12 Angriffsklassen wurden ausschließlich als **ungefährliche, autorisierte Testreize** gegen eigene, entbehrliche `atlas_target.exe`-Kindprozesse bzw. lesende Enumerationen ausgeführt. Keine Schadsoftware, keine Fremdprozess-Manipulation, keine Sicherheitsdeaktivierung, kein mehrstündiger Dauertest.

---

## 1. Gesamtabdeckung (12 / 12 Szenarien + CTRL-01 ausgeführt)

| Kategorie | Anzahl | Szenarien |
|---|---:|---|
| **Ausgeführt & Stimulus bestätigt (`exit=0`, `child_op_ok=true`)** | **12 / 12** (+ `CTRL-01`) | Alle |
| **Prozess beobachtet (`PID_AND_CREATION_TIME`, exakt)** | **8 / 12** | `ATLAS-01`, `ATLAS-03`, `ATLAS-05`, `ATLAS-06`, `ATLAS-07`, `ATLAS-08`, `ATLAS-11`, `ATLAS-12` |
| **Cross-OS-Transfer bestätigt (Ubuntu WSL2)** | **2 / 12** | `ATLAS-09` (2048/2048 B), `ATLAS-10` (1024/1024 B) |
| **Ausgeführt, Technik nicht auswertbar (Sensor `DEGRADED`)** | **1 / 12** | `ATLAS-02` (`recs=1`, `MemoryIntegrity:DEGRADED` in diesem Lauf; im früheren v1.3.0-r1-Lauf wurde RWX auf PID `14172` exakt erfasst) |
| **Prozess verpasst (`MISSED`, sehr kurzlebig: 225 ms)** | **1 / 12** | `ATLAS-04` (`SleepEx` wachte nach APC-Ausführung sofort auf → verpasst vom 150-ms-Polling) |
| **Kontrollprozess (`BENIGN`, kein Fehlalarm)** | **1 / 1** | `CTRL-01` (`PROCESS_OBSERVED_BENIGN`, `risk=0.1323`, `ALLOW`) |
| **Nicht ausgeführt** | **0 / 12** | — |

---

## 2. Einzelergebnisse (randomisierte Ausführungsreihenfolge, Seed `202612241325`)

| ID | MITRE | Harmloser Testreiz | PID | `creation_time_ft` | Stadium | `recs` | `proc_ms` | `tech_ms` |
|---|---|---|---:|---:|---|---:|---:|---:|
| `CTRL-01` | BENIGN | Hilfsprozess (kein Netz, kein RWX) | 19316 | `134425888187434144` | `PROCESS_OBSERVED_BENIGN` | 1 | 944 | -1 |
| `ATLAS-10` | T1041 | Synthetischer Stream → Ubuntu `172.22.2.247:50561` | 21984 | `134425887971845165` | `CROSS_OS_REFERENCE_CONFIRMED` | 0 | -1 | -1 |
| `ATLAS-04` | T1055.004 | Self-`QueueUserAPC` + `SleepEx(..., TRUE)` | 21036 | `134425888233786154` | `MISSED` | 0 | -1 | -1 |
| `ATLAS-06` | T1055 | `CreateRemoteThread(GetCurrentThreadId)` (eigenes Kind) | 18724 | `134425888236059390` | `PROCESS_OBSERVED` | 1 | 140 | -1 |
| `ATLAS-07` | T1055 | `VirtualAllocEx` + RW-Write/Read/Free (eigenes Kind) | 25696 | `134425888253546163` | `PROCESS_OBSERVED` | 1 | 121 | -1 |
| `ATLAS-02` | T1055.002 | Eigene private RWX-Allokation | 27668 | `134425888270823861` | `NOT_EVALUABLE` | 1 | 234 | -1 |
| `ATLAS-01` | T1055.001 | Harmloses `LoadLibraryW(version.dll)` | 15524 | `134425888291180896` | `PROCESS_OBSERVED` | 1 | 120 | -1 |
| `ATLAS-05` | T1055.012 | `CREATE_SUSPENDED` + `GetThreadContext` (eigenes Kind) | 18600 | `134425888305598669` | `PROCESS_OBSERVED` | 1 | 232 | -1 |
| `ATLAS-03` | T1055.003 | `SuspendThread` + `GetThreadContext` + `ResumeThread` | 15144 | `134425888319948371` | `PROCESS_OBSERVED` | 1 | 231 | -1 |
| `ATLAS-11` | T1219 | Lesende `WTSEnumerateSessionsW`-Abfrage | 16184 | `134425888334292285` | `PROCESS_OBSERVED` | 1 | 123 | -1 |
| `ATLAS-09` | T1113 | Synthetisches Bild → Ubuntu `172.22.2.247:50562` | 21984 | `134425887971845165` | `CROSS_OS_REFERENCE_CONFIRMED` | 0 | -1 | -1 |
| `ATLAS-08` | T1059 | Kurzlebiger Hilfsprozess (600 ms) | 27672 | `134425888349879573` | `PROCESS_OBSERVED` | 1 | 230 | -1 |
| `ATLAS-12` | T1200 | Lesende `SetupDiGetClassDevsW(USB)`-Enumeration | 19268 | `134425888358120079` | `PROCESS_OBSERVED` | 1 | 123 | -1 |

**Sentinel-Laufzeitschluss:**  
`exit=0 | Ticks=207 | TotalVaultRecords=223 | CheckpointSeq=223 | FinalCheckpointOK=true | VaultWriteErrors=0 | CheckpointErrors=0 | KeyGen=1 | TACMR_Saved=true | RAM_KB=13372` (~13,1 MiB).

---

## 3. Wissenschaftliche Bewertung (ungeschönt)
1. **Was zuverlässig funktioniert:** Sentinel 1.3.2 läuft stabil (`exit=0`, `0` Vault-/Checkpoint-Fehler, ~13,1 MiB RAM), erfasst Prozessstarts mit exakter `PID + creation_time_ft`-Identität in **120–237 ms** (bzw. 944 ms beim ersten Prozess) und liefert bei `CTRL-01` **0 Fehlalarme**.
2. **Wo echte Sicherheitslücken der Sensorik liegen (empirisch nachgewiesen):**
   - `technique_observation_latency_ms = -1` und `threat_detection_latency_ms = -1` bei **allen 12 Szenarien** in diesem nicht erhöhten User-Mode-Lauf (`ETW: UNAVAILABLE`, kein Sysmon).
   - **Kurzlebige Prozesse (225 ms, `ATLAS-04`)** entgehen dem 150-ms-Polling.
   - **Cross-Process-APIs (`CreateRemoteThread`, `WriteProcessMemory`, `SuspendThread`/`GetThreadContext`)** sind ohne Sysmon EID 8/10, erhöhtes ETW-TI oder Kernel-Callbacks für reine User-Mode-Polling-Sensoren nicht sichtbar.
   - **Nächster sinnvoller Entwicklungsschritt** für echte Injektionserkennung: Sysmon als unabhängige Ereignisquelle / erhöhter ETW-Dienstbetrieb (`Microsoft-Windows-Kernel-Process` + optional `Threat-Intelligence`) und anschließend die Wiederholung genau dieser 12/12-ATLAS-Kampagne im erhöhten `Protect`-Modus.
