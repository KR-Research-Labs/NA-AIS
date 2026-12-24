# SENTINEL-ATLAS v1.5.0 — Elevated Sysmon vs. Sentinel Sensory Ablation Report

**Entwickler:** Ralf Krümmel / KR Research Labs  
**Run-ID (unveränderlich):** `run_1798115802_seed202612241340`  
**Ergebnisdatei:** [`atlas_campaign_results_v150.json`](file:///H:/AI_Secure/SENTINEL-ATLAS/results/runs/run_1798115802_seed202612241340/atlas_campaign_results_v150.json)  
**Sentinel-Binary SHA-256:** `1e78e20decdb964d6017f888c91d32df46b2395ffab892bfd108ac4a349d1380`  
**Snapshot SHA-256:** `a7b5fce85b4cc9825487aa9b34458206a520a69fb4176578b21db3531898f726`  
**Sysmon:** `Sysmon64` v15.31 + `SysmonDrv` (aktiv, Config-SHA256: `B104E8F669CDFDECBFF6B4C78C980B0BB65D5FC4BB389D7FA7F0DB7B4713C2B0`)  
**ETW (Sentinel):** **`ACTIVE`** (`Microsoft-Windows-Kernel-Process`)  
**Wiederholungen:** `3` je Szenario (**39 Durchläufe gesamt**, randomisiert mit Seed `202612241340`)  
**Ubuntu WSL2 Empfänger:** `172.22.2.247`  
**Sentinel-Laufzeitschluss:** `exit=0 | Ticks=396 | TotalVaultRecords=1023 | CheckpointSeq=1023 | FinalCheckpointOK=true | VaultWriteErrors=0 | CheckpointErrors=0 | KeyGen=1 | TACMR_Saved=true | RAM_KB=15664` (~15,3 MiB)

---

## 1. Direkter Vergleich: Sentinel vs. Sysmon (39 reale Läufe)

| Szenario | Wiederh. | Sentinel (`recs`) | Ø `proc_ms` | Ubuntu SHA-256 | **Sysmon EIDs** | Sentinel-Status |
|---|---:|---:|---:|---:|---|---|
| `ATLAS-01` (DLL Load) | 3 | `3 / 3` | 155,7 ms | — | `[1, 7, 10]` | `PROCESS_OBSERVED: 3` |
| `ATLAS-02` (Private RWX) | 3 | `3 / 3` | 229,7 ms | — | `[1, 5, 7, 10]` | `PROCESS_OBSERVED: 3` |
| `ATLAS-03` (Thread Inspect) | 3 | `3 / 3` | 263,0 ms | — | `[1, 7, 10]` | `PROCESS_OBSERVED: 3` |
| `ATLAS-04` (Self-APC, ~225 ms) | 3 | `1 / 3` | 244,0 ms | — | `[1, 5, 7, 10]` | `PROCESS_OBSERVED: 1`, **`MISSED: 2`** |
| `ATLAS-05` (Suspended-Create Inspect) | 3 | `3 / 3` | 226,0 ms | — | `[1, 7, 10]` | `PROCESS_OBSERVED: 3` |
| `ATLAS-06` (`CreateRemoteThread`) | 3 | `3 / 3` | 186,3 ms | — | **`[1, 7, 8, 10]`** | `PROCESS_OBSERVED: 3` |
| `ATLAS-07` (Cross-Process RW Probe) | 3 | `3 / 3` | 303,0 ms | — | `[1, 7, 10]` | `PROCESS_OBSERVED: 3` |
| `ATLAS-08` (Kurzlebiger Prozess) | 3 | `3 / 3` | 194,0 ms | — | `[1, 5, 7, 10]` | `PROCESS_OBSERVED: 3` |
| `ATLAS-09` (2048 B → Ubuntu WSL2) | 3 | `0 / 3` | — | **`3 / 3`** | **`[1, 3, 8, 10]`** | `CROSS_OS_REFERENCE_CONFIRMED: 3` |
| `ATLAS-10` (1024 B → Ubuntu WSL2) | 3 | `0 / 3` | — | **`3 / 3`** | `[1, 8, 10]` | `CROSS_OS_REFERENCE_CONFIRMED: 3` |
| `ATLAS-11` (RDP-Sitzungsabfrage) | 3 | `3 / 3` | 159,3 ms | — | `[1, 5, 7, 10]` | `PROCESS_OBSERVED: 3` |
| `ATLAS-12` (USB/HID-Abfrage) | 3 | `3 / 3` | 192,3 ms | — | `[1, 7, 10]` | `PROCESS_OBSERVED: 3` |
| `CTRL-01` (Kontrollprozess) | 3 | `3 / 3` | 228,7 ms | — | `[1, 5, 7, 10]` | `PROCESS_OBSERVED_BENIGN: 3` |

---

## 2. Zentrale wissenschaftliche Erkenntnis

1. **Hypothese „Sensorische Blindheit“ empirisch bewiesen:**
   - **Sentinel 1.3.2** lief erhöht (`ETW ACTIVE`) und erfasste **31 / 33** Kindprozesse exakt über `PID + FILETIME` mit **0 Fehlalarmen** (`CTRL-01`: 3/3 `ALLOW`), **verpasste** aber **2 / 3** Durchläufe des kurzlebigen `ATLAS-04` sowie **alle** EID-7-, EID-8-, EID-10- und kurzlebigen EID-3-Ereignisse.
   - **Sysmon v15.31** erfasste im selben Lauf **zuverlässig**:
     - **EID 1** (`ProcessCreate`) in **allen 13 Szenarien**
     - **EID 3** (`NetworkConnect`) bei `ATLAS-09`
     - **EID 5** (`ProcessTerminate`) inkl. `ATLAS-04`
     - **EID 7** (`ImageLoad`) bei allen DLL-/Kindprozessszenarien
     - **EID 8** (`CreateRemoteThread`) exklusiv beim echten `CreateRemoteThread`-Test (`ATLAS-06`) sowie auf Controller-Seite (`ATLAS-09`/`ATLAS-10`)
     - **EID 10** (`ProcessAccess`) in **allen 13 Szenarien**
2. **Cross-OS-Integrität:** **6 / 6** Übertragungen (`ATLAS-09` × 3, `ATLAS-10` × 3) wurden auf Ubuntu WSL2 **bitgenau per SHA-256 + Nonce** bestätigt (`sha256_match_verified: true`).
3. **Nächster logischer Architekturschritt:** Ein **optionaler, streng schema-validierter Sysmon-Adapter für NERVUS** (EID `1, 3, 5, 7, 8, 10, 25` direkt in den priorisierten Event Bus), gefolgt von einer wiederholten 39-Trial-ATLAS-Kampagne zur Messung des echten KI-/Immunsystem-Zugewinns durch reichere Sensorik.
