# 4-Gruppen-Sensory-Ablation-Studie (ATLAS v1.5.0 + NERVUS Sysmon Bridge)

**Entwickler:** Ralf Krümmel / KR Research Labs  
**Sentinel-Binary (alle 4 Gruppen identisch, TATARUS unverändert):** `6d6cf81fd65fdbd39440d9b5dc58e9a1be7181cef28929994b98754d278d9d65`  
**Seed (alle 4 Gruppen identisch):** `202612241340`  
**Wiederholungen:** `3` je Szenario × `13` Szenarien × `4` Gruppen = **156 reale Windows-11- / Ubuntu-WSL2-Läufe**  
**Zusammenfassung:** [`results/sensory_ablation_summary.json`](file:///H:/AI_Secure/SENTINEL-ATLAS/results/sensory_ablation_summary.json)

---

## 1. Ergebnistabelle über alle 4 Gruppen

| Gruppe | `Exit` | `RAM` | `ETW` | `Sysmon` | `Bus Delivered` | `Vault` | `THREAT_DETECTED` | `tech_ms` erfasst | `FALSE_POSITIVE` (`CTRL-01`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`A_PollingOnly`** | `0` | 14,7 MiB | `0` | `0` | 545 | 546 | `0 / 30` | `0 / 30` | **`0 / 3`** |
| **`B_PollingAndETW`** | `0` | 15,2 MiB | `343` | `0` | 731 | 732 | `0 / 30` | `0 / 30` | **`0 / 3`** |
| **`C_PollingSysmon`** | `0` | 17,1 MiB | `0` | **`1.485`** | 1.880 | 1.881 | **`29 / 30`** | `ATLAS-01` (3/3), `ATLAS-06` (2/3) | **`3 / 3`** |
| **`D_FullFusion`** | `0` | 19,2 MiB | **`354`** | **`1.495`** | **2.245** | **2.246** | **`29 / 30`** | `ATLAS-01` (3/3), `ATLAS-06` (2/3) | **`3 / 3`** |

- **`0` Vault-/Checkpoint-Fehler** in allen 4 Gruppen (`FinalCheckpointOK=true`, `TACMR_Saved=true`).
- **`ATLAS-09` & `ATLAS-10` (Ubuntu WSL2):** **24 / 24** Cross-OS-Übertragungen (über alle 4 Gruppen) mit Nonce + SHA-256 bestätigt.
- **Ressourcen-Overhead der vollständigen Sensorfusion (`D` vs `A`):** nur **+4,5 MiB RAM** (+30,7 %) bei **+1.700 zusätzlichen Echtzeitereignissen**!

---

## 2. Ursache der `CTRL-01`-Fehlalarme (belegt aus `CTRL-01_r1.json` in `D_FullFusion`)

Die gespeicherten Rohdaten (`run_1798116307_seed202612241340/evidence/CTRL-01_r1.json`) zeigen exakt den Mechanismus:
- `id=146..150`: 5× `Sysmon EID 10 ProcessAccess` von **`MsMpEng.exe`** (Microsoft Defender!) → `proc_load` steigt linear: `0.11 → 0.22 → 0.33 → 0.43 → 0.54` (`S0_HOMEOSTASIS → S2_SUSPICION`)
- `id=151`: `Sysmon EID 10 ProcessAccess` von **`GamingServices.exe`** → `proc_load = 0.63` (`S3_DEFENSE`, **`AI_HYPOTHESIS`**)
- `id=162`: `Sysmon EID 7 ImageLoad DLL: KernelBase.dll` → `proc_load = 0.81` (**`S4_CONTAINMENT`**)

**Bewertung:**
1. Die Forschungshypothese ist **eindeutig bestätigt**: Die vorherige Blindheit lag **nicht** an TATARUS, sondern an fehlender Sensorik.
2. **Kein ungewollter Host-Eingriff:** Das Deterministic Policy Gate blockierte zuverlässig jede automatische Eindämmung allein auf Basis von `AI_HYPOTHESIS`.
3. **Präziser nächster Entwicklungsschritt:** Kontextbewusste Gewichtung im **`NervusSysmonAdapter`** (noch immer ohne TATARUS zu verfälschen!):
   - `EID 10`: `GrantedAccess`-Bitmaske auswerten (`PROCESS_VM_WRITE` `0x20`, `PROCESS_CREATE_THREAD` `0x2` vs. lesendes `0x1000`/`0x1400`) und legitime System-/AV-Quellen (`MsMpEng.exe`) als Hintergrundrauschen dämpfen.
   - `EID 7`: Normale System-DLLs (`System32`, `SysWOW64`) deutlich abschwächen, auffällige Pfade (z. B. `Temp`, `Downloads`, `AppData`) betonen.
   - Danach genau diese 4-Gruppen-Kampagne mit identischem Seed `202612241340` erneut ausführen, mit dem Ziel: **hohe Erkennung bei `ATLAS-06`/`ATLAS-07`/`ATLAS-01` und `0 / 3` Fehlalarme bei `CTRL-01`.**
