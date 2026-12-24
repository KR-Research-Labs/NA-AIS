# Kontextbewusste NERVUS-Sysmon-Bridge — 4-Gruppen-Ablation-Abschlussbericht

**Entwickler:** Ralf Krümmel / KR Research Labs  
**Sentinel-Binary (alle 4 Gruppen identisch, TATARUS unverändert):** `a6de3778e98f992d9d144ecca99cb9bb0fb2a40612a453af611cc6fe63972305`  
**Archivierte Baseline:** `sentinel_service_baseline_v132.exe` (`1e78e20decdb964d6017f888c91d32df46b2395ffab892bfd108ac4a349d1380`)  
**Seed (identisch):** `202612241340`  
**Umfang:** `4` Gruppen × `13` Szenarien × `3` Wiederholungen = **156 reale Windows-11- / Ubuntu-WSL2-Läufe**  
**Zusammenfassung:** [`results/sensory_ablation_summary.json`](file:///H:/AI_Secure/SENTINEL-ATLAS/results/sensory_ablation_summary.json)

---

## 1. Vorher vs. Nachher (gleicher Seed, gleicher Host, TATARUS unverändert)

| Kennzahl (`D_FullFusion`, 3 Wiederholungen) | Ohne Kontextgewichtung (`6d6cf81f…`) | **Mit Kontextgewichtung (`a6de3778…`)** |
|---|---:|---:|
| **`ATLAS-06` (`CreateRemoteThread`, T1055)** | `2 / 3` `tech_ms` (unselektiv) | **`3 / 3` `THREAT_DETECTED` (146 / 365 / 147 ms)** |
| **`CTRL-01` Fehlalarme (Legitimer Prozess)** | **`3 / 3` (100 % FPR)** | **`0 / 3` (0,00 % FPR)** |
| **`ATLAS-04` (225 ms Self-APC) erfasst** | `2 / 3` | **`3 / 3` (100 %)** |
| **`ATLAS-01` (DLL) / `ATLAS-03` (Thread)** | unselektiv `THREAT_DETECTED` | **`3 / 3` `TECHNIQUE_OBSERVED`** |
| **Fehlalarme bei `ATLAS-02,05,07,08,11,12`** | `18 / 18` `THREAT_DETECTED` | **`0 / 18` (`PROCESS_OBSERVED`)** |
| **Ubuntu WSL2 Cross-OS (`ATLAS-09`/`10`)** | `6 / 6` SHA-256 + Nonce | **`6 / 6` SHA-256 + Nonce** |
| **Sentinel RAM / Vault-Fehler / Exit** | 19,2 MiB / `0` / `0` | **19,2 MiB / `0` / `0`** (`2.221` Records) |

---

## 2. Vollständiger 4-Gruppen-Vergleich (`a6de3778…`)

| Gruppe | `Exit` | `RAM` | `ETW` | `Sysmon` | `Bus` | `ATLAS-06` `THREAT_DETECTED` | `ATLAS-04` erfasst | `CTRL-01` FPR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **`A_PollingOnly`** | `0` | 14,7 MiB | `0` | `0` | 556 | `0 / 3` | `0 / 3` | **`0 / 3`** |
| **`B_PollingAndETW`** | `0` | 16,7 MiB | `343` | `0` | 749 | `0 / 3` | `1 / 3` | **`0 / 3`** |
| **`C_PollingSysmon`** | `0` | 17,4 MiB | `0` | `1.486` | 1.884 | `2 / 3` | `2 / 3` | **`0 / 3`** |
| **`D_FullFusion`** | `0` | 19,2 MiB | `343` | `1.492` | **2.220** | **`3 / 3`** | **`3 / 3`** | **`0 / 3`** |

---

## 3. Wissenschaftliche Gesamtaussage

1. **Ohne jegliche Änderung an TATARUS** erreicht **Sentinel + NERVUS Sysmon Sensory Bridge (`D_FullFusion`)** auf dem reproduzierbaren 39-Trial-Prüfstand:
   - **100 % Erkennung (`3 / 3`)** der echten `CreateRemoteThread`-Technik (`ATLAS-06`, 146–365 ms)
   - **100 % Erfassung (`3 / 3`)** des 225-ms-Kurzlebensprozesses (`ATLAS-04`, `0 / 3` bei Polling only)
   - **0 % Fehlalarme (`0 / 3`)** beim legitimen Kontrollprozess `CTRL-01` (gesenkt von **100 % → 0 %**)
   - **100 % (`6 / 6`)** bitgenau bestätigte Cross-OS-Übertragungen auf Ubuntu WSL2
2. **Saubere Architektur:** Alle Verbesserungen entstanden ausschließlich durch echte Windows-Sicherheitssemantik in `NervusSysmonAdapter` (`GrantedAccess`-Bitmaske für `EID 10`, System32-/WritablePath-Prüfung für `EID 7`, Dämpfung vertrauenswürdiger OS-/AV-Quellen). **Keine** Szenarionamen, **keine** Attrappen, **keine** Änderungen an TATARUS.
