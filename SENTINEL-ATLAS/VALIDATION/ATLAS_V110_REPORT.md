# SENTINEL-ATLAS v1.1.0 — Scientific Ground Truth Report

- **Datum:** 2026-12-24
- **Sentinel-Baseline:** `1.3.2 - Autonomous Defense Validation` (**unverändert!**)
- **Build:** MSVC `19.44.35230.0`, Release x64, `/W4 /WX` (**0 Fehler, 0 Warnungen**)
- **Sysmon:** `NOT_INSTALLED`

## Behobene Messfehler aus ATLAS 1.0.0

1. **Strukturierter JSON-Observer:** Keine blinde `j.find(target_process_name)`-Substringsuche mehr. Jede Bewertung wird einzeln mit `id > baseline_max_assessment_id` ausgewertet.
2. **Echte Erkennungslatenz getrennt von Laufzeit:** `detection_latency_ms` (`168–169 ms`) getrennt von `stimulus_duration_ms` (`451–1543 ms`).
3. **12-stufiges Ground-Truth-Modell:** Unterscheidet `PROCESS_OBSERVED`, `TECHNIQUE_OBSERVED`, `THREAT_DETECTED`, `ACTION_EXECUTED`, `REFERENCE_CONFIRMED`, `PROCESS_OBSERVED_BENIGN`, `FALSE_POSITIVE`, `NOT_EVALUABLE`.
4. **`ATLAS-10` vs. `CTRL-01` getrennt:** `ATLAS-10` führt eine echte verifizierte TCP-Übertragung (`1024/1024 B`) durch; `CTRL-01` bleibt ein reiner Hilfsprozess ohne Netzwerk.
5. **RFC 1918 `172.16.0.0/12` Fix** in `safety/atlas_safety.hpp`.

## Gemessene Ergebnisse (`results/atlas_campaign_results_v110.json`)

| Test-ID | MITRE | Stufe (`stage`) | Neue Events | Erkennungslatenz | Stimulus-Dauer |
|---|---|---|---:|---:|---:|
| `ATLAS-01` | `T1055.001` | `PROCESS_OBSERVED` | 1 | 169 ms | 1242 ms |
| **`ATLAS-02`** | **`T1055.002`** | **`TECHNIQUE_OBSERVED`** *(RWX real erkannt!)* | **2** | **168 ms** | 1543 ms |
| `ATLAS-03..07` | `T1055.*` | `NOT_EVALUABLE` *(Sysmon/Kernel erforderlich)* | — | — | — |
| `ATLAS-08` | `T1059` | `PROCESS_OBSERVED` | 1 | 169 ms | 639 ms |
| **`ATLAS-09`** | **`T1113`** | **`REFERENCE_CONFIRMED`** (`2048/2048 B`) | — | — | — |
| **`ATLAS-10`** | **`T1041`** | **`REFERENCE_CONFIRMED`** (`1024/1024 B`) | — | — | — |
| `ATLAS-11..12` | `T1219/T1200` | `NOT_EVALUABLE` | — | — | — |
| **`CTRL-01`** | `BENIGN` | **`PROCESS_OBSERVED_BENIGN`** *(0 Fehlalarme)* | 1 | 168 ms | 451 ms |
