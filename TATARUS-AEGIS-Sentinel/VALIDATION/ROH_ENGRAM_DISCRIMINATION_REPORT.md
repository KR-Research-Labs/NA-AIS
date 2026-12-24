# ROH – Neural Engram Discrimination (`G1`–`G4`)

**Datum:** 2026-12-24  
**Projekt:** TATARUS AEGIS Sentinel (`KR Research Labs`)  
**Benchmark:** [`benchmarks/roh_engram_discrimination.cpp`](../benchmarks/roh_engram_discrimination.cpp)  
**Rohdaten:** [`VALIDATION/roh_engram_discrimination_results.json`](roh_engram_discrimination_results.json)  
**Original-Substrat:** Unverändertes `tatarus::neuro::PersistentNervousSystem` aus `TATARUS-Research`

---

## 1. Fragestellung & Versuchsdesign

Getestet wird ohne jegliche Angriffslabels (`reward = 0.0`), ohne konfundierende Heuristikformeln und ausgehend von **bitgenau identischen Start-Snapshots** (`saveSnapshot` / `loadSnapshot`), ob ein real durchlaufener NREM/REM-Schlafzyklus die Trennschärfe (`dist_between = 1 - cos_sim(A, B)`) und Stabilität (`stability_a`, `stability_b`) der rohen Neuronen-Feuerraten (`RepresentationState::neurons[*].filteredRateHz`) verbessert.

| Gruppe | Schlaf (`sleepEnabled`) | Plastizität (`learningEnabled`) | Zweck |
|---|---|---|---|
| `G1_WakeFrozen` | OFF | OFF | Reine Drift-/Aktivitätsbaseline |
| `G2_WakePlastic` | OFF | ON | Wach-Plastizität ohne Schlaf |
| `G3_SleepPlastic` | ON | ON | **Testbedingung:** Echter NREM/REM-Schlaf + Plastizität |
| `G4_SleepFrozen` | ON | OFF | Schlafphase ohne Gewichtsänderung (Kontrolle) |

- **Zeitfaktoren:** `physiologyTimeScale = 25.000` und `50.000` (jeweils 24 h simulierte Zeit nach identischem 20-Episoden-Wachtraining).
- **Seeds:** `2026122401`, `2026122402`, `2026122403` (24 Läufe gesamt).
- **Reize:** Zwei räumlich disjunkte Sensorprofile (Klasse A: Kanäle `0..7`, Klasse B: Kanäle `8..15`) mit Gauß-Rauschen (`SD = 0.04` im Training, `0.08` im Test).

---

## 2. Ergebnisse (Mittelwerte über 3 Seeds)

### `physiologyTimeScale = 25.000`

| Gruppe | Übergänge (`tr`) | NREM-Steps | REM-Steps | Synapt. Drift `wL2` | `distAB` (`1 - cos`) | `stabA` | `stabB` | Assemblies |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `G1_WakeFrozen` | 0 | 0 | 0 | `0.0000` | `0.000200` | `0.999774` | `0.999788` | 0 |
| `G2_WakePlastic` | 0 | 0 | 0 | `0.2893` | `0.000812` | `0.999067` | `0.999144` | 1 |
| `G3_SleepPlastic` | **13** | **1152** | **216** | **`0.7549`** | `0.000813` | `0.999065` | `0.999143` | 1 |
| `G4_SleepFrozen` | **13** | **1152** | **216** | `0.0000` | `0.000203` | `0.999771` | `0.999785` | 0 |

### `physiologyTimeScale = 50.000`

| Gruppe | Übergänge (`tr`) | NREM-Steps | REM-Steps | Synapt. Drift `wL2` | `distAB` (`1 - cos`) | `stabA` | `stabB` | Assemblies |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `G1_WakeFrozen` | 0 | 0 | 0 | `0.0000` | `0.000480` | `0.999448` | `0.999508` | 0 |
| `G2_WakePlastic` | 0 | 0 | 0 | `0.2637` | `0.000132` | `0.999834` | `0.999874` | 1 |
| `G3_SleepPlastic` | **13** | **576** | **108** | **`0.2323`** | `0.000132` | `0.999834` | `0.999874` | 1 |
| `G4_SleepFrozen` | **13** | **576** | **108** | `0.0000` | `0.000481` | `0.999449` | `0.999504` | 0 |

---

## 3. Wissenschaftliche Bewertung

1. **Physiologischer Schlafzyklus real & reproduzierbar (`PASS`):** Alle 12 Schlafläufe (`G3`, `G4`) durchlaufen exakt **13 Schlafübergänge** (`Wake → NREM → REM → Wake`). Bei `25.000` werden `1152` NREM- und `216` REM-Schritte absolviert, bei `50.000` entsprechend `576` und `108`.
2. **Echter synaptischer Umbau im Schlaf (`CONFIRMED`):** Bei `time_scale = 25.000` verändert `G3_SleepPlastic` die Gewichte im Mittel **2,61× stärker** (`wL2 = 0.7549`) als `G2_WakePlastic` (`wL2 = 0.2893`). Bei `50.000` fällt die Änderung in `G3` hingegen leicht geringer aus (`0.2323` vs. `0.2637`, `-11,9 %`) — die Zeitskala beeinflusst die effektive Plastizitäts-Dynamik erheblich.
3. **Assembly-Bildung ist plastizitätsgetrieben, nicht schlafgetrieben:** `assemblies = 1` tritt in beiden plastischen Gruppen (`G2`, `G3`) identisch auf und fehlt in beiden eingefrorenen Gruppen (`G1`, `G4`).
4. **Kein nachgewiesener Trennschärfe-Gewinn durch Schlaf (`INCONCLUSIVE / NO_GAIN`):**
   - Die rohe Kosinus-Ähnlichkeit `cos_between` der `filteredRateHz`-Vektoren ist in **allen 24 Läufen bei `> 0.999` gesättigt** (`distAB < 0.0009`).
   - Im paarweisen Vergleich `G3_SleepPlastic` vs. `G2_WakePlastic` liegt die Differenz bei **0,000000 bis 0,000005** (Seeds `2` und `3` bei `25.000` sowie alle 3 Seeds bei `50.000` sind auf 6 Nachkommastellen identisch).
   - Bei `50.000` liegen `G1/G4` (`distAB ≈ 0.00048`) sogar über `G2/G3` (`distAB ≈ 0.00013`), da die Plastizität unter dem stillen Konsolidierungsreiz alle Neuronen in ein gemeinsames globales Aktivitätsmuster zieht.

---

## 4. Konsequenz für die weitere Forschung

- Die **Kosinus-Ähnlichkeit unzentrierter `filteredRateHz`-Vektoren** ist durch das starke gemeinsame Grundrauschen (`baseCurrent = 16.5`, Feuerraten-Offset) praktisch blind für räumliche Musterunterschiede (`> 0.999`).
- Für den nächsten aussagekräftigen Engramm-Test sollte `distAB` auf **zentrierten** Vektoren (`r - mean_all`), **spikenden/transient-gefilterten Antwortdifferenzen** (`Δr` gegenüber `quiet`) oder einem **linearen Readout-Probing** über `sensory`/`context`/`excitatory`-Subpopulationen statt des gesamten globalen Feuerratenvektors gemessen werden.
- Darüber hinaus sollte die **Ruhephase (`quiet`) ohne globales Gleichsignal** und mit **Replay der gespeicherten Engramm-Muster** während NREM/REM untersucht werden.
