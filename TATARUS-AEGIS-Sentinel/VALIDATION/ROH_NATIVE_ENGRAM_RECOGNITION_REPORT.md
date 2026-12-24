# ROH – Native Engram Recognition & Sleep Consolidation (`G1`–`G4`)

**Datum:** 2026-12-24  
**Projekt:** TATARUS AEGIS Sentinel (`KR Research Labs`)  
**Benchmark:** [`benchmarks/roh_native_engram_recognition.cpp`](../benchmarks/roh_native_engram_recognition.cpp)  
**Rohdaten:** [`VALIDATION/roh_native_engram_recognition_results.json`](roh_native_engram_recognition_results.json)  
**Original-Substrat:** Unverändertes `tatarus::neuro::PersistentNervousSystem` aus `TATARUS-Research`

---

## 1. Überprüfung der Hypothese zum Ruhephasenreiz (`PART 0`)

Ohne jedes Training, 200 ms Simulation mit `learningEnabled = true`:

| Ruhephasen-`SensorFrame` | Entstandene Assemblies | Bewertung |
|---|---:|---|
| `quiet.touch = 0.05` (bisheriger Benchmark) | **`1`** | **Bestätigt:** erzeugt ein Artefakt-Assembly! |
| `quiet.touch = 0.00` (echter reizfreier Zustand) | **`0`** | Saubere Baseline ohne Schein-Assembly |

---

## 2. Waking Positive Control – Reizdauersweep (`PART 1`)

- Episodenkonstantes Rauschen (einmal pro Episode erzeugt, `stimulusSignature` über die gesamte Reizdauer stabil).
- Strikt reizfreie Pause (`touch = 0.0`) zwischen allen Episoden (`gap = 20 ms`).
- **Keine Label-Lecks:** identisches `reward = 0.0` und `novelty = 0.0` für Klasse A und Klasse B.
- **Trennmarge:** `M = (S_AA + S_BB) / 2 - S_AB` auf den reizabhängigen Antwortdifferenzen (`r_stim - r_baseline`).

| Reizdauer | Assemblies | `domA` / `domB` | `hit` | `nativeAcc` | `protoDist` | **`fastM` (20 ms)** | **`filtM` (2000 ms)** |
|---:|---:|---:|---:|---:|---:|---:|---:|
| `25 ms` | 1 | `0 / 0` | `16/16` | `0.5000` | `0.0000` | **`+0.2973`** | **`+0.1757`** |
| `50 ms` | 2 | `0 / 0` | `16/16` | `0.5000` | `0.0000` | **`+0.3610`** | **`+0.8726`** |
| `100 ms` | 1 | `0 / 0` | `15/16` | `0.5000` | `0.0000` | **`+0.7744`** | **`+0.8574`** |
| `250 ms` | 1 | `0 / 0` | `16/16` | `0.5000` | `0.0000` | **`+0.1380`** | **`+1.1864`** |

**Befund:**
- Sobald die Reizdauer `>= 22 ms` ist und die Episodensignatur konstant bleibt, springt die Trennmarge **`M`** von **`-0.0000885`** (alter `4/5 ms`-Benchmark) auf **`+0.297` bis `+1.186`**!
- Gleichzeitig bleiben `domA` und `domB` beide auf **Assembly `0`** (`nativeAcc = 0.5000`, `protoDist = 0.0000`), weil `config_.assemblySimilarityThreshold = 0.68` für die beiden durch gemeinsames Offset-Niveau korrelierten Muster zu niedrig ist — TATARUS erkennt beide Klassen als *dasselbe* Assembly `0`.

---

## 3. Schlafkonsolidierung `G1`–`G4` (`PART 2`, `dur = 100 ms`, `quiet = 0.0`)

Mittelwerte über jeweils 3 Seeds (`2026122401`, `2026122402`, `2026122403`) bei zufälliger Reihenfolge der ungesehenen Testepisoden:

| `timeScale` | Gruppe | `tr` | `NREM` / `REM` | `asm` | Synapt. `wL2` | `nativeAcc` | **`fastM`** | **`filtM`** |
|---:|---|---:|---:|---:|---:|---:|---:|---:|
| `10.000` | `G1_WakeFrozen` | 0 | `0 / 0` | 1 | `0.0000` | `0.0000` | **`+0.7572`** | **`+1.1709`** |
| `10.000` | `G2_WakePlastic` | 0 | `0 / 0` | 1 | `0.0093` | `0.2917` | `+0.4795` | `+0.9905` |
| `10.000` | `G3_SleepPlastic` | 13 | `2880 / 540` | 1 | **`1.8291`** | `0.5000` | `+0.3937` | `+0.9857` |
| `10.000` | `G4_SleepFrozen` | 13 | `2880 / 540` | 1 | `0.0000` | `0.0000` | **`+0.6839`** | **`+1.1696`** |
| `25.000` | `G1_WakeFrozen` | 0 | `0 / 0` | 1 | `0.0000` | `0.0000` | **`+0.8364`** | **`+1.3707`** |
| `25.000` | `G2_WakePlastic` | 0 | `0 / 0` | 1 | `0.2361` | `0.2500` | `+0.3613` | `+0.6592` |
| `25.000` | `G3_SleepPlastic` | 26 | `1276 / 216` | 1 | **`1.2895`** | `0.2500` | `+0.3603` | `+0.6610` |
| `25.000` | `G4_SleepFrozen` | 26 | `1276 / 216` | 1 | `0.0000` | `0.0000` | **`+0.8421`** | **`+1.3716`** |
| `50.000` | `G1_WakeFrozen` | 0 | `0 / 0` | 1 | `0.0000` | `0.0625` | **`+0.7583`** | **`+1.3474`** |
| `50.000` | `G2_WakePlastic` | 0 | `0 / 0` | 1 | `0.1679` | `0.5000` | `+0.1810` | `+0.7967` |
| `50.000` | `G3_SleepPlastic` | 28 | `768 / 144` | 1 | **`1.9994`** | `0.5000` | `+0.1746` | `+0.7941` |
| `50.000` | `G4_SleepFrozen` | 28 | `768 / 144` | 1 | `0.0000` | `0.0625` | **`+0.7578`** | **`+1.3474`** |

---

## 4. Wissenschaftliche Bewertung

| Forschungsfrage | Ergebnis | Beleg |
|---|---|---|
| Erzeugte `quiet=0.05` ein Schein-Assembly? | **`CONFIRMED`** | `quiet=0.05 → 1` Assembly, `quiet=0.00 → 0` Assemblies |
| Trennt TATARUS A und B bei korrekter Stimulation (`>= 22 ms`) ohne Label-Lecks? | **`CONFIRMED` (Rate-Delta)** | `fastM` bis **`+0.7744`**, `filtM` bis **`+1.1864`** (zuvor `-0.0000885`) |
| Bildet die native `updateAssemblies()` zwei getrennte Prototypen? | **`NO` (Merging in Assembly `0`)** | `domA = 0`, `domB = 0`, `protoDist = 0.0000` bei `assemblySimilarityThreshold = 0.68` |
| Verändert Schlaf die Gewichte über alle Zeitfaktoren? | **`CONFIRMED`** | `G3/G2`-Faktor: **`196×`** (`10k`), **`5.5×`** (`25k`), **`11.9×`** (`50k`) — keine Umkehr mehr! |
| Verbessert ungesteuerter Schlaf **ohne Replay** die Trennmarge `M`? | **`NEGATIVE_RESULT`** | Plastizität ohne Replay senkt `fastM` (`~0.76–0.84` → `0.17–0.48`) und `filtM` (`~1.17–1.37` → `0.66–0.99`) |

---

## 5. Nächster konkreter Forschungsschritt

Die Diagnose ist jetzt vollständig und eindeutig:
1. Die **neuronalen Antwortdifferenzen** (`fastRateHz` und `filteredRateHz` minus Baseline) trennen Klasse A und B bereits im unveränderten TATARUS-Substrat **sehr stark** (`M` bis `+1.37`).
2. Für die **native Assembly-Trennung** muss der experimentelle **Ähnlichkeitsschwellenwert** (`config_.assemblySimilarityThreshold`, derzeit fest `0.68`) gezielt als Parameter-Sweep getestet werden (z. B. `0.68 / 0.80 / 0.90 / 0.95 / 0.98`) — ohne Änderung an `TATARUS-Research`.
3. Für echte **schlafabhängige Gedächtniskonsolidierung** fehlt aktuell der **NREM/REM-Replay**: Ohne Wiederholung der trainierten Muster während des Schlafs driftet die ungesteuerte Plastizität die Trennmarge nach unten. Erst ein Vergleich **Schlaf ohne Replay vs. Schlaf mit Replay** prüft die eigentliche Gedächtnishypothese.
