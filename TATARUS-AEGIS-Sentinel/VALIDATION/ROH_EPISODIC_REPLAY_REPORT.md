# ROH – Episodic Replay (`H1`–`H7`) & Assembly Threshold Sweep

**Datum:** 2026-12-24  
**Projekt:** TATARUS AEGIS Sentinel (`KR Research Labs`)  
**Benchmark:** [`benchmarks/roh_episodic_replay.cpp`](../benchmarks/roh_episodic_replay.cpp)  
**Rohdaten:** [`VALIDATION/roh_episodic_replay_results.json`](roh_episodic_replay_results.json)  
**Original-Substrat:** Unverändertes `tatarus::neuro::PersistentNervousSystem` aus `TATARUS-Research`

---

## 1. Vorprüfung: Besitzt der originale TATARUS autonomes Replay im Schlaf?

Direkte Quellcodeprüfung in `H:\AI_Secure\TATARUS-Research\modules\tatarus_neurobiology\*.cpp/.hpp`:
- **Nein (`autonomous_replay_in_original_tatarus = false`).**
- Das Originalsubstrat führt im Schlaf **synaptische Konsolidierung (`consolidatedWeight`), Schlafdruck-Regulation und physiologische Modulation** durch, aber **keine autonome episodische Reaktivierung gespeicherter Sensormuster**.
- Das Replay in `H4`–`H7` ist daher ausdrücklich als **extern getaktete experimentelle Intervention** gekennzeichnet (`external_scheduled_replay_intervention`), nicht als autonomes Träumen.

---

## 2. Methodische Korrekturen (alle 4 umgesetzt)

1. **Getrennte Kalibrierungs- und Testdaten:** Assembly→Klassen-Zuordnung ausschließlich auf `cal` (`4+4` Episoden), Bewertung auf disjunktem `heldout test` (`6+6` Episoden).
2. **Echte Prototyp-Distanz:** Pairwise `max_proto_dist` / `mean_proto_dist` über verschiedene Prototypen statt Selbstvergleich von Assembly `0`.
3. **Isolierte Startzustände:** Jede einzelne Validierungsprobe startet von **derselben gespeicherten Snapshot-Kopie**.
4. **Getrennte Physiologie-Metriken:** `sleep_transitions_consolidation` wird **per Wert vor der Evaluation** kopiert; `sleep_transitions_eval` wird separat ausgewiesen.

---

## 3. Untrainierte Referenz (`PART 0`) & Schwellenwert-Sweep (`PART 1`)

### Untrainierte Referenz (`H0_Untrained`, `learning = OFF`)
- `assemblies = 0`, `heldoutAcc = 0.0000`, **`fastM = +0.5606`**, **`filtM = +0.5706`**.
- Nach 8 Trainingsepisoden pro Klasse: **`fastM = +0.7329` (`+0.1723` / `+30,7 %` gegenüber untrainiert)**, **`filtM = +0.6031` (`+0.0325`)**.

### `assemblySimilarityThreshold`-Sweep (`0.68` bis `0.99`)

| Schwelle | `asm` | `doms` | `maxPDist` | `calAcc` | `testAcc` | `rec` | `fastM` | `filtM` |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `0.68` | 1 | 1 | `-1.0000` | `0.5000` | `0.5000` | `12/12` | `0.7329` | `0.6031` |
| `0.75` | 1 | 1 | `-1.0000` | `0.5000` | `0.5000` | `12/12` | `0.7329` | `0.6031` |
| `0.80` | 1 | 1 | `-1.0000` | `0.5000` | `0.5000` | `12/12` | `0.7329` | `0.6031` |
| `0.85` | 1 | 1 | `-1.0000` | `0.5000` | `0.5000` | `12/12` | `0.7329` | `0.6031` |
| `0.90` | 1 | 1 | `-1.0000` | `0.5000` | `0.5000` | `12/12` | `0.7329` | `0.6031` |
| `0.95` | 1 | 1 | `-1.0000` | `0.5000` | `0.5000` | `12/12` | `0.7329` | `0.6031` |
| `0.98` | 1 | 1 | `-1.0000` | `0.5000` | `0.5000` | `12/12` | `0.7329` | `0.6031` |
| **`0.99`** | **2** | 1 | **`0.0103`** | `0.5000` | `0.5000` | `12/12` | `0.7329` | `0.6031` |

**Befund:** Der Schwellenwert `0.68` ist **nicht** die Hauptursache der Zusammenlegung. Erst bei **`0.99`** entsteht ein zweites Assembly mit **`maxPDist = 0.0103`** (Kosinus-Ähnlichkeit **`0.9897`**) — die intern in `updateAssemblies()` gebildeten Mustervektoren sind sich bereits zu `> 98,9 %` ähnlich.

---

## 4. `H1`–`H7` Episodic Replay (`timeScale = 25.000`, `th = 0.90`, 3 Seeds)

Mittelwerte über `2026122401`, `2026122402`, `2026122403`:

| Gruppe | Schlaf | Plastisch | Replay | `tr` (Konsol.) | `wL2` | `testAcc` | **`fastM`** | **`filtM`** |
|---|---|---|---|---:|---:|---:|---:|---:|
| `H1_WakeFrozen_NoReplay` | Nein | Nein | Keins | 0 | `0.0000` | `0.0000` | **`0.7908`** | **`1.0994`** |
| `H2_WakePlastic_NoReplay` | Nein | Ja | Keins | 0 | `0.2339` | `0.5000` | `0.3461` | `0.3521` |
| `H3_SleepPlastic_NoReplay` | Ja | Ja | Keins | 14 | `1.2917` | `0.5000` | `0.3519` | `0.3541` |
| `H4_WakePlastic_ReplayAB` | Nein | Ja | A+B | 0 | `0.2563` | `0.5000` | `0.2994` | `0.4609` |
| `H5_SleepPlastic_ReplayAB` | Ja | Ja | A+B | 19 | `1.1864` | `0.5000` | `0.3162` | `0.4590` |
| `H6_SleepPlastic_ReplayRnd` | Ja | Ja | Zufall | 19 | `1.2201` | `0.5000` | `0.2974` | `0.5044` |
| `H7_SleepFrozen_ReplayAB` | Ja | Nein | A+B | 19 | `0.0000` | `0.0000` | **`0.7933`** | **`1.1890`** |

---

## 5. Wissenschaftliche Bewertung

1. **Echter Lerneffekt über der untrainierten Baseline (`SUPPORTED`):** Training hebt `fastM` von **`0.5606` → `0.7329`** (`+30,7 %`).
2. **Assembly-Schwelle als alleinige Ursache (`DISPROVED`):** Selbst bei `th = 0.98` bleibt `asm = 1`; erst bei `0.99` trennen sich zwei Prototypen mit lediglich `1 - cos = 0.0103`.
3. **Schlafspezifischer Vorteil von externem Replay (`NEGATIVE_RESULT / NO_GAIN`):**
   - `H5_SleepPlastic_ReplayAB` (`filtM = 0.4590`) schlägt weder `H4_WakePlastic_ReplayAB` (`0.4609`) noch die **Zufalls-Replay-Kontrolle** `H6_SleepPlastic_ReplayRnd` (`0.5044`).
   - Der kleine `filtM`-Anstieg von `0.35 → 0.46–0.50` ist daher ein **unspezifischer Aktivitätseffekt**, kein erfahrungsspezifisches Gedächtnis-Replay.
4. **Fortgesetzte Plastizität dominiert den Trennschärfeverlust (`CONFIRMED`):** Alle plastischen Gruppen (`H2`–`H6`) fallen von **`fastM ≈ 0.79` / `filtM ≈ 1.10–1.19`** (`H1`, `H7`) auf **`fastM ≈ 0.30–0.35` / `filtM ≈ 0.35–0.50`** ab.
5. **Nächster offener Punkt in `TATARUS-Research`:** Die interne `pattern`-Konstruktion in `updateAssemblies()` erzeugt für räumlich disjunkte Klassen nahezu kollineare Vektoren (`cos ≈ 0.99`). Eine zukünftige Forschungsiteration sollte die **`evokedRate`-/Dendriten-Normierung in `updateAssemblies()`** (nicht bloß die Schwelle) sowie **zielgerichtete synaptische Driftbegrenzung** untersuchen.
