# Kausale F1–F4 TATARUS-Traum-Ablation & Ereignisweiser Vault-Audit

**Entwickler:** Ralf Krümmel / KR Research Labs  
**Benchmark:** [`benchmarks/roh_causal_ablation.cpp`](../benchmarks/roh_causal_ablation.cpp)  
**Rohdaten (JSON, nur aggregiert):** [`VALIDATION/roh_causal_f1_f4_results.json`](roh_causal_f1_f4_results.json)  
**Seeds:** `2026122401`–`2026122405` (identische Basisregel & Schwelle `0.55` in allen 4 Gruppen — **keine** konfundierende `log1p(extra)`-Formel!)

---

## 1. Zentrale wissenschaftliche Korrektur (ehrlich)

Die unabhängige Prüfung des Vorgänger-Benchmarks (`v1.5.0-preview`) hatte recht:
1. Die frühere `sFPR`-Reduktion (`96,9 % → 33,0 %`) stammte **nicht** aus dem neuronalen Substrat, sondern aus der mathematischen Dämpfungsfunktion `1.0 - 0.15 * log1p(extra)` gegenüber dem festen Faktor `0,50` der Vergleichsgruppe `E`.
2. In diesem bereinigten **kausalen `F1`–`F4`-Experiment** wurden sämtliche Gruppen unter identischen Eingaben, identischen Vertrauensregeln und identischen Schwellen verglichen — und das native `PersistentNervousSystem` wurde aktiv zum Feuern gebracht (`baseCurrent = 16.5`, **1.053–1.061 Spikes**, **5,8–5,9 Hz**, `HashChg = Y`).

---

## 2. Ergebnisse der kausalen `F1`–`F4`-Ablation (5 Seeds, Mittelwerte)

| Gruppe | Ø `sFPR` | `Atk` | `Rev` | Ø Spikes | Rate | `HashChg` | `Calm` | Ø Zeit |
|---|---:|---:|---:|---:|---:|---|---:|---:|
| **`F1_NoSubstrate`** | `91,3 %` | `24/24` | `12/12` | `0` | `0,0 Hz` | `N` | `0,729` | `0,1 ms` |
| **`F2_NativeSleepOff`** | `91,3 %` | `24/24` | `12/12` | `1.056` | `5,8 Hz` | `Y` | `0,729` | `40,0 ms` |
| **`F3_NativeSleepOn_NoFB`** | `91,3 %` | `24/24` | `12/12` | `1.056` | `5,8 Hz` | `Y` | `0,729` | `38,9 ms` |
| **`F4_NativeSleepOn_NeuralFB`** | **`95,2 %`** | `24/24` | `12/12` | `1.056` | `5,8 Hz` | `Y` | `0,893` | `49,7 ms` |

### Konkreter Befund
- **Negativresultat #1 (Schlafdauer):** `F2` (`sleepEnabled = false`) und `F3` (`sleepEnabled = true`) erzeugten **exakt dieselbe Spike-Anzahl (`1.056`)**. 480 simulierte Millisekunden (`120 × 4 ms`) reichen nicht aus, um im `PhysiologicalSubstrate` einen echten Übergang von `Wake` nach `Nrem`/`Rem` auszulösen.
- **Negativresultat #2 (unkalibrierte Rückkopplung):** Rohes `motor.attention`-Feedback in `F4` **erhöhte** die `sFPR` von **`91,3 % → 95,2 %`** (`Calm = 0,893` statt `0,729`), weil die unkalibrierte neuronale Aufmerksamkeit auch bei harmlosen Reizen hoch blieb.
- **Status der Hypothese „eigenständiger Nutzen des neuronalen Traummodus“:** weiterhin **`INCONCLUSIVE` / noch nicht nachgewiesen** — ein ehrlicher Befund, der genau zeigt, was als Nächstes benötigt wird (längere Schlafdruck-Integration bis `SleepStage::Rem` + kalibrierte Output-Readout-Schicht).

---

## 3. Ereignisweiser Vault-Replay-Audit (`37.329` reale Datensätze, nur aggregiert)

| Metrik | Wert |
|---|---:|
| **`TP`** (real `S3/S4`, Replay `S3/S4`) | **`170`** |
| **`TN`** (real `S0–S2`, Replay `S0–S2`) | **`37.121`** |
| **`FP`** | **`11`** |
| **`FN`** | **`27`** |
| **Genauigkeit (Accuracy)** | **`99,90 %`** |
| **Präzision (Precision)** | **`93,92 %`** |
| **Recall** | **`86,29 %`** |

Das zeitnormalisierte Relaxationsmodell (`expm1(-dt / tau)`, `tau = 12 s`) rekonstruiert **37.291 / 37.329 (99,90 %)** der real protokollierten Immunzustände korrekt auf Einzelereignisebene.
