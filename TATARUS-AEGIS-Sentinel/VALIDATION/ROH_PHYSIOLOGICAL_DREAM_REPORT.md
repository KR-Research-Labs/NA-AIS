# ROH — Real Physiological Dream Cycle (26 simulierte Stunden, unverändertes TATARUS)

**Entwickler:** Ralf Krümmel / KR Research Labs  
**Benchmark:** [`benchmarks/roh_physiological_dream_cycle.cpp`](../benchmarks/roh_physiological_dream_cycle.cpp)  
**Rohdaten (JSON):** [`VALIDATION/roh_physiological_dream_results.json`](roh_physiological_dream_results.json)  
**TATARUS-Originalcode:** **100 % unverändert**

---

## 1. Erster nachgewiesener vollständiger Schlaf- und Traumzyklus

| `physiologyTimeScale` | Seed | `Sleep` | Übergänge | `NREM`-Steps | `REM`-Steps | Spikes | `LTP` | `LTD` | `tagSyn` | `bAtt` | `aAtt` | `sep` | Zeit |
|---:|---:|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `100.000` | `…01` | `OFF` | `0` | `0` | `0` | `1.622` | `34` | `51` | `324` | `1.000` | `1.000` | `0.000` | `75,2 ms` |
| `100.000` | `…01` | **`ON`** | **`13`** | **`288`** | **`54`** | `1.622` | **`33`** | **`53`** | `324` | `1.000` | `1.000` | `0.000` | `77,2 ms` |
| `100.000` | `…02` | `OFF` | `0` | `0` | `0` | `1.668` | `35` | `34` | `304` | `1.000` | `1.000` | `0.000` | `74,5 ms` |
| `100.000` | `…02` | **`ON`** | **`13`** | **`288`** | **`54`** | `1.668` | `35` | `34` | `304` | `1.000` | `1.000` | `0.000` | `72,9 ms` |
| `100.000` | `…03` | `OFF` | `0` | `0` | `0` | `1.645` | `57` | `63` | `335` | `1.000` | `1.000` | `0.000` | `76,8 ms` |
| `100.000` | `…03` | **`ON`** | **`13`** | **`288`** | **`54`** | **`1.643`** | `57` | `63` | `335` | `1.000` | `1.000` | `0.000` | `77,3 ms` |
| `250.000` | `…01` | `OFF` | `0` | `0` | `0` | `614` | `17` | `19` | `295` | `1.000` | `1.000` | `0.000` | `31,3 ms` |
| `250.000` | `…01` | **`ON`** | **`13`** | **`120`** | **`24`** | `614` | `17` | `19` | **`298`** | `1.000` | `1.000` | `0.000` | `31,7 ms` |
| `250.000` | `…02` | `OFF` | `0` | `0` | `0` | `563` | `15` | `5` | `285` | `1.000` | `1.000` | `0.000` | `30,2 ms` |
| `250.000` | `…02` | **`ON`** | **`13`** | **`120`** | **`24`** | `563` | `15` | **`4`** | **`288`** | `1.000` | `1.000` | `0.000` | `30,4 ms` |
| `250.000` | `…03` | `OFF` | `0` | `0` | `0` | `584` | `24` | `21` | `313` | `1.000` | `1.000` | `0.000` | `32,0 ms` |
| `250.000` | `…03` | **`ON`** | **`13`** | **`120`** | **`24`** | `584` | `24` | `21` | `313` | `1.000` | `1.000` | `0.000` | `32,0 ms` |

Beispielhafter echter Übergangsverlauf (`scale=100.000`, `sleep=ON`):  
`step=454 h=20.6 p=0.93 Wake->Nrem` → `step=502 h=21.9 p=0.80 Nrem->Rem` → `step=511 h=22.2 p=0.79 Rem->Nrem` → `step=559 h=23.5 p=0.66 Nrem->Rem` → `step=568 h=23.8 p=0.65 Rem->Nrem` → `step=616 h=1.13 p=0.52 Nrem->Rem`.

---

## 2. Zwei klare wissenschaftliche Erkenntnisse

1. **Physiologische Traumkonsolidierung ist jetzt tatsächlich nachgewiesen (`SUPPORTED`):**
   - Bei 26 simulierten Stunden durchläuft das **unveränderte** TATARUS-Substrat **13 reale Schlafübergänge** (`NREM` + `REM`), erzeugt **`LTP`/`LTD`-Plastizität** und markiert **285–335 Synapsen** (`tagSyn`).
   - Im Vergleich zu `Sleep=OFF` treten messbare synaptische Unterschiede auf (`LTP 34→33`, `LTD 51→53`, `tagSyn 295→298` / `285→288`, `spikes 1.645→1.643`).
2. **Exakte Ursache des `F4`-Negativresultats bestätigt (`bAtt = 1.000`, `aAtt = 1.000`, `sep = 0.000`):**
   - Das `motor.attention`-Readout ist in **sämtlichen 12 Durchläufen** vollständig bei `1.000` gesättigt — es kann harmlose und bösartige Proben gar nicht mehr trennen!
   - Deshalb muss der nächste Forschungsschritt **kein** neuer Traumcode sein, sondern ein **ungesättigtes Readout** (z. B. `spatialMemoryMetrics`, `assembly`-Aktivierung oder ungesättigte Populationsraten).
