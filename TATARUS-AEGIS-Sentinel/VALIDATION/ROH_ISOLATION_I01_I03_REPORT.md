# ROH Isolation Suite (`ROH-I01`, `ROH-I02`, `ROH-I03`)

**Datum:** 2026-12-24  
**Projekt:** TATARUS AEGIS Sentinel (`KR Research Labs`)  
**Benchmark:** [`benchmarks/roh_isolation_i01_i03.cpp`](../benchmarks/roh_isolation_i01_i03.cpp)  
**Rohdaten:** [`VALIDATION/roh_isolation_i01_i03_results.json`](roh_isolation_i01_i03_results.json)  
**Original-Substrat:** Unverändertes `tatarus::neuro::PersistentNervousSystem` aus `TATARUS-Research`

---

## 1. `ROH-I01` – Snapshot-Konfiguration: Wird die Physiologie wirklich eingefroren?

Ein Snapshot aus einer Instanz mit `physiologyEnabled = true, physiologyTimeScale = 25.000` wurde in eine Instanz mit `physiologyEnabled = false, physiologyTimeScale = 1.0` geladen und anschließend **100 ms** simuliert.

| Messgröße | Ergebnis |
|---|---:|
| `phys_available_after_load` | **`true`** |
| `delta_circadian_hours` | **`+0.694444 h`** (`100 ms × 25.000 / 3.600.000`) |
| `delta_sleep_pressure` | **`+0.043403`** |
| `delta_sleep_transitions` | `0` |
| **Tatsächlich eingefroren?** | **`NO`** |

**Befund (`CONFIRMED`):** `loadSnapshot()` stellt die gespeicherte Physiologie-Konfiguration (`physiologyEnabled = true`, `physiologyTimeScale = 25.000`) wieder her und überschreibt die Konstruktor-Konfiguration. Das erklärt exakt die beobachteten `evalTr = 20/40` im vorherigen Commit `a71e240`.

---

## 2. `ROH-I02` – Synaptische Retentionstrajektorie (24 h Ruhephase, `scale = 25.000`)

| Modus | Anteil | `dist(w, w_init)` | `dist(w, w_post)` | `dist(w, w_cons0)` | `mean\|w - wc\|` | `tagSyn` | `creb` | `prot` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `WakePlastic` | `0.00` | `7.3613` | `0.0000` | `5.6054` | `0.1829` | `324` | `0.3266` | `0.0169` |
| `WakePlastic` | `0.25` | `7.3631` | `0.4239` | `5.5791` | `0.1742` | `285` | `0.2886` | `0.0023` |
| `WakePlastic` | `0.50` | `7.3631` | `0.4252` | `5.5790` | `0.1741` | `14` | `0.2784` | `0.0008` |
| `WakePlastic` | `0.75` | `7.3631` | `0.4252` | `5.5790` | `0.1741` | `0` | `0.3136` | `0.0064` |
| `WakePlastic` | `1.00` | `7.3631` | `0.4252` | `5.5790` | `0.1741` | `0` | `0.3152` | `0.0053` |
| `SleepPlastic` | `0.00` | `7.3613` | `0.0000` | `5.6054` | `0.1829` | `324` | `0.3266` | `0.0169` |
| `SleepPlastic` | `0.25` | `7.0326` | `0.7888` | `5.2016` | `0.1661` | `285` | `0.2886` | `0.0023` |
| `SleepPlastic` | `0.50` | `6.7665` | `1.1615` | `4.9194` | `0.1577` | `14` | `0.2784` | `0.0008` |
| `SleepPlastic` | `0.75` | `6.7666` | `1.1615` | `4.9195` | `0.1577` | `0` | `0.3135` | `0.0064` |
| `SleepPlastic` | `1.00` | **`6.5015`** | **`1.5153`** | **`4.6737`** | **`0.1500`** | `0` | `0.3149` | `0.0053` |

**Befund (`CONFIRMED`):**
- Im **Schlaf** ziehen sich die Gewichte systematisch **zurück in Richtung Ausgangszustand (`dInit`: `-11,7 %`) und in Richtung initial konsolidierter Basis (`dCons0`: `-16,6 %`)** — ein echtes synaptisches Downscaling / Homöostase-Verhalten.
- Im **Wachzustand** stagniert die Bewegung nach `frac = 0.25` (`dPost = 0.4252` vs. Schlaf **`1.5153`**, `3,56×` stärker).
- Alle `324` synaptischen Tags zerfallen zwischen `frac = 0.25` und `0.75` auf **`0`**; der Proteinpool bleibt klein (`0.0008–0.0169`).

---

## 3. `ROH-I03` – Neuromodulator-Gated Memory Retention (`I03-A`..`I03-D`, 3 Seeds)

Mittelwerte über `2026122401`, `2026122402`, `2026122403` (identisches `reward` und `novelty` für beide Klassen — **kein Label-Leak**):

| Bedingung | Reward / Novelty | Modus | `DA` (post) | `wL2` | `fastPre` | **`fastPost`** | **`Δfast`** | `filtPre` | `filtPost` |
|---|---|---|---:|---:|---:|---:|---:|---:|---:|
| `I03-A_neutral` | `0.0 / 0.0` | Wake | `0.020` | `0.2361` | `0.9210` | `0.3744` | `-0.5465` | `0.5536` | `0.3615` |
| `I03-A_neutral` | `0.0 / 0.0` | Sleep | `0.020` | `1.2895` | `0.9210` | `0.3919` | `-0.5290` | `0.5536` | `0.3636` |
| `I03-B_reward_only` | `0.3 / 0.0` | Wake | `0.022` | `0.6136` | `0.9245` | `0.3870` | `-0.5375` | `0.5541` | `0.3610` |
| `I03-B_reward_only` | `0.3 / 0.0` | Sleep | `0.022` | `1.5289` | `0.9245` | `0.3998` | `-0.5247` | `0.5541` | `0.3627` |
| `I03-C_novelty_only` | `0.0 / 0.3` | Wake | `0.020` | `0.2507` | `0.9214` | `0.3675` | `-0.5539` | `0.5532` | `0.3615` |
| `I03-C_novelty_only` | `0.0 / 0.3` | Sleep | `0.020` | `1.6175` | `0.9214` | `0.3842` | `-0.5372` | `0.5532` | `0.3635` |
| `I03-D_reward_novel` | `0.3 / 0.3` | Wake | `0.022` | `0.6016` | `0.9246` | `0.3899` | `-0.5347` | `0.5533` | `0.3608` |
| `I03-D_reward_novel` | `0.3 / 0.3` | Sleep | `0.022` | `1.5271` | `0.9246` | **`0.4093`** | **`-0.5153`** | `0.5533` | **`0.3640`** |

**Befund (`PARTIALLY_SUPPORTED`):**
1. **Schlaf schlägt Wake konsistent in allen 4 Bedingungen:** `fastPost` ist im Schlaf in **4/4** Bedingungen höher als im Wachzustand (`+0.0128` bis `+0.0194`).
2. **Reward (`I03-B`, `I03-D`) verstärkt die synaptische Dynamik deutlich (`2,6×` höhere `wL2` im Wake) und verbessert die Retention:** Die beste aller 8 Bedingungen ist **`I03-D_reward_novel + Sleep`** (`fastPost = 0.4093`, `+0.0349` über `I03-A Wake`).
3. **Ehrliche Einordnung der Effektgröße:** Der Hauptverlust (`fastM: ~0.92 → ~0.37–0.41`) bleibt bestehen, weil bei `reward = 0.3` nur ein schwaches Dopaminsignal (`DA = 0.021–0.023`) ankommt und alle synaptischen Tags nach `frac = 0.75` auf `0` abgeklungen sind.
