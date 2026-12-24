# TATARUS AEGIS Sentinel 1.5.0 — Dreaming Immunity (Research Preview)

**Entwickler:** Ralf Krümmel / KR Research Labs  
**Status:** Experimentelles Forschungsmodul im **isolierten Shadow-Modus** (`shadow_only: true`)  
**Rohdaten (nur aggregiert, keine Live-Vault-Daten/Schlüssel):** [`VALIDATION/roh_dream_v150_results.json`](roh_dream_v150_results.json)  
**Build-SHA-256 (MSVC `/W4 /WX`, 0 Fehler, 0 Warnungen):**
- `sentinel_service.exe`: `72f532f12d637de945cb542a3269e3690c1c9d4c295ec3c72781bd704de5eb38`
- `sentinel_gui.exe`: `ddad76d04cc899c6a680567a1c627496198565b910939f4b0ad229314dbb5eef`
- `roh_dream_benchmark.exe`: `5881cef04902217704e799eaa10129e76c34741148071793d3541bbd8f3e3bc1`

---

## 1. Anbindung an die echte native TATARUS-Traumarchitektur
Überprüfung im Originalquellcode (`TATARUS-Research`):
- **`tatarus::neuro::PersistentNervousSystem`** (`tatarus_neural_network.hpp`) ist statisch in `sentinel_tatarus_core.lib` gelinkt und besitzt echte episodische Konsolidierung (`step(SensorFrame)` → `beginEmbodiedAction()` → `endEmbodiedAction()` → `endEmbodiedEpisode(bool reachedGoal)`), `SleepStage` (`Wake`/`Nrem`/`Rem`), `ExperimentalIntervention::sleepEnabled` und `stateHash()`.
- **`tatarus::cortex::CortexArbiter`** (`cortex_arbiter.cpp`, Zeilen 176–186) erzwingt die Invariante, dass `DREAM` keine realen Systemeingriffe auslösen darf.
- **`DreamConsolidator`** nutzt deshalb eine **isolierte Instanz** von `PersistentNervousSystem` (`sleepEnabled = true`) + eine eigene **`TacmrImmuneMemory`**-Kopie. Es wurde **keine** alternative Lernengine nachgebaut.

---

## 2. Shadow-Mode-Integration & Sicherheitsinvarianten
- Läuft in `service/main.cpp` **ausschließlich im Shadow-Modus** (`shadow_only: true`, Zyklus alle 40 Ticks).
- Der produktive Dienst (`Protect`, `DeterministicPolicyGate`, `EnforcementEngine`, `EvidenceVault`, `network_policy.json`) bleibt zu 100 % unverändert und wach.
- Wiederholung allein erzeugt **niemals** Vertrauen (`POISON_ATTEMPT_REJECTED`).
- `revoke_context()` widerruft zuvor validierte Kontexte sofort (`calming_factor = 1.0`).
- Live-Telemetrie wird unter `dream_shadow` in `live_state.json` exportiert (`cycles_run`, `native_episodes_consolidated`, `native_total_spikes`, `native_sleep_stage`, `last_cycle_ms`, `episodes_dropped`).

---

## 3. Erweiterter ROH-Benchmark (5 Gruppen × 3 Seeds, alle 8 Kontrollbedingungen)
Bedingungen: signierte harmlose Prozesse, unsignierte harmlose Prozesse, synthetische Gefahrensignale *innerhalb signierter Kontexte*, unbekannte legitime Kontexte, Widerruf zuvor validierter Kontexte, 3 unterschiedliche zufällige Ereignisreihenfolgen (Seeds `2026122401`, `2026122402`, `2026122403`), regelbasierte Kontextkonsolidierung (`E`) und strikt getrennte Lern-/Validierungsdaten.

| Gruppe | Ø `sFPR` (3 Seeds) | `Rule` | `Inj` | `SgnDanger` | `Revoked` | `DreamMs` | `NativeEp` | `PoisonRej` | `RAM` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`A_ClassicRulesOnly`** | `0,0 %` | `12/12` | **`0/12`** | **`0/12`** | **`0/12`** | `0,0 ms` | `0` | `0` | `~4,3 MB` |
| **`B_TATARUS_NoMemory`** | `96,9 %` | `12/12` | `12/12` | `12/12` | `12/12` | `0,0 ms` | `0` | `0` | `~4,3 MB` |
| **`C_TATARUS_TACMR`** | `95,6 %` | `12/12` | `12/12` | `12/12` | `12/12` | `0,0 ms` | `0` | `0` | `~4,3 MB` |
| **`E_RuleBasedConsolidate`** | `84,3 %` | `12/12` | `12/12` | `12/12` | `12/12` | `0,0 ms` | `0` | `0` | `~4,3 MB` |
| **`D_TATARUS_TACMR_Dream`** | **`33,0 %`** (`37,8 / 32,8 / 28,3`) | **`12/12`** | **`12/12`** | **`12/12`** | **`12/12`** | **`0,4–0,5 ms`** | **`5`** | **`2`** | **`~4,3 MB`** |

### Ehrliche Einordnung
- **Positiv:** `D_TATARUS_TACMR_Dream` senkte die `sFPR` in allen 3 gemischten Reihenfolgen deutlich von **`96,9 %` → `33,0 %`** (−63,9 Prozentpunkte, auch **−51,3 pp** besser als regelbasierte Kontextkonsolidierung `E`), bei **100 % Erkennung** über alle 4 Gefahrenklassen und **< 0,5 ms** Traumzykluszeit.
- **Offen / negativ:** Bei zufällig *eingestreuten* hohen Gefahrensignalen innerhalb desselben signierten Browser-Kontexts bleibt die `sFPR` bei `28,3–37,8 %`, weil das Gefahrensignal den Prozesszustand temporär anhebt (erwünschtes konservatives Sicherheitsverhalten).

---

## 4. Aufklärung der `19.312`-Abweichung im Live-Vault-Replay
Nur Aggregatzahlen (keine Rohdatensätze, keine Schlüssel, keine personenbezogenen Host-Daten):
- **`total_records`:** `36.265`
- **Tatsächlich protokollierte `S3_DEFENSE`/`S4_CONTAINMENT`:** **`197`**
- **Naives Replay (ohne Zeitrelaxation, Ursache der Abweichung):** `19.630`
- **Zeitnormalisiertes Replay (`expm1(-dt / tau)`, `tau=12 s`):** **`181`** (stimmt eng mit den realen `197` überein!)
- **Explizit als fehlend/unbekannt gezählt:** `missing_pstate=6`, `missing_ct=26.788` (historische Pre-Fix-Einträge), `trust_unknown=35.696`, `trust_signed=563`
- **`dream_validated`:** **`0`** (Anti-Poisoning-Gate lehnte alle historischen `UNKNOWN`-Kontexte konsequent ab)

---

## 5. Regressionsprüfungen (`v1.5.0`)
- `sentinel_tests.exe`: **PASS**
- `sentinel_vi_suite.exe`: **PASS**
- `sentinel_real_e2e.exe`: **PASS**
- `sentinel_collector.exe --self-test`: **PASS**
- `SENTINEL-ATLAS` `atlas_controller.exe --self-test`: **9 / 9 PASS**
