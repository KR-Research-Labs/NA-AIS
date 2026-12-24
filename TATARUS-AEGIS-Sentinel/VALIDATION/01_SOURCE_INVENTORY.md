# 01 – Vollständige Quellcodeinventur (TATARUS AEGIS SENTINEL)

- **Datum:** 2026-12-24
- **Workspace:** `H:\AI_Secure`
- **Zielprojekt:** `H:\AI_Secure\TATARUS-AEGIS-Sentinel`
- **OS:** Microsoft Windows 11 Pro Insider Preview 10.0.29728 Build 29728 (23,3 GB RAM)
- **CPU:** AMD Ryzen 5 5600H with Radeon Graphics (6C / 12T)
- **GPU:** AMD Radeon(TM) RX 6500M (Driver 32.0.11020.16) + AMD Radeon(TM) Graphics (Driver 31.0.21914.8004)
- **Toolchains:**
  - MSVC / Visual Studio 2022 Community & BuildTools (`cl.exe`, C++20/C++23)
  - Windows Kits: `10.0.10240.0`, `10.0.22621.0`, `10.0.26100.0`, `wdf`
  - KR Compiler: `H:\KR-Compiler\KR-Compiler-Windows-x64-v4.3.1` (`Toolchain: ready`)
  - OpenCL ICD: `C:\Windows\System32\OpenCL.dll` vorhanden
  - MSYS2 MinGW64 (`g++`, `rustc`, `python`), Go, Git, CMake

## Vorhandene Ausgangsprojekte

| Projekt | Dateien (ohne Build/Git) | Haupttechnologie | Lizenz | Reifegrad | Integrationsrolle |
|---|---:|---|---|---|---|
| **AI-Shield** | 419 | C++23 (`ai_shield_core`, 75+ Module), Windows-Platform, PS1, WDF/INF | Apache 2.0 | Implementiert und getestet (Core); Treiber unsigniert/Pilot | Technische Basis (`audit`, `causal_graph`, `policy`, `ransomware`, `process_guard`, `detection`, `risk`, `sha256`, `replay`) |
| **TATARUS-Research** | 135 | C++20 (`tatarus_neurobiology`, `tatarus_nervus`, `tatarus_cortex`, `tatarus_organism`) | GPLv3 | Implementiert und getestet | NERVUS-Leitungssystem, realer neuronaler TATARUS-Kern (`PhysiologicalSubstrate`, spiking/neural dynamics), TACMR (`AdaptiveContextualMemory`) |
| **Tatarus-6** | 226 | C++20 (SDK, Cortex, Imaginatio, UI) | GPLv3 | Implementiert, aber unzureichend getestet (für Security) | Referenz für Cortex-/Replay-Weiterentwicklung; keine doppelte Integration nötig (TATARUS-Research enthält NERVUS + TACMR) |
| **Mycelia-Organismic-Cyber-Defense** | 73 | C / OpenCL (`mycelia_core.c`, 19.168 Zeilen), `mycelia_driver.dll`, Port-Monitor | Keine LICENSE-Datei | Experimentell / Implementiert | Mycelia Field- & OpenCL-Anomalie-Engine (sauberer deterministischer OpenCL/CPU-Adapter ohne `VramExploitDevice`) |
| **Mycelia-Security-SDK** | 130 | C / OpenCL / Vulkan / Python | Keine LICENSE-Datei | Implementiert, teils experimentell | Kryptografische Vergleichsreferenz (`CipherCore_NoiseCtrl`, experimentell); primäre Krypto über Windows CNG |
| **CC_OpenCl_Enterprise** | 62 | C / OpenCL (`CC_OpenCL.c`, `CipherCore_NoiseCtrl.c`) | Apache 2.0 | Implementiert, aber unzureichend getestet | OpenCL-Header und Runtime-Referenz |
| **Mycelia-Anticheat** | 67 | C++ / C / OpenCL (`feature_builder`, `similarity`, `adapter`) | Keine LICENSE-Datei | Experimentell | Merkmalsextraktion und Ähnlichkeitsmetriken als Referenz für Mycelia-Anomaliefeatures |
| **KR-Mycelia-Memory** | 196 | C++ (`memory_store`, `secure_snapshot`, `agent_audit`, `process_hardening`) | PolyForm Noncommercial 1.0.0 | Implementiert, aber unzureichend getestet | Architekturreferenz für lokale Snapshots und Prozesshärtung |
| **Cerberus-Guard** | 96 | Node.js / JS / TS / React (`decoders/*`, `peParser.js`, `heuristicAnalyzer.js`) | Apache 2.0 | Implementiert, aber unzureichend getestet | Dekoder- und Heuristiklogik nativ nach C++20 überführt (kein Node.js in der produktiven Laufzeit) |
| **Axion** | 202 | C++ / Lean 4 (`LeanExtractor.lean`, `LeanSynthesizer.lean`) | MIT | Experimentell | Formale Verifikations- und Audit-Referenz |
| **MathResearchEngine** | 98 | C++ / Lean 4 | Keine LICENSE-Datei | Experimentell | Mathematische Validierungsreferenz |
| **AI-Port-Monitoring** | 18 | Python (`model.py`, `monitor.py`) | Custom Copyright (`kruemmel-python`) | Implementiert, aber unzureichend getestet | Statistische Baseline-Referenz für Port-/Netzwerkanomalien |

## Nicht zusätzlich im Workspace vorhandene optionale Projekte

- **TATARUS SDK NERVUS (eigenständiger Ordner):** Nicht als separater Ordner vorhanden; **ist jedoch vollständig in `TATARUS-Research/modules/tatarus_nervus/` und `include/tatarus/nervus.hpp` enthalten.**
- **AEGIS / AEGIS NEURAL (eigenständige Ordner):** Nicht vorhanden.

## Duplikate & Auswahlentscheidungen

1. **`tatarus_neurobiology` / `tatarus_cortex`:** Vorhanden in `TATARUS-Research` und `Tatarus-6`. **Entscheidung:** `TATARUS-Research` wird verwendet, da es `nervus.hpp/.cpp` und `contextual_memory.hpp/.cpp` (TACMR) enthält.
2. **`CipherCore_NoiseCtrl.c/h` & `CL/` Header:** Mehrfach vorhanden in `CC_OpenCl_Enterprise`, `Mycelia-Security-SDK`, `Mycelia-Organismic-Cyber-Defense`, `Mycelia-Anticheat`. **Entscheidung:** Nutzung der OpenCL-Header aus `CC_OpenCl_Enterprise` (Apache 2.0) und dynamisches Laden von `C:\Windows\System32\OpenCL.dll`. Experimentelle Krypto bleibt strikt opt-in/experimentell; produktive Integrität nutzt **Windows CNG (BCrypt/NCrypt)**.
3. **Lean-Dateien & `research_audit.cpp`:** Identisch in `Axion` und `MathResearchEngine`. **Entscheidung:** `Axion` (MIT) als Referenz.
4. **Prozess-, Netzwerk- und Audit-Basis:** **Entscheidung:** `AI-Shield` (Apache 2.0, `/W4 /WX`, C++23) als primäres Fundament; keine zweite parallele Audit- oder Policy-Basis.

## Geheimnis-Scan (lokal)

- Gescannte Dateien: **1.437**
- Treffer: **4** (ausschließlich `GenericSecretAssign` in nicht-integrierten Dateien: `Cerberus-Guard\locales\translations.ts`, `Mycelia-Security-SDK\html\mycelia_web_mysql.py`, `mycelia_web_server.py`, `mycelia_web_shop.py`).
- Es wurden **keine** privaten Schlüssel, API-Tokens oder Zugangsdaten in das neue Projekt übernommen oder ausgegeben.
