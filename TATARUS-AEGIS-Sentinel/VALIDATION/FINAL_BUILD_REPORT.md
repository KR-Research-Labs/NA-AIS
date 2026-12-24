# FINAL BUILD REPORT — TATARUS AEGIS SENTINEL v1.0.0

- **Datum:** 2026-12-24
- **Produkt:** TATARUS AEGIS SENTINEL v1.0.0
- **Entwickler / Organisation:** Ralf Krümmel / KR Research Labs
- **Pfad:** `H:\AI_Secure\TATARUS-AEGIS-Sentinel`
- **Compiler:** MSVC `19.44.35230.0` (Visual Studio 2022 Community/BuildTools), Windows SDK `10.0.26100.0`, Ziel-OS `Windows 11 Build 29728 x64`
- **Strict-Flags (eigener Sentinel-Code):** `/W4 /WX /permissive- /sdl /GS /EHsc`
- **Ergebnis:** **ERFOLGREICH — 0 Fehler, 0 Warnungen**

## Erzeugte Binärdateien (`build\Release\`)

| Artefakt | Typ | Zweck |
|---|---|---|
| `sentinel_service.exe` | Native x64 CLI/Service | Haupt-Hintergrunddienst (Sensoren, AI-Shield, NERVUS, TATARUS, TACMR, Mycelia, Policy Gate, Evidence Vault) |
| `sentinel_collector.exe` | Native x64 Service | Unabhängiger Evidence Collector (`\\.\pipe\TatarusAegisCollector`) |
| `sentinel_verify.exe` | Native x64 Tool | Unabhängige Verifikation von `vault.jsonl` (Sequenz, SHA-256-Kette, HMAC-SHA256) |
| `sentinel_gui.exe` | Native Win32 GUI | Dunkles Dashboard (DE/EN) mit Live-Telemetrie und Mycelia-Heatmap |
| `sentinel_tests.exe` | Native Test-Suite | 22 automatisierte Unit- & Integrationstests |
| `sentinel_benchmark.exe` | Wissenschaftlicher Prüfstand | Ablationsstudie (Gruppen B–G) + OpenCL GPU vs. CPU Mikrobenchmark |

## Verlinkte Forschungsbibliotheken (Originalprojekte unverändert!)

- `sentinel_ai_shield_core.lib` — kompiliert read-only aus `H:\AI_Secure\AI-Shield\src\` (`Apache 2.0`)
- `sentinel_tatarus_core.lib` — kompiliert read-only aus `H:\AI_Secure\TATARUS-Research\` (`GPLv3`: `nervus.cpp`, `tatarus_neural_network.cpp`, `tatarus_tissue.cpp`, `tatarus_physiology.cpp`, `tatarus_prospection.cpp`, `tatarus_cognition.cpp`, `tatarus_identity.cpp`, `contextual_memory.cpp`)
- `OpenCL.dll` — optional dynamisch geladen zur Laufzeit (`gfx1034` / AMD Radeon RX 6500M) mit deterministischem CPU-Fallback.

## Speicherort-Compliance

- Alle Quellcodes, Builds, temporären Dateien (`runtime\tmp`), Evidence-Logs (`runtime\evidence`) und Berichte liegen ausschließlich auf Laufwerk **`H:\AI_Secure\TATARUS-AEGIS-Sentinel`**.
- Unvermeidbare systeminterne Windows-Schreibvorgänge beschränken sich auf Betriebssystem-/MSBuild-Cache-Mechanismen; keine Sentinel-Installation oder Projektdateien wurden auf `C:\` abgelegt.
- Kein Originalprojekt unter `H:\AI_Secure` wurde verändert, überschrieben oder gelöscht.
