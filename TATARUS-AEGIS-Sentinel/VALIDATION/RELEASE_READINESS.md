# RELEASE READINESS — TATARUS AEGIS SENTINEL v1.6.0

## Produktstatus

**`DEVELOPER_PILOT_READY (USER_MODE, Observe Default)` — Keine produktive Enterprise-Freigabe ohne EV/WHQL-Treibersignierung, 168h-Dauertest und externes Security-Audit.**

## Erreichte Meilensteine (Stand 2026-12-25)

- Vollständiger nativer MSVC-x64-Release-Build (`ALL_BUILD`) inkl. WiX-MSI (`release/TATARUS-AEGIS-Sentinel-1.6.0-x64.msi`, `1,24 MB`, SHA-256 `d63641df15f45f2c3bdabea9fad3e87804c7a7c350c73c9dafe075f435090952`, Standardmodus `Observe`)
- Echte Integration von `AI-Shield` (`ai_shield_core`), `TATARUS-Research` SDK v4.0.0 (`NERVUS` + `PersistentNervousSystem` + `TACMR` + `RobotMind`), nativem `Cerberus`-Port und `Mycelia` OpenCL-GPU + deterministischem CPU-Fallback
- **Allowlist-freie Kausal- & Wirkungsanalyse:** `target_pid` / `causal_edge` (`source -> target`), `CallTrace`-Backing-Prüfung (`UNKNOWN(...)`), CLR/JIT-Erkennung (`JIT-01`), Offline-Authenticode + `CryptCATAdmin` (`TRUST-01`), Impact- vs. Capability-Gating, atomare Checkpoints + Auto-Recovery + `dwServiceSpecificExitCode` (`VAULT-CP-01`), Anti-Self-DoS-Circuit-Breaker (`CIRCUIT-01`), Safety-Fix für `EID 23/26` (`SAFE-01`), strukturelle `Services\`-Persistenzprüfung (`REG-01`) und `installer/SIGN_BINARIES.ps1`
- **`40 / 40 PASS`** in `sentinel_tests.exe`, **`12 / 12 PASS`** in `sentinel_vi_suite.exe`, `sentinel_real_e2e` & `sentinel_collector --self-test` **`PASS`**
- Live-Neuinstallation (`25.12.2026 06:50`, `Observe`): Live **`trust=TRUSTED_PUBLISHER`** auf Sysmon-Events bestätigt, `0×` Registry-/Temp-/FileDelete-Fehlalarme, durchgehend `DRY_RUN_OBSERVE`

## Voraussetzung für spätere Produktionsfreigabe

1. Microsoft EV-/WHQL-Signierung der optionalen `AI-Shield`-Kerneltreiber (WFP / Minifilter / ProcessGuard)
2. 168-Stunden-Dauertest (`SENT-A14`) und isolierte VM-Recovery-Tests (`SENT-A13`)
3. Empirische Kalibrierung der `Mycelia`-Gewichtung und Schwellenwerte auf größeren realen Datensätzen
4. Unabhängiges externes Sicherheits- und Kryptografie-Audit
5. Formale Lizenzkonsolidierung (GPLv3 / Apache 2.0 / nicht lizenzierte Mycelia-Unterprojekte)
