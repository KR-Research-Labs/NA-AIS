# RELEASE READINESS — TATARUS AEGIS SENTINEL v1.6.0

## Produktstatus

**`DEVELOPER_PILOT_READY (USER_MODE, Observe Default)` — Keine produktive Enterprise-Freigabe ohne EV/WHQL-Treibersignierung, 168h-Dauertest und externes Security-Audit.**

## Erreichte Meilensteine (Stand 2026-12-25)

- Vollständiger nativer MSVC-x64-Release-Build (`ALL_BUILD`) inkl. WiX-MSI (`release/TATARUS-AEGIS-Sentinel-1.6.0-x64.msi`, `1,26 MB`, SHA-256 `7f253c64fb4be57212bafae494fd22cd984139cde0dba05d10ba137e2084f33d`, Standardmodus `Observe`)
- Echte Integration von `AI-Shield` (`ai_shield_core`), `TATARUS-Research` SDK v4.0.0 (`NERVUS` + `PersistentNervousSystem` + `TACMR` + `RobotMind`), nativem `Cerberus`-Port und `Mycelia` OpenCL-GPU + deterministischem CPU-Fallback
- **Allowlist-freie Kausal- & Wirkungsanalyse (bereit zum Einfrieren):** Gemeinsamer Offline-Trust-Verifier (`WinVerifyTrust` + `CryptCATAdmin`) für Sysmon & RWX-Polling (`TRUST-01`, `TRUST-SYNC-01`), `target_pid` / `causal_edge`, `CallTrace`-Backing-Prüfung, speicherbereichsgenaue CLR/JIT-Validierung per `VirtualQueryEx` (`JIT-01`), Live-`EID 8/10` → RWX-Korrelation (`record_external_mem_access` / `has_recent_external_mem_access`), dauerhafte Null-Baseline (`rwx_baselined_`, `RWX-LIVE-01`), RWX-Delta-Tracking inkl. schnellem (nicht-kryptografischem) 4-KB-FNV1a-Fingerprint und ehrlicher Meldung `Private RWX metadata unchanged: N` (`RWX-DELTA-01`), `EID 10`-Same-Edge-Deduplizierung (`EDGE-DEDUP-01`), Impact- vs. Capability-Gating, atomare Checkpoints + Auto-Recovery + `dwServiceSpecificExitCode` (`VAULT-CP-01`), Circuit-Breaker **inkl. automatischem Rollback** (`CIRCUIT-01`), Safety-Fix für `EID 23/26` (`SAFE-01`), strukturelle `Services\`-Persistenzprüfung (`REG-01`) und `installer/SIGN_BINARIES.ps1`
- **`44 / 44 PASS`** in `sentinel_tests.exe`, **`12 / 12 PASS`** in `sentinel_vi_suite.exe`, `sentinel_real_e2e` & `sentinel_collector --self-test` **`PASS`**
- Live-Neuinstallation (`25.12.2026 06:50`, `Observe`): Live **`trust=TRUSTED_PUBLISHER`** auf Sysmon-Events bestätigt, `0×` Registry-/Temp-/FileDelete-Fehlalarme, durchgehend `DRY_RUN_OBSERVE`

## Voraussetzung für spätere Produktionsfreigabe

1. Microsoft EV-/WHQL-Signierung der optionalen `AI-Shield`-Kerneltreiber (WFP / Minifilter / ProcessGuard)
2. 168-Stunden-Dauertest (`SENT-A14`, `NOT_RUN`) mit dokumentierten Kontrollversuchen und isolierte Validierung des `Protect`-Modus (`SENT-A13`)
3. Empirische Kalibrierung der `Mycelia`-Gewichtung und Schwellenwerte auf größeren realen Datensätzen
4. Unabhängiges externes Sicherheits- und Kryptografie-Audit
5. Formale Lizenzkonsolidierung (GPLv3 / Apache 2.0 / nicht lizenzierte Mycelia-Unterprojekte)
6. Verpflichtend authentifizierte Enforcement-Policy (Fail-Closed statt `VALID_UNAUTHENTICATED_PILOT`) und unabhängiger externer Recovery-Watchdog-Dienst
