# RELEASE READINESS — NA-AIS v1.6.0

*Neurobiologically Inspired Adaptive Artificial Immune System for Windows* (ehemals *TATARUS AEGIS Sentinel*)

## Produktstatus

**`DEVELOPER_PILOT_READY (USER_MODE, Observe Default)` — Keine produktive Enterprise-Freigabe ohne EV/WHQL-Treibersignierung, abgeschlossenen 168h-Dauertest und externes Security-Audit.**

## Erreichte Meilensteine (Stand 2026-12-25)

- Vollständiger nativer MSVC-x64-Release-Build (`ALL_BUILD`) inkl. `NaAisService`, `NaAisCollector`, `NaAisWatchdog` (Write-Ahead HMAC-Ledger & HMAC-Heartbeat) und WiX-MSI (`release/NA-AIS-1.6.0-x64.msi`, `1,32 MB`, SHA-256 `683976f9a1d12f6b165521489c0eab788cbfe1e30c3c231e1e6556f74a5e8ae3`, Standardmodus `Observe`)
- Echte Integration von `AI-Shield` (`ai_shield_core`), `TATARUS-Research` SDK v4.0.0 (`NERVUS` + `PersistentNervousSystem` + `TACMR` + `RobotMind`), nativem `Cerberus`-Port und `Mycelia` OpenCL-GPU + deterministischem CPU-Fallback
- **Allowlist-freie Kausal- & Wirkungsanalyse (eingefroren):** Gemeinsamer Offline-Trust-Verifier (`WinVerifyTrust` + `CryptCATAdmin`), `target_pid` / `causal_edge`, `CallTrace`-Backing-Prüfung, speicherbereichsgenaue CLR/JIT-Validierung per `VirtualQueryEx` (`JIT-01`), Live-`EID 8/10` → RWX-Korrelation + dauerhafte Null-Baseline (`RWX-LIVE-01`), RWX-Delta-Tracking + FNV-1a-Metadaten-Fingerprint (`RWX-DELTA-01`), `EID 10`-Same-Edge-Deduplizierung (`EDGE-DEDUP-01`), Impact- vs. Capability-Gating, atomare Checkpoints + Auto-Recovery (`VAULT-CP-01`), Circuit-Breaker **inkl. automatischem Rollback** (`CIRCUIT-01`), Safety-Fix für `EID 23/26` (`SAFE-01`), strukturelle `Services\`-Persistenzprüfung (`REG-01`)
- **Betriebshärtung (2026-12-25):** Unabhängiger externer Recovery-Watchdog (`sentinel_watchdog.exe`, `WATCHDOG-LEDGER-01`), verpflichtend authentifizierte Enforcement-Policy (Fail-Closed in `Protect`/`Containment`, `POLICY-AUTH-01`), isoliertes `Protect`-Validierungsskript (`4/4 PASS`) und 168h-Soak-Test-Harness (`testlab/RUN_SOAK_168H.ps1`, 15-s-Baseline OK)
- **`47 / 47 PASS`** in `sentinel_tests.exe`, **`12 / 12 PASS`** in `sentinel_vi_suite.exe`, `sentinel_real_e2e` & `sentinel_collector --self-test` **`PASS`**

## Voraussetzung für spätere Produktionsfreigabe

1. Microsoft EV-/WHQL-Signierung der optionalen `AI-Shield`-Kerneltreiber (WFP / Minifilter / ProcessGuard)
2. Echter **168-Stunden-Dauerlauf** (`testlab/RUN_SOAK_168H.ps1 -Hours 168`, aktuell `NOT_RUN`) mit dokumentierten Kontrollversuchen
3. Empirische Kalibrierung der `Mycelia`-Gewichtung und Schwellenwerte auf größeren realen Datensätzen
4. Unabhängiges externes Sicherheits- und Kryptografie-Audit
5. Formale Lizenzkonsolidierung (GPLv3 / Apache 2.0 / nicht lizenzierte Mycelia-Unterprojekte)
