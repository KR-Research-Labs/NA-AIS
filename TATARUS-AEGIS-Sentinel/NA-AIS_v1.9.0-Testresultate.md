# NA-AIS v1.9.0 – Enterprise Foundations: Testresultate

**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**System:** Windows 11 x64 (`MSVC`, `/W4 /WX`, 0 Warnungen, Release-Build `x64`)  
**MSI-Paket:** `release/NA-AIS-1.9.0-x64.msi` (`2,05 MB`, Authenticode-signiert)  
**SHA-256 (MSI):** `0bf312d1ae7f63787686ac90f08baa7a43bf98e5bb4c471456bfa0606dae3295` *(in `release/RELEASE_SHA256SUMS_NA_AIS_v190.txt`)*  
**Signatur:** `CN=Ralf Krümmel, O=KR Research Labs, C=DE` (`RSA-3072`, `SHA-256`, RFC3161-Zeitstempel)  

---

## 1. Neue Funktionen in v1.9.0

- **#3 Automatische Evidence-Vault-Rotation (`forensics/evidence_vault.*`):** Segment-Rotation ab `100 MiB` mit kryptografisch verkettetem `VAULT_ROTATION_ANCHOR` (`prev_segment`, `prev_seq`, `prev_head`, `rotation`).
- **#4 Quarantäne-Tab & `Restore` in der UI (`gui/main.cpp`, `service/control_pipe.*`, `enforcement/enforcement_engine.*`):** `list_quarantined()`, `ControlAction::Restore` und neuer Tab **`Quarantäne (N)`** mit **`Wiederherstellen`**.
- **#5 Policy-Tab (`ECDSA P-256`) in der UI:** Zeigt Status, Version, `Key-ID`, gesperrte Ports und IPs direkt aus `live_state.json`.
- **#6 Selbst-Rauschdämpfung & Screenshot-Kontext (`service/main.cpp`):** Eigene Routine-Writes (`\programdata\na-ais\runtime\`) der NA-AIS-Dienste landen nicht mehr in `recent_assessments`; `ImageLoad` von `dxgi.dll`, `gdi32full.dll`, `windowscodecs.dll` wird als `[ScreenCaptureContext]` markiert.
- **#7 Dynamisches `installer/UNINSTALL_SENTINEL.ps1`:** Ermittelt den installierten ProductCode dynamisch aus der Registry.
- **#8 Off-Host Evidence Pinning (`export_offhost_pin`):** Exportiert alle 40 Ticks einen HMAC-authentisierten Checkpoint-Anker nach `runtime\offhost_pin.json` (spiegelbar auf NAS/Netzlaufwerk).
- **#10 Fleet-Aggregator (`tools/fleet_status.ps1`):** Bündelt `live_state.json` mehrerer Endpoints in einer einheitlichen Tabelle.
- **#11 GitHub-Actions-CI (`.github/workflows/na_ais_ci.yml`):** Automatischer CMake-/Release-Build (`/W4 /WX`) + alle 4 Testsuiten.

---

## 2. Automatisierte Testsuiten (alle `EXIT=0`)

| Testsuite | Ergebnis | Wichtige Messwerte |
|---|---|---|
| `na_ais_tests.exe` | **`65 / 65 PASS`** | Alle 63 bisherigen Tests + **`IPC-04`** (`RESTORE` verlangt Quarantäne-ID) & **`PIN-01`** (`offhost_pin.json` Export) |
| `na_ais_vi_suite.exe` | **`12 / 12 PASS`** | `100` Restarts / `10.001` Events, Vault-Korruptionsschutz, `VI-A04` PID-Reuse-Schutz, Transactional Quarantine, paralleler Vault (`4×250=1.000`) |
| `na_ais_real_e2e.exe` | **`PASS`** | Reale Loopback-TCP-Erfassung → automatisches `BlockNetwork` → Evidence Vault + Quarantine-WAL-Recovery |
| `na_ais_collector.exe --self-test` | **`PASS`** | `valid_env=1(OK)`, `replay_blocked=1(REPLAY_OR_SEQUENCE_REGRESSION)`, `bad_hmac_blocked=1(HMAC_AUTHENTICATION_FAILED)` |

---

## 3. Offen (extern vorbereitet, bewusst nicht aktiviert)

- **#1 (168h-Soak-Test):** Skript `testlab/RUN_SOAK_168H.ps1` bereit; erfordert 7 echte Tage Laufzeit.
- **#2 (Öffentliches CA-Code-Signing):** `installer/SIGN_BINARIES.ps1` unterstützt `-PfxPath`; erfordert Identitätsprüfung/Kauf (OV/EV / Azure Trusted Signing).
- **#9 (WHQL-Kernel-Treiber):** Laborprojekte unter `build_kernel\` + `installer/Product_KernelLab.wxs` vorbereitet und **deaktiviert** (erfordert Microsoft-HLK/Hardware-Dev-Center).
