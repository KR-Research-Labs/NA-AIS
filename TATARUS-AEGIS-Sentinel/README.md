# NA-AIS — Neurobiologically Inspired Adaptive Artificial Immune System for Windows

<p align="center">
  <strong>Neurobiologically Inspired Adaptive Artificial Immune System for Windows 11 x64</strong><br />
  <em>Version 1.9.5 — Lossless Collector Outbox &amp; Idempotent ACK (formerly TATARUS AEGIS Sentinel)</em>
</p>

<p align="center">
  <img alt="Platform" src="https://img.shields.io/badge/platform-Windows%2011%20x64-0078D6?style=flat-square&logo=windows" />
  <img alt="Standard" src="https://img.shields.io/badge/C%2B%2B-23%20(%2FW4%20%2FWX)-00599C?style=flat-square&logo=cplusplus" />
  <img alt="Version" src="https://img.shields.io/badge/version-1.9.5--Lossless%20Collector%20Outbox-2ea44f?style=flat-square" />
  <img alt="RAM" src="https://img.shields.io/badge/total%20RAM-~51--58%20MB%20(4%20procs)-informational?style=flat-square" />
  <img alt="Cloud" src="https://img.shields.io/badge/cloud%20dependency-none%20(100%25%20local)-success?style=flat-square" />
  <img alt="Installer" src="https://img.shields.io/badge/installer-WiX%20MSI%20(Signed)-5C2D91?style=flat-square" />
</p>

---

## Overview

**TATARUS AEGIS Sentinel** is a native C++23 adaptive endpoint defense platform and independent forensic observer developed by **Ralf Krümmel** at **KR Research Labs**.

It originated from a real-world **screenshot-injection spyware incident** reported by an acquaintance — a class of threat that injects into legitimate running processes, captures screen data silently, and exfiltrates it without leaving obvious file signatures. Instead of relying solely on static virus signatures, Sentinel observes **system behavior, temporal event sequences, process identity, and authorized context** — running **100% locally** with zero cloud requirement and zero external LLM dependency.

> **Deutsch:** Die aktuelle Architektur-Dokumentation findest du in [`TATARUS-AEGIS-Sentinel/DOCUMENTATION/NA-AIS_1.9.0_DOKUMENTATION.md`](TATARUS-AEGIS-Sentinel/DOCUMENTATION/NA-AIS_1.9.0_DOKUMENTATION.md), den aktuellen Testbericht in [`TATARUS-AEGIS-Sentinel/NA-AIS_v1.9.5-Testresultate.md`](TATARUS-AEGIS-Sentinel/NA-AIS_v1.9.5-Testresultate.md) sowie [`Warum.md`](Warum.md).

> **v1.9.5 Highlights:** **Lossless Collector Outbox & Idempotent ACK** (bounded durable `collector_outbox.tsv` with FIFO drain after HMAC-authenticated `ACK|<seq>|OK|<hmac>`, transactional cursor commit & gap detection), **full multi-segment Evidence Vault verification** at service startup (`verify_segment_chain_with_keys`, traversal guard, `.rotation.intent` crash recovery, `MISSING_OR_TRUNCATED_VAULT` fail-closed lock), **handle-bound quarantine** (`FILE_SHARE_READ`, inline `BCrypt` SHA-256, `FileRenameInfo`, zero unsafe cross-volume fallback, `RESTORE_INTENT` WAL), **`DPAPI-V1:` policy anti-rollback** (rejects plaintext legacy state), **strict PID+CreationTime circuit-breaker retry**, **`PIPE_REJECT_REMOTE_CLIENTS`** ControlPipe, **File-ID trust cache**, **pinned GitHub Actions CI** (**81 / 81 unit tests PASS**, **12 / 12 VI PASS**, **4 / 4 Watchdog PASS**, `/W4 /WX`, 0 warnings), and **self-signed WiX MSI installer** (`Observe` default). *Note: 168h soak test (`SOAK-01`) marked `NOT_RUN_BY_REQUEST`.*

---

## Architecture

```mermaid
flowchart LR
    subgraph Sensors["1. Fused Windows Telemetry"]
        P["User-Mode Polling\n(Toolhelp32, VirtualQueryEx,\nIP Helper, SetupAPI)"]
        E["ETW Real-Time\n(Kernel-Process)"]
        S["NERVUS Sysmon Bridge\n(EvtSubscribe: EID 1,3,5,7,8,10,11,12-14,22,23,25,26)"]
    end

    subgraph Core["2. Immune & Correlation Core"]
        B["Prioritized Event Bus\n& Sensor Fusion Engine"]
        A["AI-Shield Core\n(Causal Graph & Audit Chain)"]
        T["TATARUS / NERVUS / TACMR\n(Process-Isolated Dynamics)"]
        M["Mycelia Field Engine\n(CPU Default / OpenCL)"]
    end

    subgraph Control["3. Deterministic Enforcement & Forensics"]
        G["Deterministic Policy Gate\n(Observe / Protect)"]
        EN["Enforcement Engine\n(App-Scoped Firewall, Suspend, WAL Quarantine)"]
        V["Evidence Vault V2\n(SHA-256 + HMAC, DPAPI/CNG Keys)"]
        UI["Native Win32 Dashboard\n& System Tray Alerts"]
    end

    P --> B
    E --> B
    S --> B
    B --> A --> G
    B --> T --> G
    B --> M --> G
    G --> EN
    G --> V
    V --> UI
```

### Core Components
| Component | Responsibility |
|---|---|
| **`sensors/windows_sensors`** | Live process, SHA-256, Authenticode, TCP/UDP IPv4/IPv6, USB/HID, persistence & round-robin RWX memory scanner |
| **`sensors/etw_sensor`** | Native `Microsoft-Windows-Kernel-Process` ETW consumer with real `FILETIME` event timestamps |
| **`sensors/sysmon_bridge`** | Allowlist-free native C++23 `EvtSubscribe` bridge (`EID 1,3,5,7,8,10,11,12-14,22,23,25,26`) with directed `source -> target` causality (`causal_edge`, `target_pid`), `CallTrace` backing check (`UNKNOWN(...)`), signature-aware `EID 7`, and structural `Services\` persistence filtering (only `ImagePath`/`ServiceDll`/`Start`/`FailureCommand` on `EID 13`) |
| **`adapters/ai_shield`** | Static integration of AI-Shield Core (causal graph, audit chain, policy contracts) |
| **`immune/tatarus_immune_core`** | Static integration of `TATARUS-Research` (`NERVUS`, neural network, physiology, cognition, time-normalized dynamics, process-isolated threat load) with **Impact vs. Capability gating** (repeated single-domain capability events cap at `S2_SUSPICION`; `S3`/`S4` require impact evidence, multi-domain correlation, or a hard rule) |
| **`adapters/tacmr`** | Authenticated contextual memory with anti-poisoning and trust revocation |
| **`adapters/mycelia`** | Spatio-temporal anomaly field (deterministic CPU default; optional OpenCL backend verified on AMD Radeon RX 6500M) |
| **`policy/deterministic_policy_gate`** | Enforces hard rule invariants — AI scores alone **never** trigger automatic process containment or quarantine |
| **`enforcement/enforcement_engine`** | Handle-bound `PID + FILETIME` `NtSuspendProcess`, fail-closed HMAC-WAL transactional quarantine, app-scoped `TAS130_*` Windows Firewall rules |
| **`forensics/evidence_vault`** | Restart-safe chained JSONL vault with monotonic sequences, checkpoints, key rotation (`DPAPI`/`CNG`), and corruption lock |
| **`gui/main.cpp`** | Lightweight native Win32 dashboard (`DE/EN`), live 8×8 Mycelia heatmap, System Tray icon (`--minimized` autostart), deduplicated threshold alerts (`NIF_INFO`) |

---

## Verified Empirical Results

All measurements were produced on **Windows 11 x64** and **Windows 11 ↔ Ubuntu WSL 2** using the independent blind adversary-emulation lab **`SENTINEL-ATLAS v1.5.0`** (benign, disposable-child stimuli only — no malware, no simulated detections).

### 1. Controlled 4-Group Sensory Ablation (156 Real Trials, Identical Seed `202612241340`)
*TATARUS itself was left completely unchanged across all four groups.*

| Group | Live RAM | ETW Events | Sysmon Events | Bus Delivered | `ATLAS-06` (`CreateRemoteThread`) | `ATLAS-04` (225 ms Self-APC) | `CTRL-01` False Positives |
|---|---:|---:|---:|---:|---:|---:|---:|
| **`A_PollingOnly`** | 14.7 MiB | 0 | 0 | 556 | 0 / 3 | 0 / 3 | **0 / 3** |
| **`B_PollingAndETW`** | 16.7 MiB | 343 | 0 | 749 | 0 / 3 | 1 / 3 | **0 / 3** |
| **`C_PollingSysmon`** | 17.4 MiB | 0 | 1,486 | 1,884 | 2 / 3 | 2 / 3 | **0 / 3** |
| **`D_FullFusion`** | **19.2 MiB** | **343** | **1,492** | **2,220** | **3 / 3 (146–365 ms)** | **3 / 3 (100%)** | **0 / 3 (0.00%)** |

### 2. Elevated `Protect`-Mode End-to-End Validation
- **Autonomous Cross-OS Network Block (`172.22.2.247:50571`, Ubuntu WSL 2):**
  - `probe1_connected`: `true` → rule `TAS130_E_C_BCED_ED_50571` created autonomously → `probe2_connected`: `false` (`WSAEACCES`) → `autonomous_block_confirmed: true`.
- **Noisy Benign Controls:** `0 / 3` false positives across `CTRL-01`, `CTRL-02` (DLL + RDP enum), and `CTRL-03` (USB enum + self-APC).
- **Cross-OS Payload Integrity:** `6 / 6` transfers verified on Ubuntu WSL 2 via exact nonce + SHA-256.
- **Automated Test Suites (`v1.6.0`, updated `2026-12-25`):**
  - `sentinel_tests.exe`: **47 / 47 PASS** (incl. OpenCL RX 6500M `gfx1034`, `diff = 6.5603e-09`, plus `IMPACT-01/02`, `SYSMON-01a/b`, `SYSMON-02`, `SAFE-01`, `REG-01`, `TRUST-01`, `TRUST-SYNC-01`, `JIT-01`, `MULTISTAGE-01`, `VAULT-CP-01`, `CIRCUIT-01`, `RWX-DELTA-01`, `RWX-LIVE-01`, `EDGE-DEDUP-01`, `POLICY-AUTH-01`, `WATCHDOG-LEDGER-01`, `CAUSAL-ID-01`)
  - `sentinel_vi_suite.exe`: **12 / 12 PASS** (100 restarts, 10,001 events, key rotation, 4×250 parallel vault writes)
  - `sentinel_real_e2e.exe` & `sentinel_collector.exe --self-test`: **PASS**
  - **Isolated `Protect` validation (`testlab/RUN_ISOLATED_PROTECT_VALIDATION.ps1`):** **4 / 4 PASS** (fail-closed unsigned policy downgrade to `Observe`, signed policy `VALID_AUTHENTICATED` in `Protect`, `sentinel_real_e2e.exe`, `sentinel_watchdog.exe --once` recovery)
  - **MSI (`Observe` default):** `release/NA-AIS-1.6.0-x64.msi` (`1.32 MB`, SHA-256 `683976f9a1d12f6b165521489c0eab788cbfe1e30c3c231e1e6556f74a5e8ae3`, incl. `NaAisService`, `NaAisCollector` & `NaAisWatchdog` SCM services)
  - **Operational hardening status:** Crash-safe write-ahead HMAC-authenticated `suspended_ledger.tsv`, HMAC-authenticated `service_heartbeat.txt`, automatic `TatarusAegisWatchdog` SCM service (`--require-hmac`), identity-bound RWX external-access correlation (`target_ct` + `source_pid`/`source_proc`, `CAUSAL-ID-01`), and mandatory fail-closed HMAC policy in `Protect`/`Containment` mode are implemented and verified. Only the real **168-hour continuous soak run** remains to be completed.

---

## Installation (Windows 11 x64)

### Option A — WiX MSI Installer (Recommended for Live Protection)
```powershell
# Run in Administrator PowerShell:
pwsh -NoProfile -ExecutionPolicy Bypass -File .\installer\INSTALL_SENTINEL.ps1 -Mode Protect -InstallSysmon
```
Or double-click `release\NA-AIS-1.6.0-x64.msi` for the interactive WiX wizard (defaults to safe `Observe` mode; always verify clean logs before switching to `Protect`).
- Installs binaries to `C:\Program Files\NA-AIS\bin\`
- Stores config & evidence in `C:\ProgramData\NA-AIS\` (restricted ACL via language-independent SIDs: `SYSTEM` & `Administrators` full access, `Users` read-only)
- Registers and starts the automatic Windows SCM services `NaAisService`, `NaAisCollector`, and `NaAisWatchdog`
- Adds Start Menu shortcut and System Tray autostart (`--minimized`)

To uninstall cleanly (preserving forensic evidence by default; pass `-PurgeData` to remove):
```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\installer\UNINSTALL_SENTINEL.ps1
```

### Option B — Portable Release
Extract `TATARUS-AEGIS-Sentinel-1.4.0-Windows-x64.zip` anywhere and run:
- `START.cmd` — starts background service (`Observe` mode, local `runtime\` folder)
- `START_GUI.cmd` — launches dashboard & System Tray icon
- `STOP.cmd` — performs graceful shutdown with final Evidence Vault checkpoint

---

## Building from Source

### Prerequisites
- Windows 11 x64
- Visual Studio 2022 (MSVC C++23 toolchain, Windows 11 SDK) + CMake ≥ 3.24
- Optional (for MSI builds): WiX Toolset v4/v7 (`wix.exe` + `WixToolset.UI.wixext`)
- Optional (for Sysmon fusion): Microsoft Sysinternals Sysmon (`sysmon64.exe`)

### Build All Binaries & Run Tests
From the self-contained developer archive root:
```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\BUILD_ALL.ps1
```
Or build Sentinel directly with CMake:
```powershell
cmake -S . -B build -A x64
cmake --build build --config Release
.\build\Release\sentinel_tests.exe
.\build\Release\sentinel_vi_suite.exe
.\build\Release\sentinel_real_e2e.exe
.\build\Release\sentinel_collector.exe --self-test
```

### Rebuild the WiX MSI Installer
```powershell
pwsh -NoProfile -ExecutionPolicy Bypass -File .\installer\BUILD_MSI.ps1
```

---

## Honest Scope & Security Boundaries

- **User-mode + signed Microsoft Sysmon:** No unsigned experimental kernel drivers are installed. Sentinel runs safely alongside Windows Defender, Secure Boot, HVCI, and UAC without disabling any built-in protection.
- **Network enforcement scope:** App-scoped Windows Firewall rules (`TAS130_*`) reliably block outbound connections to external hosts (`WSAEACCES`). Loopback (`127.0.0.1`) traffic bypasses this layer and requires a signed WFP driver for full interception.
- **Distribution hardening:** Before public/commercial rollout, add Authenticode code signing certificates and HMAC-signed `network_policy.json.hmac` policies.
- **No secrets in releases:** All release and developer archives are verified to contain zero `.key`, `.dpapi`, `.jsonl`, `.wal`, or runtime vault files.

---

## Documentation Index

- **Full System Documentation (DE):** [`DOCUMENTATION/TATARUS_AEGIS_SENTINEL_1.4.0_DOKUMENTATION.md`](DOCUMENTATION/TATARUS_AEGIS_SENTINEL_1.4.0_DOKUMENTATION.md)
- **4-Group Sensory Ablation Report:** `SENTINEL-ATLAS/VALIDATION/SENSORY_ABLATION_V160_CONTEXT_AWARE_REPORT.md`
- **Sysmon vs. Sentinel Baseline Report:** `SENTINEL-ATLAS/VALIDATION/ATLAS_V150_SYSMON_REPORT.md`
- **Developer Archive Guide:** `DEVELOPER_README.md` (included in `Developer-Full.zip`)

---

## License & Attribution

Developed by **Ralf Krümmel** — **KR Research Labs**.

This project integrates static, read-only components from sibling research projects with their respective licenses:
- **AI-Shield Core** — Apache License 2.0
- **CC_OpenCl_Enterprise (OpenCL headers)** — Apache License 2.0
- **TATARUS-Research (`NERVUS`, SNN, `TACMR`)** — GNU General Public License v3.0 (GPLv3)

Because GPLv3 components are statically linked into the native executables, combined binary distributions must comply with GPLv3 obligations.

---

<p align="center">
  <sub>Built with precision &amp; empirical rigor — KR Research Labs · Windows 11 x64</sub>
</p>
