# NA-AIS Validation Campaign 1.0 — Preregistered Protocol

**System:** **NA-AIS** (*Neurobiologically Inspired Adaptive Artificial Immune System for Windows*, v1.6.0, Git Baseline `d83f663`)  
**Organization:** KR Research Labs — Ralf Krümmel  
**Operating Scope:** Native Windows 11 x64 (`MSVC C++23`, `/W4 /WX`), User-Mode + signed Microsoft Sysmon (`ETW` + `Sysmon` fusion), Default Mode `Observe`.

## 1. Scientific Evaluation Axes

| # | Axis | Primary Metrics | Harness / Evidence |
|---|---|---|---|
| 1 | **168-Hour Continuous Soak** | Uptime, RAM slope (`KB/h`), event drops, vault/checkpoint errors | `testlab/RUN_SOAK_168H.ps1 -Hours 168` |
| 2 | **False Positive Rate (FPR)** | Benign control escalations to `S3`/`S4` and destructive actions | `VALIDATION/CAMPAIGN_1_0/RUN_CAMPAIGN_METRICS.ps1` |
| 3 | **Homeostasis & Recovery Time** | Time from spike (`S3`/`S4`) back to `S0`/`S1`, parasympathetic balance | `live_state.json` + `vault_v2.jsonl` |
| 4 | **Learning & Anti-Poisoning** | TACMR unvalidated rejection, revocation, authenticated reload | `na_ais_tests.exe` (`SENT-A09a..e`) |
| 5 | **Controlled Benign Emulation** | Multi-stage detection latency, directed causality, RWX delta | `na_ais_tests.exe` (`MULTISTAGE-01`, `RWX-LIVE-01`, `CAUSAL-ID-01`) |
| 6 | **Neural-On vs. Neural-Off Ablation** | Causal ablation deltas across sensory & neural conditions | `VALIDATION/CAMPAIGN_1_0/RUN_NEURAL_ABLATION.ps1` (`roh_causal_ablation.exe`) |
| 7 | **CPU / RAM / GPU Footprint** | Working set (MiB), OpenCL RX 6500M parity (`diff < 0.01`) | `na_ais_benchmark.exe`, `na_ais_tests.exe` (`SENT-A10b`) |
| 8 | **Crash Safety & Recovery** | Write-ahead HMAC ledger, tampered/unauth/PID-reuse rejection | `na_ais_watchdog_crash_test.exe` (`WD-CRASH-01..04`) |

## 2. Integrity & Honesty Rules

- **No simulated detections or fabricated metrics.** Any unexecuted axis (e.g., an incomplete 168h run) MUST be recorded as `NOT_RUN` or `PARTIAL`.
- **No secrets in public deposits.** The Zenodo packager strictly excludes `.key`, `.dpapi`, `.wal`, raw host `vault_v2.jsonl`, and machine-specific credentials.
- **Reproducibility:** Record exact Git commit SHA, MSI SHA-256, Windows build number, and compiler version with every run.
