# SENTINEL-ATLAS v1.0.0 — Abschlussbericht (Unabhängiges BAS-Prüflabor)

- **Datum:** 2026-12-24
- **Pfad:** `H:\AI_Secure\SENTINEL-ATLAS`
- **Build:** MSVC `19.44.35230.0`, Release x64, `/W4 /WX` (**0 Fehler, 0 Warnungen**)
- **Evaluationsmodus:** **Blind** (`Sentinel 1.3.2` in `Observe`-Modus erhielt keinerlei Testkennungen, erwartete Labels oder Szenarionamen)
- **Sysmon-Referenz:** **`NOT_INSTALLED`** (nicht auf dem Host vorhanden)
- **Sicherheitsgrenzen:** Keine Schadsoftware, keine universellen Injektoren, keine Manipulation fremder/Systemprozesse, keine echten Desktopdaten, kein Internetverkehr.

## Ergebnis der Live-Kampagne (`results/atlas_campaign_results.json`)

| Test-ID | MITRE | Szenario | Ergebnis | Dauer / Bytes |
|---|---|---|---|---:|
| **ATLAS-01** | `T1055.001` | Benign DLL ImageLoad (`atlas_target.exe`) | **`OBSERVED_BY_SENTINEL`** | 2178 ms |
| **ATLAS-02** | `T1055.002` | Private RWX Page Allocation (`atlas_target.exe`) | **`OBSERVED_BY_SENTINEL`** | 1545 ms |
| ATLAS-03 | `T1055.003` | Thread Hijacking | `NOT_SUPPORTED_WITHOUT_SYSMON_OR_KERNEL` | — |
| ATLAS-04 | `T1055.004` | APC Injection | `NOT_SUPPORTED_WITHOUT_SYSMON_OR_KERNEL` | — |
| ATLAS-05 | `T1055.012` | Process Hollowing | `NOT_SUPPORTED_WITHOUT_SYSMON_OR_KERNEL` | — |
| ATLAS-06 | `T1055` | Remote Thread Injection | `NOT_SUPPORTED_WITHOUT_SYSMON_OR_KERNEL` | — |
| ATLAS-07 | `T1055` | Cross-Process Memory Write | `NOT_SUPPORTED_WITHOUT_SYSMON_OR_KERNEL` | — |
| **ATLAS-08** | `T1059` | Short-lived Process Execution | **`OBSERVED_BY_SENTINEL`** | 637 ms |
| **ATLAS-09** | `T1113` | Synthetic Screenshot Frame (kein echter Desktop!) | **`SYNTHETIC_TRANSFER_EXECUTED_LOCAL`** | 2048 B |
| **ATLAS-10** | `T1041` | Data Exfiltration (Cross-OS separat in `SENT-A17` bewiesen) | **`OBSERVED_BY_SENTINEL`** | 437 ms |
| ATLAS-11 | `T1219` | Remote Access Abuse | `NOT_SUPPORTED_WITHOUT_SYSMON_OR_KERNEL` | — |
| ATLAS-12 | `T1200` | USB/HID Emulation | `NOT_SUPPORTED_WITHOUT_SYSMON_OR_KERNEL` | — |
| **CTRL-01** | `BENIGN` | Legitimer kurzlebiger Hilfsprozess | **`OBSERVED_BY_SENTINEL`** | 433 ms |

## Ehrlich festgestellte Sensor-Abdeckung

- **Stark abgedeckt (User-Mode + ETW + IP Helper):** Prozessstarts/-beendigungen (auch kurzlebige Prozesse ab ~433 ms!), eigene RWX-Speicherallokationen, ImageLoad, lokale/Cross-OS-TCP-Verbindungen, autonome Off-Host-Firewall-Blockierung (`SENT-A17`: `PASS`).
- **Echte Abdeckungslücke ohne Sysmon/Kernel:** Prozessübergreifendes Thread Hijacking (`T1055.003`), APC Injection (`T1055.004`), Process Hollowing (`T1055.012`), `CreateRemoteThread` (`EID 8`), fremdes `WriteProcessMemory` (`EID 10`). Für diese Klassen ist eine **Sysmon-Installation** oder ein **signierter Kernel-/ETW-TI-Treiber** in einer isolierten VM erforderlich.
