# 03 – Abhängigkeitsgraph (TATARUS AEGIS SENTINEL)

```mermaid
flowchart TD
    WIN["Windows 11 User-Mode APIs\n(Toolhelp32, IP Helper, SetupAPI, CNG BCrypt, Reg, SCM)"] --> SENS["NERVUS Sensor Suite\n(Process, Memory, Network, Device, RemoteAdmin, Persistence, Tamper)"]
    SENS --> NERV["NERVUS Adapter\n(TATARUS-Research tatarus::nervus::System)"]
    NERV --> CORR["Sentinel Correlation Engine\n(Event Provenance, Timeline, Causal Graph)"]

    AIS["AI-Shield Core (Apache 2.0)\naudit, causal_graph, policy, ransomware, process_guard, sha256"] --> CORR
    AIS --> GATE["Deterministic Policy Gate\n(Observe / Alert / Protect / Containment)"]

    NERV --> TAT["TATARUS Immune Core\n(NeuralNetwork + PhysiologicalSubstrate + 8 Threat Domains + S0..S5)"]
    TAT --> CORR
    TACMR["TACMR Immune Memory\n(AdaptiveContextualMemory: 4 Knowledge States + Validation Gate)"] --> TAT
    TACMR --> CORR

    MYC["Mycelia Field Anomaly Engine\n(OpenCL GPU Kernel on AMD RX 6500M + Deterministic CPU Fallback)"] --> CORR
    CERB["Cerberus Native Detectors\n(Protocol & PE/Heuristic Feature Extractors)"] --> SENS

    CORR --> GATE
    GATE --> ENF["Reversible Enforcement\n(Mode-Gated: Observe Default, Quarantine, Process/Policy Actions)"]
    GATE --> VAULT["Mycelia Evidence Vault\n(Windows CNG SHA-256 / HMAC, Monotonic Seq, Checkpoints)"]
    VAULT --> COLL["Independent Evidence Collector\n(Separate Process / Named Pipe / Loopback Verification)"]
    GATE --> SVC["sentinel_service.exe\n(Background Service / Headless Runtime)"]
    SVC --> GUI["sentinel_gui.exe\n(Native Win32 Dark Dashboard, DE/EN, Live Telemetry)"]
```

## Externe Abhängigkeiten

- **Laufzeit (Zero External Runtime Dependencies):**
  - Windows System DLLs: `kernel32`, `advapi32`, `user32`, `gdi32`, `comctl32`, `shell32`, `iphlpapi`, `ws2_32`, `bcrypt`, `crypt32`, `wintrust`, `setupapi`, `psapi`
  - Optional dynamisch geladen: `OpenCL.dll` (für AMD Radeon RX 6500M / iGPU; fällt automatisch deterministisch auf CPU zurück)
- **Build-Zeit:**
  - MSVC (Visual Studio 2022) + CMake + Windows SDK `10.0.26100.0`
  - Keine Cloud-APIs, keine Node.js-, Python- oder .NET-Laufzeitabhängigkeit in der produktiven Anwendung.
