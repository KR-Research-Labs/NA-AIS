# CHANGELOG 1.2.0 – Verified Immunity

- **NEU:** `core/key_manager.hpp/.cpp` — Versionierte DPAPI-/CNG-Schlüsselverwaltung mit restriktiven DACLs, Schlüsselrotation und Schutz gegen stillen Schlüsselersatz.
- **NEU:** `core/event_bus.hpp/.cpp` — Bounded, priorisierter Event Bus mit Duplikaterkennung, Event-Time/Receive-Time und Überlastschutz.
- **NEU:** `testlab/vi_verification_suite.cpp` — Akzeptanzsuite (`VI-A01..A18`, `VI-PAR`, 100 Neustarts + 10.001 Ereignisse).
- **FIX (P0):** `forensics/evidence_vault.cpp` — Vollständig neustartfeste, transaktionale Ereigniskette (`V2`, `kgen`, `FlushFileBuffers`, authentisierte Checkpoints, `CorruptedPreserved`).
- **FIX (P0):** `enforcement/enforcement_engine.cpp` — Unveränderliche `ProcessIdentity` (`PID + creation FILETIME`), 8-stufiges `ActionState`, persistentes HMAC-Quarantäne-Manifest, Pre-Restore-SHA-256-Prüfung, Reparse-Point-Schutz, reversible Firewall-Regeln `TAS120_*`.
- **FIX (P0):** `sensors/windows_sensors.cpp` — Strikte 7-stufige `TrustStatus`-Trennung und faires Round-Robin-Speicherscanning.
- **FIX (P1):** `immune/tatarus_immune_core.cpp` — Prozessisolierte Bedrohungszustände und zeitnormalisierte Dynamik (`alpha(dt) = -expm1(-dt / tau)`).
- **FIX (P1):** `correlation/correlation_engine.cpp` — Nicht-zirkuläres TACMR-Lernen mit mehrdimensionaler Programmidentität.
