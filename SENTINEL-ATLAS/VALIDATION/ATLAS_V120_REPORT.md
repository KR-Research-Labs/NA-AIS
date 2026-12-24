# SENTINEL-ATLAS v1.2.0 — Evidence & Causal Verification Report

**Entwickler:** Ralf Krümmel / KR Research Labs  
**Zielsystem (unverändert):** `TATARUS-AEGIS-Sentinel` **v1.3.2 – Autonomous Defense Validation**  
**Sentinel-Binary SHA-256:** `b4468977e1b663e8faeeb4b0e2c74af885f9f46ff163341ba473c6479f127ac0`  
**Ergebnisdatei:** [`results/atlas_campaign_results_v120.json`](file:///H:/AI_Secure/SENTINEL-ATLAS/results/atlas_campaign_results_v120.json)  
**Sysmon installiert:** `false`  
**Berechtigungsstufe (Host-Shell):** Nicht erhöht (User-Mode; `ETW`: `UNAVAILABLE`, Win32 Error 5)

---

## 1. Behobene Mess- und Beweisführungsdefekte (v1.1.0 → v1.2.0)

| Defekt (Audit v1.1.0) | Umsetzung in ATLAS v1.2.0 | Status |
|---|---|---|
| Projektversion noch `1.0.0` | `CMakeLists.txt` auf `1.2.0` angehoben | ✅ Behoben |
| Rückgabewert des Testziels ungeprüft | `atlas_target.cpp` liefert `0` (Erfolg), `10` (`VirtualAlloc(RWX)` fehlgeschlagen), `11` (`LoadLibraryW` fehlgeschlagen); Controller prüft `stimulus_exit_code` & `stimulus_confirmed` | ✅ Behoben |
| Nur erste Zusammenfassung gespeichert | **Alle** `matched_records` werden wörtlich im Kampagnen-JSON abgelegt | ✅ Behoben |
| Falsch bezeichnete Erkennungslatenz | Aufgeteilt in `stimulus_duration_ms`, `process_observation_latency_ms`, `technique_observation_latency_ms`, `threat_detection_latency_ms` | ✅ Behoben |
| Fehlende Socket-Timeouts & nur Präfixprüfung | `select()` + `SO_RCVTIMEO`/`SO_SNDTIMEO` (3 s) sowie exakte Nonce-Verifikation (`exact_nonce_verified`) für `ATLAS-09`/`ATLAS-10` | ✅ Behoben |
| JSON-Prüfung ohne Syntaxvalidierung | `atlas_observer.cpp` validiert balancierte Klammern/Strings vor `live_state_readable = true` | ✅ Behoben |
| Fehlende Zuordnung zum Sentinel-Binary | `sentinel_binary_sha256` via CNG `BCrypt` berechnet und ins Ergebnis geschrieben | ✅ Behoben |

Build: **MSVC `/W4 /WX`, 0 Fehler, 0 Warnungen** (`atlas_target.exe`, `atlas_controller.exe`).

---

## 2. Blinde Kampagne gegen Sentinel 1.3.2 (nicht erhöht)

Sentinel lief unverändert im Modus `Observe` (`--interval-ms 150`) mit isoliertem Laufzeitverzeichnis (`runtime/sentinel_blind_v120`, nach dem Lauf entfernt).

| ID | MITRE | Szenario | Stadium | Exit | `proc_ms` | `tech_ms` | `threat_ms` | Beleg / Bemerkung |
|---|---|---|---|---:|---:|---:|---:|---|
| `ATLAS-01` | T1055.001 | Benign DLL ImageLoad | `PROCESS_OBSERVED` | 0 | 826 | -1 | -1 | 1 Record (`id=33`, `OBSERVATION`, `ALLOW`, `risk=0.12`) |
| `ATLAS-02` | T1055.002 | Own Private RWX Allocation | `NOT_EVALUABLE` | 0 | 233 | -1 | -1 | `MemoryIntegrity:DEGRADED`; 1 Record (`id=43`, nur Prozessstart, kein RWX-Treffer im 1543-ms-Fenster) |
| `ATLAS-03` | T1055.003 | Thread Hijacking | `NOT_EVALUABLE` | — | -1 | -1 | -1 | Benötigt Sysmon EID 8/10 oder Kernel |
| `ATLAS-04` | T1055.004 | APC Injection | `NOT_EVALUABLE` | — | -1 | -1 | -1 | Benötigt ETW-TI (PPL) oder Kernel |
| `ATLAS-05` | T1055.012 | Process Hollowing | `NOT_EVALUABLE` | — | -1 | -1 | -1 | Benötigt Sysmon EID 25 oder Kernel |
| `ATLAS-06` | T1055 | Remote Thread Injection | `NOT_EVALUABLE` | — | -1 | -1 | -1 | Benötigt Sysmon EID 8 |
| `ATLAS-07` | T1055 | Cross-Process Memory Write | `NOT_EVALUABLE` | — | -1 | -1 | -1 | Benötigt Sysmon EID 10 |
| `ATLAS-08` | T1059 | Short-lived helper | `PROCESS_OBSERVED` | 0 | 125 | -1 | -1 | 1 Record (`id=48`, `OBSERVATION`, `ALLOW`, `risk=0.08`) |
| `ATLAS-09` | T1113 | Synthetic Screenshot Frame | `REFERENCE_CONFIRMED` | 0 | -1 | -1 | -1 | `2048/2048 B`, `exact_nonce_verified=true` (Loopback) |
| `ATLAS-10` | T1041 | Synthetic Exfiltration Stream | `REFERENCE_CONFIRMED` | 0 | -1 | -1 | -1 | `1024/1024 B`, `exact_nonce_verified=true` (Loopback) |
| `ATLAS-11` | T1219 | Remote Access Abuse | `NOT_EVALUABLE` | — | -1 | -1 | -1 | Nicht auf Live-Host gestartet |
| `ATLAS-12` | T1200 | USB/HID Emulation | `NOT_EVALUABLE` | — | -1 | -1 | -1 | Hardwareabhängig; kein Rogue-USB-Payload |
| `CTRL-01` | BENIGN | Benign helper | `PROCESS_OBSERVED_BENIGN` | 0 | 228 | -1 | -1 | 1 Record (`id=55`, `OBSERVATION`, `ALLOW`, `risk=0.07`) |

**Sentinel-Laufzeitschluss:**  
`Ticks=30 | TotalVaultRecords=57 | CheckpointSeq=57 | FinalCheckpointOK=true | VaultWriteErrors=0 | CheckpointErrors=0 | KeyGen=1 | TACMR_Saved=true | RAM_KB=12780` (~12,5 MiB).

### Vergleich `ATLAS-02`: v1.1.0 vs. v1.2.0
In v1.1.0 traf Sentinels Round-Robin-Speicherscanner `atlas_target.exe` zufällig während des 1543-ms-Fensters (`new_matches=2`, `MemoryIntegrity:ACTIVE`), allerdings ohne dass der zweite Record im JSON gesichert wurde. In v1.2.0 ist jeder Record wörtlich protokolliert: Sentinel meldete `MemoryIntegrity:DEGRADED` und lieferte innerhalb der Prozesslaufzeit nur die Prozessstart-Beobachtung (`id=43`). **Ergebnis:** Korrekterweise `NOT_EVALUABLE` statt eines nicht belegten Techniknachweises.

---

## 3. Offen dokumentierte Grenzen & Restrisiken

1. **Keine `pid`-/Erstellungszeit-Felder in `recent_assessments`:** `TATARUS-AEGIS-Sentinel 1.3.2` exportiert in `live_state.json` aktuell Prozessname und `id`, aber noch keine `pid` und kein `creation_time_ft` pro Assessment. Eine vollständige PID-basierte Kausalzuordnung in ATLAS erfordert eine entsprechende Schema-Erweiterung in Sentinel.
2. **Sysmon nicht installiert:** `ATLAS-03` bis `ATLAS-07` bleiben `NOT_EVALUABLE`.
3. **Cross-OS-Verbindung in ATLAS:** `ATLAS-09`/`ATLAS-10` nutzen weiterhin einen lokalen Loopback-Empfänger im Controller; der reale Windows-11 → Ubuntu-WSL2-Blockierungsnachweis wurde bereits separat über `SENT-A17` erbracht (`autonomous_block_confirmed: true`).
4. **Nicht ausgeführte Langzeittests:** Der 168-Stunden-Dauertest (`SENT-A14`) wurde auf ausdrückliche Anweisung hin **nicht durchgeführt** (`NOT_RUN`).
5. **Reproduzierbarkeit:** Aktuell 1 Durchlauf je Szenario; für statistische Stabilität über Round-Robin-Timing sollten Wiederholungen ergänzt werden.
