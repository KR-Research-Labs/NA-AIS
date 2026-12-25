# NA-AIS v1.9.5 — Testresultate (Lossless Collector Outbox & Idempotent ACK)

**Release:** `NA-AIS v1.9.5` (*Lossless Collector Outbox & Idempotent ACK*)  
**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**Zielplattform:** Windows 11 x64 (`MSVC /W4 /WX`, C++23, Release, **0 Warnungen**)  
**Langzeittest (`SOAK-01`):** **`NOT_RUN_BY_REQUEST`**

---

## 1. Neuerungen gegenüber v1.9.4

- **Dauerhafte, begrenzte Outbox (`collector_outbox.tsv`, max. 4.096 Einträge)** in `service/main.cpp`:
  - `build_authenticated_envelope(...)` + `append_outbox_durable(...)` (atomar via `FlushFileBuffers` + `MoveFileExW`)
  - `drain_collector_outbox(...)` sendet ausstehende signierte Umschläge pro Tick in FIFO-Reihenfolge und entfernt sie erst nach gültigem **`ACK|<seq>|OK|<hmac>`**.
- **Idempotente Retransmission** in `collector/main.cpp`:
  - Persistiert `last_seq` und `last_envelope_hash` atomar in `collector_seq.state`.
  - Sendet der Service nach einem Crash zwischen Flush und ACK denselben signierten Datensatz erneut, antwortet der Collector wieder mit `ACK|<seq>|OK|<hmac>`, **ohne** den Datensatz doppelt zu speichern.
- Alle Korrekturen aus v1.9.3 & v1.9.4 bleiben vollständig erhalten (Multi-Segment-Vault-Prüfung, `.rotation.intent`, handlegebundene Quarantäne, `DPAPI-V1:` Policy-Anti-Rollback, Circuit-Breaker-Retry, aktualisierter Installer-Text).

---

## 2. Lokale Testergebnisse (`TEMP/TMP=H:\AI_Secure\tmp`)

- `na_ais_tests.exe`: **PASS = 81 / 81** (`FAIL = 0`)
- `na_ais_collector.exe --self-test`: **PASS** (`valid_env=1`, `replay_blocked=1`, `bad_hmac_blocked=1`, `gap_detected=1`)
- `SOAK-01` (168h): **`NOT_RUN_BY_REQUEST`**

---

## 3. Artefakte & Signatur

- Installer: `release/NA-AIS-1.9.5-x64.msi` (`2.183.168` Bytes, `Status=Valid` selbst-signiert: `CN=Ralf Krümmel, O=KR Research Labs, C=DE`)
- SHA-256: `881a8280211f39314146233c7ab7b925c8c75aa0d43a484e42d52095c2e6aefc`
- Prüfsummen: `release/RELEASE_SHA256SUMS_NA_AIS_v195.txt`
- Gepinnte Abhängigkeiten: `VALIDATION/DEPENDENCY_LOCK.json` (`TATARUS-Research` @ `399f7ceae98c94a5b98337b4cf2cf74923813c36`)
