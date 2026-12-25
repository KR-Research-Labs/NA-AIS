# NA-AIS v1.6.2 – Cryptographic Trust Separation: Testresultate

**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**System:** Windows 11 x64 (Admin-Installation, User-Mode-Live-Schutz)  
**MSI-Paket:** `release/NA-AIS-1.6.2-x64.msi` (`1.417.216 Bytes`)  
**SHA-256 (MSI):** `e8645f4647b4aee1164cf28d458ce54b445670bd921407449dd9938104d16a5c` *(verifiziert gegen `release/RELEASE_SHA256SUMS_NA_AIS_v162.txt`)*  
**Dienste:** `NaAisService`, `NaAisCollector`, `NaAisWatchdog`, `sysmon64` *(alle `Running` / `Automatic`)*  

---

## 1. Automatisierte Testsuiten (installierte Binärdateien unter `C:\Program Files\NA-AIS\bin\`)

| Testsuite | Ergebnis | Exit-Code | Wichtige Messwerte |
|---|---|---:|---|
| `na_ais_tests.exe` | **`55 / 55 PASS`** | `0` | Alle 47 bisherigen Checks + **8 neue ECDSA-P256-Tests (`ECDSA-01` bis `ECDSA-08`)**; `Mycelia OpenCL GPU (gfx1034)` (`gpu_mean=0.150846`, `cpu_mean=0.150846`, `diff=6.5603e-09`) |
| `na_ais_vi_suite.exe` | **`12 / 12 PASS`** | `0` | 100 Restarts / 10.001 Events, Vault-Korruptionsschutz, PID-Reuse-Schutz (`VI-A04`), Transactional Quarantine, paralleler Vault (`4×250=1.000`) |
| `na_ais_real_e2e.exe` | **`PASS`** | `0` | Reale Loopback-TCP-Erfassung (`127.0.0.1:50490`) → automatisches `BlockNetwork` → Evidence Vault + Quarantine-WAL-Recovery |
| `na_ais_verify.exe` *(Live-Vault)* | **`VALID`** | `0` | **`27.835` Records** geprüft, **`0` Sequence gaps**, **`0` Hash mismatches**, **`0` HMAC mismatches** |
| `--verify-policy-ecdsa` | **`VALID_AUTHENTICATED`** | `0` | `version=1`, `key_id=0c9a1c37ba8d6493`, `4` Ports (`4444, 5555, 6667, 1337`), `0` IPs |

### Schwerpunkt v1.6.2: Asymmetrische Policy-Signierung (ECDSA P-256)

| Test-ID | Beschreibung | Ergebnis |
|---|---|---|
| `ECDSA-01` | Gültig per CNG ECDSA P-256 signierte Policy akzeptiert | **`PASS`** |
| `ECDSA-02` | Manipulierte Policy-JSON abgelehnt | **`PASS`** |
| `ECDSA-03` | Manipulierte `.sig`-Signaturdatei abgelehnt | **`PASS`** |
| `ECDSA-04` | Mit nicht vertrauenswürdigem Schlüssel signierte Policy abgelehnt | **`PASS`** |
| `ECDSA-05` | Verifikation ausschließlich mit Public-Key-Store (ohne Privatschlüssel) | **`PASS`** |
| `ECDSA-06` | Fehlende `.sig`-Datei schlägt unter `require_signed=true` fail-closed fehl | **`PASS`** |
| `ECDSA-07` | Anti-Rollback lehnt gültig signierte ältere Version (`v1 < v2`) ab | **`PASS`** |
| `ECDSA-08` | Kontrollierte Schlüsselrotation akzeptiert `v3` mit neuem Trusted Key | **`PASS`** |

---

## 2. Live-Installation & `Protect`-Modus

- **Installationspfad:** `C:\Program Files\NA-AIS\bin\` (Registry `DisplayVersion = 1.6.2.0`)
- **Privater Admin-Signing-Key (DPAPI):** `C:\Users\ralfk\.na_ais\admin_policy_signing.dpapi`
- **Public-Key-Store (`LocalSystem`):** `C:\ProgramData\NA-AIS\config\policy_trusted_keys.txt`
- **Signierte Policy:** `C:\ProgramData\NA-AIS\config\network_policy.json` + `.sig` (`version=1`)
- **ACLs:** Restriktiv gesetzt auf `C:\ProgramData\NA-AIS` (`SYSTEM` & `Administratoren` Vollzugriff, `Benutzer` nur Lesen/Ausführen)
- **System-Tray:** `na_ais_gui.exe --minimized` im Autostart (`HKLM\...\Run\NaAisTray`) und live gestartet

### Live-Telemetrie (`C:\ProgramData\NA-AIS\runtime\live_state.json`)

| Messgröße | Wert |
|---|---|
| `version` | `1.6.2 (Cryptographic Trust Separation)` |
| `mode` | **`Protect`** |
| `immune_state` | `S3_DEFENSE` *(dynamisch zwischen `S2_SUSPICION` und `S4_CONTAINMENT`)* |
| `tick` | `2217` |
| `policy_status` | **`VALID_AUTHENTICATED`** |
| `working_set` (RAM) | `29.628 KB` (**`28,93 MiB`**) |
| `evidence_vault` | `records=27864`, `kgen=1`, `status=OK`, `write_errors=0`, `checkpoint_errors=0` |
| `etw_sensor` | `ACTIVE` (`events=845`) |
| `sysmon_sensor` | `ACTIVE` (`events=20704`, `dropped=0`) |
| `sensor_fusion` | `polling_events=2632`, `sysmon_events=20704`, `fusion_dropped=0` |
| `sensor_health_summary` | **`active=7`, `degraded=0`, `unavailable=0`, `all_ok=true`** |

---

## 3. Live-Verifikation einzelner Schutzfunktionen

1. **Toast-Benachrichtigung & Trust-Gating (Echtfall):**
   - `OmenCommandCenterBackground.exe` (`PID 11640`, signiert von `CN=HP Inc.`, `Status: Valid`, `trust=TRUSTED_PUBLISHER`) löste wegen `4` privater RWX-Regionen und `Sysmon EID 10` (`UnbackedCallTrace`, `access_0x1f3fff` auf `Explorer.EXE`/`Antigravity.exe`) die Warnung `S3_DEFENSE | risk=0.5744` aus.
   - Aktion blieb korrekt auf **`REQUIRE_REVIEW`** (kein Fehl-Stopp einer signierten OEM-Anwendung).
2. **Persistenz-Prüfung (`HKLM\...\Run`):**
   - `3` erkannte System-Autostarts: `SecurityHealth`, `RtkAudUService`, `NaAisTray` — alle legitim.
3. **Netzwerkrichtlinie (`network_policy.json`):**
   - Blockiert konservativ C2-Kandidaten-Ports `4444, 5555, 6667, 1337` (`blocked_ips: []`). Keine aktiven TCP-Verbindungen auf diesen Ports.

---

## 4. Befunde & bekannte Einschränkungen (ehrlich dokumentiert)

- **Archivierter Alt-Vault (vor v1.6.2-Start):** Der vor dem Upgrade bestehende `vault_v2.jsonl` (`312.867` Records, Stand `25.12.2026 11:46`) schlug beim Start mit `SERVICE_EXIT_CODE=4` fehl (`Duplicate sequence 1633`). Die Dateien wurden **unverändert** nach `C:\ProgramData\NA-AIS\runtime\evidence_v2_backup_20261225_1200\` archiviert; der neue Vault ist fehlerfrei (`VALID`).
- **Intermittierendes `collector_online=false`:**
  - Nach der Archivierung begann der neue Vault wieder bei Sequenz `1`, weshalb `NaAisCollector` die Sequenzen `1..12322` bis `12:08:10` korrekt als `REPLAY_OR_SEQUENCE_REGRESSION` in `collector_rejected.log` abwies. Seit Sequenz `12323` werden neue Envelopes wieder laufend angenommen (`collector_seq.state` steigt weiter).
  - Unabhängig davon liefert `WaitNamedPipeW(L"\\.\pipe\NaAisCollector", 0)` in `service/main.cpp:807` mit Timeout `0 ms` bei kurz belegter Pipe punktuell `COLLECTOR=False` im `live_state.json`-Snapshot (z. B. auch bei Tick `2217`), obwohl `NaAisCollector` stabil auf `Running` steht. **Empfohlener kleiner Fix für v1.6.3:** kurzes Timeout (z. B. `50 ms`) oder Retry bzw. Pipe-Health aus dem letzten erfolgreichen Send-Zeitstempel ableiten.
- **Architektur-Grenze:** NA-AIS v1.6.2 läuft als **User-Mode-Live-Schutz** (keine WHQL-signierten Kernel-Treiber installiert). Microsoft Defender bleibt parallel aktiv.
- **168h-Langzeittest:** In dieser Session nicht durchgeführt (`NOT_RUN`).
