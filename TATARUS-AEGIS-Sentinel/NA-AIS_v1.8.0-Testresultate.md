# NA-AIS v1.8.0 – Approvals Management & Branded Installer: Testresultate

**Datum:** 2026-12-25  
**Entwickler:** Ralf Krümmel · KR Research Labs  
**System:** Windows 11 x64 (`MSVC`, `/W4 /WX`, 0 Warnungen, Release-Build `x64`)  
**MSI-Paket:** `release/NA-AIS-1.8.0-x64.msi` (`2,03 MB`, signiert)  
**SHA-256 (MSI):** `3ba7ee90d4c177d46db85a65ad598c6caf3bc1dc159851e3234b2f7e7c3bb174` *(in `release/RELEASE_SHA256SUMS_NA_AIS_v180.txt`)*  
**Signatur:** **`Valid`** — `CN=Ralf Krümmel, O=KR Research Labs, C=DE` (`RSA-3072`, `SHA-256`, RFC3161-Zeitstempel)  

---

## 1. Kernänderungen in v1.8.0 (inkl. v1.7.1–v1.7.4)

1. **Saubere Trennung von `Funde` & `Freigaben` (`service/main.cpp`, `gui/main.cpp`):**
   - Freigegebene `(SHA-256 + Pfad)`-Einträge werden (sofern keine harte Sicherheitsregel `hard_rule_triggered` greift) **nicht mehr** in `recent_assessments` / der Fundliste angezeigt; forensische Protokollierung im Evidence Vault bleibt vollständig erhalten.
   - `live_state.json` exportiert das aktive `"allowlist": [...]`-Array.
   - Neue Admin-ControlPipe-Aktion **`REVOKE`** (auditierbar als `UI_CONTROL_ACTION` im Evidence Vault) + neuer Tab **`Freigaben (N)`** mit Button **`Freigabe widerrufen`**.
2. **Sicherheits- & Recovery-Härtung (übernommen aus `v1.7.1` & `v1.7.3`):**
   - Allowlist-Prüfung **vor** `enforcer.execute(...)`; harte Sicherheitsregeln haben **immer Vorrang**.
   - Direktes `std::filesystem::remove(...)` entfernt — `ControlAction::Remove` nutzt ausschließlich die kontrollierte, reversible Quarantänetransaktion nach erneutem `SHA-256`-Check (`HASH_MISMATCH_ABORT`).
   - Manuelle Suspendierung läuft nach identitätsgebundener Prüfung (`GetProcessTimes` + `QueryFullProcessImageNameW`) verbindlich über `enforcer.suspend_process(...)` inklusive HMAC-signiertem Recovery-Ledger (`suspended_ledger.tsv`).
   - Service-seitige, gecachte `SHA-256`-Nachauflösung (max. 512 Einträge) für Events ohne mitgelieferten Datei-Hash.
3. **Installer & Authenticode-Signierung:**
   - Kurzer Titel **`NA-AIS v1.8.0`**, eigenes **NA-AIS-Schild-Logo** (`na_ais_dialog.bmp`, `na_ais_banner.bmp`), konfigurierbares **`NA_AIS_RUNTIME_DIR`**.
   - Englischer Lizenz-/Projekt-/Sicherheitshinweis (`installer/NA_AIS_License_Notice.rtf`, `GPL-3.0-only`, GitHub-Link).
   - Alle `na_ais_*.exe` und `NA-AIS-1.8.0-x64.msi` mit `SHA-256` + RFC3161-Zeitstempel signiert (`installer/SIGN_BINARIES.ps1`).

---

## 2. Automatisierte Testsuiten (alle `EXIT=0`)

| Testsuite | Ergebnis | Wichtige Messwerte |
|---|---|---|
| `na_ais_tests.exe` | **`63 / 63 PASS`** | Alle 62 bisherigen Tests + **`IPC-03`** (`REVOKE` mit 64-Hex-SHA-256 + Pfad); `Mycelia OpenCL GPU (gfx1034)` (`diff=6.5603e-09`) |
| `na_ais_vi_suite.exe` | **`12 / 12 PASS`** | `100` Restarts / `10.001` Events, Vault-Korruptionsschutz, `VI-A04` PID-Reuse-Schutz, Transactional Quarantine, paralleler Vault (`4×250=1.000`) |
| `na_ais_real_e2e.exe` | **`PASS`** | Reale Loopback-TCP-Erfassung (`127.0.0.1:53643`) → automatisches `BlockNetwork` → Evidence Vault + Quarantine-WAL-Recovery |
| `na_ais_collector.exe --self-test` | **`PASS`** | `valid_env=1(OK)`, `replay_blocked=1(REPLAY_OR_SEQUENCE_REGRESSION)`, `bad_hmac_blocked=1(HMAC_AUTHENTICATION_FAILED)` |

---

## 3. Live-Installation & Verifikation (`v1.8.0`)

### Dienste & Telemetrie (`C:\ProgramData\NA-AIS\runtime\live_state.json`)

| Messgröße | Wert |
|---|---|
| Dienste | `NaAisService`, `NaAisCollector`, `NaAisWatchdog`, `sysmon64` *(alle `Running` / `Automatic`)* |
| `version` | `1.8.0 (Interactive Control Plane)` |
| `mode` | **`Protect`** |
| `immune_state` | `S3_DEFENSE` |
| `tick` | `2793` |
| `working_set` (RAM) | `27.616 KB` (**`26,97 MiB`**) |
| `policy_status` | **`VALID_AUTHENTICATED`** *(ECDSA P-256)* |
| `collector_online` | **`True`** |
| `allowlist` | **`32` Einträge** dauerhaft freigegeben & sauber aus der Fundliste getrennt |
| `etw_sensor` | `ACTIVE` (`events=147`) |
| `sysmon_sensor` | `ACTIVE` (`events=16355`, `dropped=0`) |
| `sensor_health_summary` | **`active=7`, `degraded=0`, `unavailable=0`, `all_ok=true`** |
| `evidence_vault` | `records=161853`, `kgen=1`, `status=OK`, `write_errors=0`, `checkpoint_errors=0` |

### Forensische Vault- & Signaturprüfung

| Prüfung | Ergebnis |
|---|---|
| `na_ais_verify.exe` *(Live-Vault)* | **`VALID`** (`161.953` Records, **`0` Sequence gaps**, **`0` Hash mismatches**, **`0` HMAC mismatches**) |
| `na_ais_gui.exe` *(Authenticode)* | **`Valid`** (`CN=Ralf Krümmel, O=KR Research Labs, C=DE`, `HasTS=True`) |
| `na_ais_service.exe` *(Authenticode)* | **`Valid`** (`CN=Ralf Krümmel, O=KR Research Labs, C=DE`, `HasTS=True`) |
| `NA-AIS-1.8.0-x64.msi` *(Authenticode)* | **`Valid`** (`CN=Ralf Krümmel, O=KR Research Labs, C=DE`, `HasTS=True`) |

---

## 4. Bekannte, gewollte Einschränkungen

- **`System (PID 4)` ohne `SHA-256`:** Der Windows-Kernel-Systemprozess besitzt keine reguläre `.exe`-Datei auf der Festplatte. Daher bleibt `sha=-`, und manuelle UI-Aktionen (`Freigeben`, `Quarantäne`, `Entfernen`) werden bewusst **fail-closed verweigert**.
- **Selbst-signiertes Zertifikat:** Auf diesem System lokal vertraut (`Status=Valid`). Auf fremden Windows-PCs ist bis zum manuellen Import des öffentlichen `.cer` bzw. bis zur Beschaffung eines CA-Zertifikats (OV/EV / Azure Trusted Signing) die Warnung „Unbekannter Herausgeber“ zu erwarten.
- **User-Mode-Grenze:** Keine WHQL-signierten Kernel-Treiber; Microsoft Defender bleibt parallel aktiv.
- **168h-Langzeittest:** Ausstehend (`NOT_RUN`).
