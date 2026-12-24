# SECURITY EVALUATION — TATARUS AEGIS SENTINEL v1.0.0

## Bedrohungsabdeckung (User-Mode Pilot)

| Bedrohungsklasse | Aktive Sensoren / Engine | Schutzmaßnahme (Mode-abhängig) | Grenze |
|---|---|---|---|
| Nicht autorisierte Programmausführung | Process Sensor + AI-Shield `ProcessGuard` + CNG SHA-256 + `WinVerifyTrust` | Alert / Review / Quarantine (ab `Protect`) | Kein Kernel-Pre-Create-Block ohne signierten Treiber |
| Code-Injection / RWX-Speicher | Memory Integrity Sensor (`VirtualQueryEx`) + Cerberus PE | Alert / Korrelation | Kein Zugriff auf PPL/SYSTEM-Prozesse im User-Mode |
| Netzwerk / C2 / Exfiltration | Network Sensor (IPv4/IPv6 TCP/UDP + PID) + Cerberus Port-Heuristik + TATARUS | Alert / Korrelation | Kein Kernel-WFP-Drop ohne signierten WFP-Treiber |
| USB / HID / Massenspeicher | Device Sensor (`SetupAPI`) | Alert bei neuen Geräten außerhalb Baseline | Keine Hardware-Bus-Blockierung im User-Mode |
| Fernwartung | Remote Admin Sensor + Wartungsfensterkontext | Kontextabhängiges Alerting | Legitime Tools nur außerhalb Wartungsfenster auffällig |
| Persistenz | Persistence Sensor (`HKCU/HKLM Run/RunOnce`) | Alert / Korrelation | Read-only Überwachung |
| Manipulation / Tamper | Tamper Sensor (CNG SHA-256 Selbstprüfung) + Evidence Vault + Collector | Hard Rule `RULE_HARD_TAMPER_001` (nicht durch KI übersteuerbar) | Begrenzt bei kompromittiertem Admin/Kernel |
| Ransomware | AI-Shield `ransomware::Detector` + Korrelation | Hard Rule bei `confirmed` | Kein Minifilter-I/O-Stop ohne signierten Treiber |
| Screenshot-Spyware | Prozess-/Netzwerk-/Kontextkorrelation | Indirekte Verhaltensbewertung | Kein universeller OS-Screenshot-Blocker verfügbar |

## Verifizierte Sicherheitsinvarianten

1. **AI kann harte Regeln niemals außer Kraft setzen** (`POLICY-01`: PASS).
2. **Kritische Windows-Prozesse können nicht automatisch blockiert werden** (`POLICY-02`: PASS).
3. **Unbekannter/fehlerhafter Sensorstatus wird niemals als sicher gewertet** (`POLICY-03`: PASS).
4. **Standardmodus `Observe` führt niemals destruktive Blockierungen durch** (`POLICY-04`: PASS).
5. **Manipulierte Evidence-Vault-Kopien werden zu 100 % erkannt** (`SENT-A08c`: PASS).
6. **Manipulierte TACMR-Snapshots werden abgewiesen** (`SENT-A09e`: PASS).
