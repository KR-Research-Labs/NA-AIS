# 04 – Sicherheits- und Lizenzprüfung

## 1. Lokaler Secret-Scan

- **Umfang:** 1.437 Text-/Quellcodedateien unter `H:\AI_Secure` (ohne `.git`, `node_modules`, `build`, Binärdateien).
- **Ergebnis:** 4 Treffer des Musters `GenericSecretAssign`:
  - `Cerberus-Guard\locales\translations.ts` (UI-Übersetzung)
  - `Mycelia-Security-SDK\html\mycelia_web_mysql.py` (Demo-Webanwendung)
  - `Mycelia-Security-SDK\html\mycelia_web_server.py` (Demo-Webanwendung)
  - `Mycelia-Security-SDK\html\mycelia_web_shop.py` (Demo-Webanwendung)
- **Maßnahme:** Keine der vier Dateien wird nach `TATARUS-AEGIS-Sentinel` kopiert oder eingebunden. Keine privaten Schlüssel (`BEGIN PRIVATE KEY`), AWS-Keys, GitHub-Tokens oder OpenAI-Keys gefunden.

## 2. Kritische Sicherheitsfunde in den Ausgangsprojekten

1. **AI-Shield Kernel-Treiber (`platform/windows/installer/*.inf`):** Keine produktionsreife Microsoft-EV-/WHQL-Signatur im Workspace. **Konsequenz:** Keine automatische Treiberinstallation auf dem Host; Betrieb erfolgt im **unterstützten User-Mode** mit transparenter Kennzeichnung des aktiven Betriebsmodus.
2. **Mycelia `mycelia_core.c`:** Enthält Platzhalterdefinition `\\.\VramExploitDevice` (`IOCTL_GET_VRAM_MAP_INFO`) und absichtliches Scheduling-Indeterminismus-Muster. **Konsequenz:** Diese IOCTL-Referenzen werden **nicht** übernommen. Stattdessen implementiert Sentinel eine saubere, deterministische OpenCL-Feldberechnung mit CPU-Fallback.
3. **Experimentelle Mycelia-Kryptografie (`CipherCore_NoiseCtrl`):** Nicht unabhängig kryptografisch auditiert. **Konsequenz:** Primäre Integrität und Signierung über **Windows CNG (`BCrypt`)**.
4. **Cerberus-Guard:** Basiert auf Node.js und enthält LLM-Provider-Adapter. **Konsequenz:** Keine Node.js-Laufzeit und keine externen Cloud-LLM-Aufrufe in Sentinel; nur ausgewählte deterministische Heuristiken/Protokolldekoder werden nativ in C++20 umgesetzt.

## 3. Lizenzübersicht & Kompatibilitätsbewertung

| Projekt | Lizenz | Hinweis |
|---|---|---|
| `AI-Shield` | Apache 2.0 | Kompatibel, Copyright-/NOTICE-Beibehaltung |
| `Cerberus-Guard` | Apache 2.0 | Kompatibel, Copyright-/NOTICE-Beibehaltung |
| `CC_OpenCl_Enterprise` | Apache 2.0 | Kompatibel, Copyright-/NOTICE-Beibehaltung |
| `Axion` | MIT | Kompatibel (Copyright 2026 Ralf Krümmel) |
| `TATARUS-Research` | **GPLv3** | Copyleft – eine statische/direkte Einbindung in eine distribuierte Binärdatei stellt das kombinierte Werk unter GPLv3-Bedingungen, sofern keine separate Lizenzierung durch den Rechteinhaber (Ralf Krümmel / KR Research Labs) erfolgt. |
| `Tatarus-6` | **GPLv3** | Referenzprojekt; nicht direkt verlinkt |
| `KR-Mycelia-Memory` | **PolyForm Noncommercial 1.0.0** | Nur nicht-kommerzielle Nutzung; wird daher nur als Architekturreferenz genutzt und **nicht** direkt verlinkt |
| `AI-Port-Monitoring` | Eigene Copyright-Lizenz | Nur als Benchmark-Referenz genutzt |
| `Mycelia-Organismic-Cyber-Defense`, `Mycelia-Security-SDK`, `Mycelia-Anticheat`, `MathResearchEngine` | Keine LICENSE-Datei | Gehören zum KR-Research-Labs-Repository-Bestand; vor externer Veröffentlichung formale Lizenzdateien ergänzen |

> **Rechtlicher Hinweis:** Da sämtliche Ausgangsprojekte von Ralf Krümmel / KR Research Labs stammen, ist die interne Forschungs- und Pilotentwicklung zulässig. Für eine externe kommerzielle Distribution muss das kombinierte Lizenzmodell (GPLv3 vs. Apache 2.0 / proprietär) vom Rechteinhaber formal geklärt werden.
