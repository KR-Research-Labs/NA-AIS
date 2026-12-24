# PERFORMANCE REPORT — TATARUS AEGIS SENTINEL v1.0.0

| Metrik | Zielwert | Gemessener Wert | Status |
|---|---:|---:|---|
| Erkennungsrate Holdout (Gruppe D/E) | ≥ 95 % | **96,67 %** | ERREICHT (synthetischer Holdout) |
| Erkennungsrate Holdout (Gruppe G) | ≥ 95 % | **90,00 %** | UNTER ZIEL (Mycelia-Gewichtung kalibrieren) |
| Fehlblockierungen legitimer Testaktionen | ≤ 0,1 % | **0,00 %** (bei `n=180`, Observe Default) | ERREICHT (kleine Stichprobe) |
| Reaktionszeit harte Regeln / Basis-Policy p99 | ≤ 10 ms | **0,0098 ms** (Gruppe B) | ERREICHT |
| Neuronale Kontextanalyse p99 (TATARUS) | ≤ 250 ms | **0,5211 ms** | ERREICHT (~480× unter Budget) |
| RAM-Bedarf Basisdienst | ≤ 128 MB | **102,49 MB** (`104.948 KB`) | ERREICHT |
| Erkennung definierter Beweismittelmanipulation | 100 % | **100 %** (`SENT-A08c`) | ERREICHT |
| Compilerwarnungen im eigenen Code | 0 | **0** (`/W4 /WX`) | ERREICHT |
| Systemabstürze im 168h-Dauertest | 0 | **NOT_RUN** | OFFEN |

## Hardware & Umgebung

- **CPU:** AMD Ryzen 5 5600H (6C / 12T)
- **GPU:** AMD Radeon RX 6500M (`gfx1034`, OpenCL 1.2)
- **RAM:** 23,3 GB
- **OS:** Windows 11 Pro Insider Preview Build 29728 x64
