# ABLATION STUDY — TATARUS AEGIS SENTINEL v1.0.0

Siehe maschinenlesbare Rohdaten: [ablation_results.json](file:///H:/AI_Secure/TATARUS-AEGIS-Sentinel/VALIDATION/ablation_results.json)

## Kernaussagen

- **Stärkste Konfiguration auf aktuellem Holdout-Datensatz:** Gruppe **D / E (`AI-Shield + TATARUS [+ TACMR]`)** mit **96,67 % Detection Rate**, **0,00 % FPR** und **p99 < 0,54 ms**.
- **Statistische Baseline (Gruppe C):** EWMA erreichte **60,00 % DR** (identisch mit Gruppe B), da es keine mehrstufige zeitliche Kontextintegration durchführt.
- **Mycelia-Feld-Engine (Gruppe F):** Erreichte **58,33 % DR** bei unkalibrierter Schwelle `0.45`; liefert jedoch ein unabhängiges, hochstabiles mathematisches Fehlersignal (`GPU/CPU diff = 6.56e-9`).
- **Einschränkung:** Alle Werte stammen von einem reproduzierbaren synthetischen Holdout-Szenario (`n=240` Ereignisse). Eine abschließende empirische Kalibrierung mit realen, anonymisierten Telemetrieströmen aus einem isolierten Multi-Host-Labor steht noch aus.
