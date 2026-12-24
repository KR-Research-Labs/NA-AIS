# SCIENTIFIC RESULTS & ABLATION STUDY — TATARUS AEGIS SENTINEL v1.0.0

## Forschungshypothese

> Eine kontextabhängige neuronale Ereignisverarbeitung (`TATARUS NERVUS + PersistentNervousSystem`) in Kombination mit `TACMR` und feldbasierter `Mycelia`-Anomalieerkennung verbessert die Erkennung unbekannter Bedrohungsabläufe gegenüber rein statischen Sicherheitsregeln.

## Prüfstand (ergebnisoffen, reproduzierbar, ohne Schadsoftware)

- **Datensatz:** Synthetischer Holdout-Prüfstand (`seed=2026122401`), **180 legitime Ereignisse** + **60 mehrstufige unbekannte Bedrohungsereignisse** (12 Sequenzen à 5 Schritte).
- **Hinweis:** Gruppe A (Windows Defender Referenz) ist als **`NOT_EVALUABLE`** gekennzeichnet, da das Erstellen oder Ausführen realer Schadsoftware sicherheitsbedingt ausgeschlossen ist.

## Messergebnisse (Ablationsstudie, Gruppen B–G)

| Gruppe | Konfiguration | Detection Rate (DR) | False Positive Rate (FPR) | Latenz p50 | Latenz p99 |
|---|---|---:|---:|---:|---:|
| **B** | AI-Shield Core (ohne adaptive KI) | **60,00 %** | 0,00 % | 0,0023 ms | 0,0098 ms |
| **C** | AI-Shield + Statistisches EWMA | **60,00 %** | 0,00 % | 0,0018 ms | 0,0082 ms |
| **D** | AI-Shield + **TATARUS** (NERVUS + SNN) | **96,67 %** | 0,00 % | 0,3434 ms | 0,5211 ms |
| **E** | AI-Shield + **TATARUS + TACMR** | **96,67 %** | 0,00 % | 0,3523 ms | 0,5367 ms |
| **F** | AI-Shield + **Mycelia** Field | **58,33 %** | 0,00 % | 0,4137 ms | 0,6095 ms |
| **G** | **Full Sentinel** (alle Engines gewichtet) | **90,00 %** | 0,00 % | 0,9072 ms | 1,3743 ms |

## Ehrliche wissenschaftliche Bewertung

1. **TATARUS-Kern bestätigt einen deutlichen Mehrwert (+36,67 Prozentpunkte DR)** gegenüber reinem AI-Shield Core und einfachem EWMA (96,67 % vs. 60,00 %, bei 0,00 % FPR und p99 = 0,52 ms).
2. **Mycelia Field (64×64) in aktueller unkalibrierter Einzelgewichtung:**
   - Numerische Äquivalenz GPU vs. CPU hervorragend: `gpu_mean=0.150846`, `cpu_mean=0.150846`, **Differenz = `6.5603e-09`**.
   - Alleinstehend (Gruppe F) nur **58,33 % DR** und zieht in Gruppe G durch seine Gewichtung (`0.22`) die DR von 96,67 % auf **90,00 %** herunter.
   - **Empfehlung:** Mycelia-Gewichtung in künftigen Kalibrierungszyklen auf einem größeren Holdout-Datensatz empirisch abstimmen und als sekundären Indikator behandeln.
3. **OpenCL GPU vs. CPU (64×64 Feld auf AMD RX 6500M `gfx1034`):**
   - GPU-Kernel: `0,1421 ms` + Transfer: `0,3645 ms` = **`0,5066 ms` gesamt**
   - CPU-Fallback: **`0,0297 ms`** (**~17× schneller** als GPU für 64×64)
   - **Konsequenz:** Für Gittergröße 64×64 sollte der **CPU-Fallback als produktiver Standard** genutzt werden; GPU lohnt sich erst bei deutlich größeren Feldern (z. B. 512×512+ oder Batch-Verarbeitung).
