# TATARUS AEGIS SENTINEL 1.6.0
## Integrated Immunity
### Biologisch inspiriertes digitales Immunsystem zur adaptiven Computerverteidigung

**Entwickler:** Ralf Krümmel  
**Organisation:** KR Research Labs  
**Version:** 1.6.0 – Integrated Immunity  
**Zielplattform:** Windows 11 x64  
**Technologie:** C++23, C, OpenCL, native Windows-Schnittstellen  
**Betriebsart:** Vollständig lokale Sicherheitsverarbeitung – kein Cloud-Zwang, keine externe KI erforderlich.

---

# 1. Motivation – Eine digitale Medizin gegen Schadsoftware

Mir wurde bekannt, dass es noch immer kleine und mittelständische Unternehmen (KMU) gibt, die durch unentdeckte Spionagesoftware immense wirtschaftliche Schäden erleiden können.

Besonders erschreckend finde ich dabei Schadsoftware, die unbemerkt Bildschirmaufnahmen erstellt und an externe Empfänger übermittelt. Solche Programme können über Wochen oder sogar Monate aktiv bleiben, ohne dass die betroffenen Unternehmen davon erfahren. Im Extremfall können Bildschirmaufnahmen im Sekundentakt angefertigt und übertragen werden.

Geschäftsgeheimnisse, vertrauliche Verträge, Kundendaten, Zahlungsinformationen und interne Kommunikation können dadurch fortlaufend offengelegt werden.

Unzureichend abgesicherte IT-Infrastrukturen, fehlende Überwachung, weitreichende administrative Zugriffsrechte und ungenügende forensische Kontrollmöglichkeiten können dazu beitragen, dass solche Angriffe lange unentdeckt bleiben.

Diese Erkenntnis brachte mich zu einer grundsätzlichen Überlegung:

**Warum sollte ich meine bereits entwickelten und erforschten KI-Technologien nicht unter realen Bedingungen erproben und untersuchen, ob sich daraus eine Art digitale Medizin gegen solche Angriffe entwickeln lässt?**

In meiner bisherigen Forschung beschäftige ich mich intensiv mit synthetischen Nervensystemen, biologisch inspirierten Lernmechanismen, kontextabhängiger Gedächtnisbildung, emergenten Systemen und mathematischer Anomalieerkennung.

Der menschliche Organismus verfügt über ein komplexes Verteidigungssystem. Er nimmt Veränderungen wahr, bewertet diese, reagiert auf Gefahren und entwickelt ein Gedächtnis für bereits erfahrene Bedrohungen.

Warum sollte sich ein ähnliches Prinzip nicht auch auf die Sicherheit eines Computers übertragen lassen?

Aus dieser Fragestellung entstand **TATARUS AEGIS Sentinel**.

Das Ziel war nicht die Entwicklung eines weiteren klassischen Virenscanners, sondern die praktische Übertragung meiner Forschungsarchitekturen auf ein reales sicherheitstechnisches Problem.

Sentinel soll einen Computer nicht ausschließlich anhand bekannter Schadsoftwaremerkmale schützen, sondern sein Verhalten kontinuierlich beobachten, Veränderungen bewerten, zeitliche Zusammenhänge erkennen und bei eindeutig bestätigten Regelverletzungen kontrollierte Schutzmaßnahmen auslösen.

Die biologische Analogie dient dabei als architektonisches Forschungsprinzip und nicht als Behauptung einer vollständigen Nachbildung des menschlichen Immunsystems.

---

# 2. Die Forschungsgrundlage

TATARUS AEGIS Sentinel vereint mehrere eigenständig entwickelte Technologien von KR Research Labs innerhalb einer gemeinsamen Sicherheitsarchitektur.

| Forschungstechnologie | Funktion innerhalb von Sentinel |
|---|---|
| TATARUS | Biologisch inspirierte, zeitabhängige Bedrohungsbewertung |
| NERVUS | Sensorische Verarbeitung und Integration von Systemereignissen |
| TACMR | Kontextabhängige Gedächtnisbildung und Neubewertung von Erfahrungen |
| Mycelia | Mathematische und feldbasierte Anomalieerkennung |
| AI-Shield | Technische Sicherheitsregeln, Auditierung und kausale Ereigniszusammenhänge |
| SENTINEL-ATLAS | Eigenständige experimentelle Sicherheitsvalidierung |

Diese Technologien wurden ursprünglich für unterschiedliche Forschungsbereiche entwickelt.

Sentinel führt sie zu einer praktischen Anwendung zusammen, ohne ihre jeweiligen wissenschaftlichen Grundlagen durch vereinfachte Nachbildungen zu ersetzen.

Die zentrale Forschungshypothese lautet:

**Eine kontextabhängige, zeitlich integrierte und biologisch inspirierte Verarbeitung von Sicherheitsereignissen könnte gefährliche Systementwicklungen differenzierter und möglicherweise früher erkennen als ausschließlich statische Sicherheitsregeln.**

Der tatsächliche Zusatznutzen dieser Architektur wird durch kontrollierte Vergleichsversuche untersucht. Eine generelle Überlegenheit gegenüber etablierten Sicherheitsprodukten ist bislang nicht nachgewiesen.

---

# 3. Das digitale Immunsystem

Sentinel überträgt ausgewählte funktionale Prinzipien biologischer Organismen auf eine technische Sicherheitsarchitektur.

| Biologisches Prinzip | Technische Umsetzung |
|---|---|
| Sinnesorgane | Windows-Sensorik, ETW und Sysmon |
| Nervensystem | NERVUS Sensor Fusion |
| Reizverarbeitung | TATARUS Immune Core |
| Bedrohungswahrnehmung | Dynamische ThreatLoad |
| Sensorische Regulation | Kontextabhängige Ereignisbewertung |
| Immungedächtnis | TACMR |
| Anomaliewahrnehmung | Mycelia |
| Immunreaktion | Deterministic Policy Gate und Enforcement Engine |
| Regeneration | Kontrollierte Wiederherstellung |
| Forensisches Gedächtnis | Evidence Vault |

Sentinel läuft als nativer Windows-Hintergrunddienst unter dem Namen `TatarusAegisSentinel`.

Der Dienst wird automatisch beim Systemstart aktiviert (`LocalSystem`) und arbeitet unabhängig von der grafischen Benutzeroberfläche.

In den Live-Messungen lag der Arbeitsspeicherverbrauch des Sentinel-Prozesses bei ungefähr **15 bis 20 MiB**. Der separate Ressourcenverbrauch von Windows, Sysmon und dessen Treiber ist darin nicht enthalten.

## 3.1 Sensorische Wahrnehmung

Damit ein Sicherheitssystem auf gefährliche Vorgänge reagieren kann, muss es diese zunächst wahrnehmen können.

Sentinel verwendet drei unterschiedliche Windows-Datenquellen.

### System-Snapshots – User-Mode-Polling

Die native Windows-Sensorik erfasst unter anderem:

- Laufende Prozesse und Prozessidentitäten
- Digitale Programmsignaturen
- SHA-256-Dateiprüfsummen
- TCP- und UDP-Endpunktinformationen
- IPv4- und IPv6-Netzwerkaktivitäten
- Angeschlossene USB- und HID-Geräte
- Autostart- und Persistenzmerkmale
- Zugängliche Speicherbereiche anderer Prozesse
- Hinweise auf ungewöhnliche Speicherberechtigungen
- Informationen über Fernwartung und Sitzungen

Die tatsächliche Abdeckung hängt von den verfügbaren Windows-Schnittstellen, den Berechtigungen und dem jeweiligen Sensormodus ab.

### Event Tracing for Windows – ETW

ETW ermöglicht die ereignisgetriebene Verarbeitung ausgewählter Betriebssystemaktivitäten.

Sentinel verwendet hierfür unter anderem den Windows-Provider:

`Microsoft-Windows-Kernel-Process`

Diese Sensorik ergänzt die intervallbasierte Beobachtung und verbessert insbesondere die Erfassung zeitlich begrenzter Prozessaktivitäten.

### NERVUS Sysmon Sensory Bridge

Über die native Windows Event Log API und `EvtSubscribe` verarbeitet Sentinel zusätzliche sicherheitsrelevante Ereignisse des Microsoft-Systemmonitors Sysmon.

| Event-ID | Sicherheitsrelevante Information |
|---:|---|
| 1 | Prozesserstellung |
| 3 | Netzwerkverbindung |
| 5 | Prozessbeendigung |
| 7 | Laden von Programmmodulen |
| 8 | Prozessübergreifende Thread-Erstellung |
| 10 | Prozesszugriffe und Zugriffsrechte |
| 25 | Erkannte Prozessmanipulationen |

Die Prozessidentifikation verwendet nach Verfügbarkeit die Prozess-ID und die exakte Windows-Prozesserstellungszeit (`FILETIME`).

Dadurch wird das Risiko einer Fehlzuordnung durch wiederverwendete Prozessnummern reduziert.

Fehlende oder unvollständige Identitätsinformationen müssen als Einschränkung der Beobachtungsqualität berücksichtigt werden.

---

# 4. Sensorfusion und adaptive Reizverarbeitung

Ein gewöhnlicher Windows-Rechner erzeugt kontinuierlich große Mengen legitimer Systemaktivitäten.

Programme laden Bibliotheken, greifen auf Speicherbereiche zu, kommunizieren über das Netzwerk oder werden durch Sicherheitssoftware überprüft.

Ein einzelnes auffälliges Ereignis ist deshalb nicht zwangsläufig ein Angriff.

Während der Entwicklung von Sentinel konnte dieses Problem experimentell beobachtet werden:

Die anfängliche Integration zusätzlicher Sysmon-Ereignisse führte zu einer erheblichen Zunahme von Bedrohungsmeldungen. Auch sämtliche legitimen Kontrollprozesse wurden in dieser ersten Pilotkampagne als verdächtig eingestuft.

Die zusätzliche Sensorik verbesserte somit die Wahrnehmung, führte zunächst aber zu einer Art sensorischer Überreizung.

Daraufhin wurde die kontextabhängige Verarbeitung der Sicherheitsereignisse überarbeitet (`GrantedAccess`-Bitmasken, System32-/WritablePath-Prüfung, Dämpfung vertrauenswürdiger OS-/AV-Quellen).

Die anschließende Vergleichskampagne zeigte eine deutlich selektivere Bewertung bei nahezu unveränderter Anzahl eingehender Sysmon-Ereignisse.

Dieser Entwicklungsprozess verdeutlicht einen grundlegenden Aspekt der Forschung:

**Mehr Informationen führen nicht automatisch zu besseren Entscheidungen. Entscheidend ist, wie ein System diese Informationen verarbeitet, gewichtet und in einen Zusammenhang bringt.**

Sentinel unterscheidet deshalb zwischen gewöhnlichen Aktivitäten, statistischen Auffälligkeiten, neuronalen Bedrohungshypothesen und bestätigten Sicherheitsregelverletzungen.

Die Ergebnisse der bisherigen Pilotkampagnen liefern Hinweise auf eine verbesserte Differenzierung. Ihre statistische Belastbarkeit muss durch größere unabhängige Testreihen weiter untersucht werden.

---

# 5. TATARUS Immune Core

Der TATARUS Immune Core verarbeitet die sensorischen Informationen innerhalb eines biologisch inspirierten, zeitabhängigen Zustandsmodells.

Dabei werden unter anderem folgende Größen berücksichtigt:

- Globale und prozessbezogene ThreatLoad
- Zeitliche Ereigniszusammenhänge
- Kontextabhängige Risikobewertungen
- Neuronale Aktivität
- Orientierung und Bedrohungszustände
- Historische Erfahrungen
- Mathematische Anomaliebewertungen

Die prozessbezogene Zustandsverwaltung reduziert eine unbeabsichtigte Übertragung von Bedrohungsbewertungen auf unbeteiligte Prozesse.

Einzelne neuronale Komponenten werden weiterhin gemeinsam genutzt. Eine vollständige Isolation sämtlicher neuronaler Einflüsse ist daher nicht vorausgesetzt.

## Immunzustände

| Zustand | Bedeutung |
|---|---|
| S0_HOMEOSTASIS | Unauffälliger Systemzustand |
| S1_ORIENTATION | Erhöhte Aufmerksamkeit |
| S2_SUSPICION | Verdächtige Entwicklung |
| S3_DEFENSE | Erhöhte Abwehrbereitschaft |
| S4_CONTAINMENT | Eindämmungszustand |
| S5_RECOVERY | Kontrollierte Wiederherstellung |

Die Immunzustände stellen interne Systembewertungen dar.

Eine erhöhte ThreatLoad ist weder ein Beweis für eine tatsächliche Infektion noch eine empirisch kalibrierte Angriffswahrscheinlichkeit.

---

# 6. TACMR – Das kontextabhängige Immungedächtnis

TACMR erweitert Sentinel um ein kontextabhängiges Sicherheitsgedächtnis.

Die Technologie wurde im Rahmen meiner Forschung zur kontextgebundenen Gedächtnisbildung in synthetischen Agentensystemen entwickelt.

Innerhalb von Sentinel dient TACMR dazu, bereits überprüfte Erfahrungen zu speichern, in vergleichbaren Situationen erneut zu berücksichtigen und bei veränderten Bedingungen neu zu bewerten.

Dabei unterscheidet TACMR folgende Wissenszustände:

| Wissenszustand | Bedeutung |
|---|---|
| VALID_APPLICABLE | Bestätigtes und aktuell anwendbares Wissen |
| VALID_SUSPENDED | Vorübergehend nicht anwendbares Wissen |
| INSUFFICIENTLY_VERIFIED | Nicht ausreichend überprüfte Erfahrung |
| DISPROVEN | Widerlegte Sicherheitsannahme |

Vertrauen ist damit kein dauerhaft unveränderlicher Zustand.

Wiederholt auftretendes Verhalten darf nicht allein aufgrund seiner Häufigkeit als legitim erlernt werden. Neue Sicherheitserfahrungen benötigen eine geeignete Validierungsgrundlage.

Der eigenständige Beitrag von TACMR zur Verbesserung der realen Angriffserkennung ist weiterhin Gegenstand wissenschaftlicher Untersuchungen.

---

# 7. Mycelia – Mathematische Anomalieerkennung

Mycelia ergänzt das neuronale Immunsystem durch eine feldbasierte mathematische Anomalieanalyse.

Die Engine verarbeitet geeignete Merkmale innerhalb eines räumlich-zeitlichen Simulationsfeldes.

Sie unterstützt sowohl CPU-basierte Berechnungen als auch Hardwarebeschleunigung über OpenCL.

Während der Entwicklung zeigte sich, dass bei kleinen Simulationsfeldern von 64 × 64 Elementen die CPU-Ausführung aufgrund der zusätzlichen GPU-Transferkosten deutlich effizienter sein kann.

In den dokumentierten Benchmarks war die CPU bei dieser konkreten Arbeitslast einschließlich der Datentransferkosten ungefähr 17-mal schneller.

Deshalb arbeitet Mycelia im regulären Echtzeitbetrieb standardmäßig im deterministischen CPU-Modus.

Die GPU-Beschleunigung bleibt als optionale Technologie für geeignete größere Berechnungen erhalten.

---

# 8. Welche Bedrohungsmerkmale Sentinel untersucht

| Bedrohungs- oder Verhaltensklasse | Verwendete Erkennungsmerkmale |
|---|---|
| Code-Injektion | Prozessübergreifende Thread-Erstellung und auffällige Prozesszugriffe |
| Verdächtiges DLL-Nachladen | Modulaktivitäten und Programmpfadkontext |
| Speicheranomalien | Auffällige Speicherregionen und Speicherberechtigungen |
| Prozessmanipulation | Verfügbare Sysmon- und Speicherintegritätsinformationen |
| Unerlaubte Datenübertragung | Netzwerkereignisse, Anwendungsidentität und Richtlinienabgleich |
| Kurzlebige Prozesse | ETW-, Sysmon- und Prozesssensorik |
| Persistenz | Änderungen ausgewählter Autostartbereiche |
| Ungewöhnliche Geräte | Windows-Geräteinformationen |
| Fernwartungsaktivitäten | Verfügbare Sitzungs- und Autorisierungsinformationen |

Diese Funktionen beschreiben den vorgesehenen und teilweise experimentell validierten Beobachtungsumfang.

Sie stellen keine Garantie dar, dass sämtliche Varianten einer Angriffstechnik zuverlässig erkannt werden.

Insbesondere kann Sentinel derzeit nicht universell feststellen, ob beliebige Windows-Anwendungen tatsächlich Bildschirmaufnahmen anfertigen oder welche Inhalte über verschlüsselte Netzwerkverbindungen übertragen werden.

Der Schutz gegen Screenshot-Spyware beruht daher auf der kombinierten Beobachtung sicherheitsrelevanter Aktivitäten, der Identifikation unerlaubter Systemvorgänge und der kontrollierten Durchsetzung definierter Sicherheitsrichtlinien.

---

# 9. Kontrollierte Immunreaktion

Die künstliche Intelligenz von Sentinel besitzt keine uneingeschränkte Entscheidungsgewalt über das Betriebssystem.

Sämtliche aktiven Schutzmaßnahmen werden durch ein deterministisches Sicherheits-Gate kontrolliert.

Das System unterscheidet zwischen Beobachtung, Bedrohungshypothese, bestätigter Regelverletzung und autorisierter Schutzmaßnahme.

## Observe-Modus

Sentinel beobachtet, bewertet und protokolliert Sicherheitsereignisse.

Es werden keine aktiven Eingriffe in laufende Prozesse oder Netzwerkverbindungen vorgenommen.

Dieser Modus eignet sich insbesondere für die erstmalige Einrichtung, wissenschaftliche Untersuchungen und die Validierung neuer Sicherheitsrichtlinien.

## Protect-Modus

Bei eindeutig bestätigten und autorisierten Sicherheitsregelverletzungen führt die Enforcement Engine reale Betriebssystemmaßnahmen aus.

Dazu gehören:

### Netzwerkblockierung

Anwendungsspezifische Windows-Firewall-Regeln können weitere Verbindungsversuche eines betroffenen Programms zu einem gesperrten Ziel unterbinden.

Die autonome Blockierung eines definierten TCP-Verbindungsversuchs wurde in realen Windows-Ubuntu-Testumgebungen nachgewiesen (`WSAEACCES`).

### Prozesseindämmung

Ein eindeutig identifizierter und gemäß Sicherheitsrichtlinie freigegebener Zielprozess kann kontrolliert pausiert werden.

Kritische Systemkomponenten unterliegen zusätzlichen Schutzbedingungen.

### Transaktionale Quarantäne

Dateien können unter Verwendung eines authentisierten Write-Ahead-Journals gesichert und bei autorisierter Wiederherstellung auf ihre Integrität überprüft werden.

Die Schutzmaßnahmen unterliegen den technischen Grenzen der verfügbaren Betriebssystemmechanismen.

Eine neuronale Auffälligkeit allein darf keine automatische irreversible Schutzmaßnahme legitimieren.

---

# 10. Evidence Vault – Das forensische Gedächtnis

Ein wesentliches Problem bei Cyberangriffen ist nicht nur deren Erkennung, sondern auch die nachträgliche Rekonstruktion des tatsächlichen Geschehens.

Sentinel besitzt deshalb eine kryptografisch authentisierte, manipulationssichtbare Beweismittelarchitektur.

Der Evidence Vault unterstützt:

- Fortlaufende Ereignisnummerierung
- SHA-256-Hashverkettung
- HMAC-Authentisierung
- Geschützte Schlüsselverwaltung über Windows CNG und DPAPI
- Versionierte Schlüsselgenerationen
- Neustartfeste Ereignisketten
- Authentisierte Checkpoints
- Erkennung definierter Datenbeschädigungen
- Erhaltung beschädigter Beweismittel
- Sichtbare Integritätswarnungen

Die lokale Beweismittelkette kann nachträgliche Veränderungen unter den vorgesehenen Vertrauensannahmen erkennbar machen.

Sie bietet jedoch keine absolute Manipulationssicherheit gegenüber einem Angreifer, der vollständige Kontrolle über das Betriebssystem, privilegierte Schlüssel und sämtliche lokalen Kontrollinstanzen besitzt.

Ein optionaler, separat administrierter Evidence Collector kann die forensische Vertrauensarchitektur erweitern.

Für die grundlegende Schutzfunktion von Sentinel ist dieser nicht erforderlich.

---

# 11. SENTINEL-ATLAS – Das unabhängige Forschungslabor

Parallel zur Entwicklung von Sentinel entstand mit SENTINEL-ATLAS ein eigenständiges wissenschaftliches Testsystem.

ATLAS dient der Untersuchung von Sensorabdeckung, Bedrohungsbewertung und tatsächlicher Schutzwirkung.

Hierfür werden kontrollierte, ungefährliche Testaktivitäten verwendet. Diese betreffen ausschließlich autorisierte Systeme, eigene Testprozesse und synthetische Testdaten.

ATLAS unterscheidet ausdrücklich zwischen:

- Ausführung eines Testreizes
- Beobachtung eines Prozesses
- Erfassung eines konkreten technischen Merkmals
- Bedrohungserkennung
- Autorisierung einer Schutzmaßnahme
- Tatsächlicher Durchführung
- Unabhängig bestätigter Schutzwirkung

Ein erfolgreich ausgeführter Testreiz stellt somit nicht automatisch eine erfolgreiche Angriffserkennung dar.

Für plattformübergreifende Netzwerkversuche wird zusätzlich ein unabhängiger Testempfänger unter Ubuntu WSL2 eingesetzt.

Die Forschungsarchitektur soll es ermöglichen, unterschiedliche Sicherheitsverfahren unter möglichst vergleichbaren Bedingungen zu untersuchen.

Das Ziel von ATLAS besteht nicht darin, positive Ergebnisse für Sentinel zu erzeugen, sondern dessen tatsächliche Fähigkeiten und Grenzen nachvollziehbar zu bestimmen.

---

# 12. Bisherige experimentelle Ergebnisse

Die folgenden Ergebnisse stammen aus den dokumentierten Entwicklungs- und Testkampagnen.

## Sensorische Ablationsstudie

Eine kontrollierte Pilotkampagne umfasste 156 Versuchsdurchläufe.

Verglichen wurden vier unterschiedliche Sensorarchitekturen:

1. System-Polling
2. Polling und ETW
3. Polling und Sysmon
4. Vollständige Sensorfusion

| Messgröße | Ergebnis bei vollständiger Sensorfusion |
|---|---:|
| Prozessbeobachtungen | 33/33 |
| Technische Merkmalsbeobachtungen | 9 |
| Remote-Thread-Bedrohungsmeldungen | 3/3 |
| Beobachtete Fehlalarme bei Kontrollprozessen | 0/3 (im `Protect`-Lauf: 0/3 inkl. `CTRL-02` & `CTRL-03`) |
| Beobachtete Programmabstürze | 0 |
| Sentinel-Arbeitsspeicher | Rund 19 MiB |

Die Ergebnisse beziehen sich auf die konkret untersuchten harmlosen Testaktivitäten und dürfen nicht als allgemeingültige Malware-Erkennungsraten interpretiert werden.

Insbesondere erlauben drei legitime Kontrollversuche noch keine belastbare Aussage über die allgemeine Fehlalarmwahrscheinlichkeit.

## Weitere dokumentierte Testkampagnen

| Prüfbereich | Berichtetes Ergebnis |
|---|---|
| Standardtests | 28/28 bestanden |
| Verified-Immunity-Tests | 12/12 bestanden |
| Evidence-Stresstest | 10.001 Ereignisse |
| Neustartvalidierung | 100 kontrollierte Neustarts |
| Parallele Beweismittelerfassung | 1.000 Ereignisse über vier Threads |
| Cross-OS-Übertragungen | 6/6 bitgenau per SHA-256 + Nonce verifiziert |
| Autonome Netzwerkblockierung | Für definierte TCP-Verbindungsversuche nachgewiesen (`WSAEACCES`) |
| OpenCL-/CPU-Vergleich | Numerische Abweichung von ungefähr 6,56 × 10⁻⁹ |
| 168-Stunden-Dauertest | Noch nicht durchgeführt |

Die dokumentierten Integrations- und Funktionsnachweise bestätigen ausgewählte technische Eigenschaften der Architektur.

Ein umfassender Nachweis der Schutzwirkung gegenüber realer unbekannter Schadsoftware oder einer generellen Überlegenheit gegenüber etablierten Sicherheitsverfahren steht weiterhin aus.

---

# 13. Benutzeroberfläche und Bedienung

Sentinel verfügt über eine native Windows-Benutzeroberfläche mit deutscher und englischer Sprachausgabe der Oberflächenelemente (`DE / EN`).

Das Live-Dashboard visualisiert unter anderem:

- Aktuellen Schutzmodus
- Globalen Immunzustand
- TATARUS ThreatLoad
- Neuronale Aktivität
- NERVUS-Sensorzustände
- ETW- und Sysmon-Aktivität
- Mycelia-Anomaliefeld (8×8-Heatmap)
- Prozess- und Netzwerkstatistiken
- Forensische Integrität
- Aktuelle Sicherheitsbewertungen
- Ressourcenverbrauch

Die **System-Tray-Integration** ist live verifiziert: Sie startet minimiert (`--minimized`), zeigt im Hover-Tooltip Modus und Immunstatus und blendet deduplizierte Windows-Warnmeldungen (`NIF_INFO`) bei bestätigten Regelverstößen, Integritätswarnungen oder erhöhtem Risiko (`risk >= 0.55` bzw. `S3_DEFENSE`/`S4_CONTAINMENT`, mit 60-Sekunden-Cooldown je Prozess) ein.

Die eigentliche Schutzverarbeitung erfolgt unabhängig von der Benutzeroberfläche im Windows-Hintergrunddienst.

---

# 14. Installation und Betrieb

Sentinel wird als natives Windows-x64-Installationspaket (WiX Toolset) sowie als portables Archiv bereitgestellt.

**Installationsdatei:**

`TATARUS-AEGIS-Sentinel-1.4.0-x64.msi`

Der Installer richtet den automatischen Windows-Dienst (`TatarusAegisSentinel`), die benötigten Programmverzeichnisse, Startmenü-Verknüpfung, System-Tray-Autostart und die grafische Benutzeroberfläche ein. Das Installationsskript `installer\INSTALL_SENTINEL.ps1` setzt zusätzlich restriktive Zugriffsrechte auf `C:\ProgramData\TATARUS AEGIS Sentinel` über sprachunabhängige Windows-SIDs.

Die optionale Sysmon-Integration verwendet den offiziellen Microsoft-Systemmonitor.

Für neue Installationen empfiehlt sich zunächst der Observe-Modus, um die Sensorfunktion, Systemkompatibilität und vorhandenen Sicherheitsrichtlinien zu überprüfen.

Der Protect-Modus sollte nach erfolgreicher lokaler Validierung ausdrücklich freigegeben werden.

Bei einer regulären Deinstallation bleiben die forensischen Beweismittel standardmäßig erhalten.

---

# 15. Technische und wissenschaftliche Grenzen

Transparenz ist ein wesentlicher Bestandteil des Sicherheitskonzepts.

TATARUS AEGIS Sentinel 1.4.0 besitzt derzeit folgende Grenzen:

- Keine Garantie für die Erkennung sämtlicher Schadsoftwarevarianten.
- Keine universelle Erkennung oder Verhinderung sämtlicher Bildschirmaufnahmen.
- Keine vollständige Kenntnis verschlüsselter Kommunikationsinhalte.
- Keine garantierte Erfassung sämtlicher Prozessmanipulationen.
- Keine absolute Manipulationssicherheit bei vollständig kompromittierten Administrator- oder Kernelrechten.
- Keine vollständige Validierung sämtlicher Netzwerkprotokolle und bereits bestehender Datenströme.
- Keine nachgewiesene vollständige Loopback-Blockierung durch die aktuelle Firewall-Implementierung.
- Noch ausstehende umfassende Langzeit- und Kompatibilitätsprüfungen.
- Noch ausstehende vollständige Authentisierung der produktiven Sicherheitsrichtlinien.
- Noch ausstehende unabhängige Sicherheitszertifizierung und öffentliche Code-Signing-Freigabe.

Sentinel deaktiviert keine vorhandenen Windows-Sicherheitsmechanismen und ist ausdrücklich als Ergänzung zu etablierten Sicherheitslösungen vorgesehen.

Microsoft Defender, Secure Boot, HVCI und UAC bleiben weiterhin Bestandteil der Sicherheitsarchitektur.

---

# 16. Datenschutz und digitale Souveränität

Sentinel wurde für eine eigenständige lokale Verarbeitung entwickelt.

Für die grundlegenden Sicherheitsfunktionen sind weder ein Cloud-Dienst noch ein externes Sprachmodell, ein kostenpflichtiger Server oder eine GPU erforderlich.

Die Sicherheitsarchitektur soll technische Metadaten und sicherheitsrelevante Systemereignisse verarbeiten, ohne selbst zu einer Spyware zu werden.

Eine heimliche Aufzeichnung persönlicher Bildschirminhalte, Tastatureingaben, Mikrofonaufnahmen oder privater Nachrichten gehört nicht zum vorgesehenen Funktionsumfang.

Die forensisch gespeicherten Systeminformationen können dennoch sensible Metadaten enthalten und müssen durch geeignete Zugriffsrechte und Aufbewahrungsregeln geschützt werden.

---

# 17. Wissenschaftlicher Ausblick

Die Entwicklung von Sentinel hat bereits mehrere ursprüngliche Annahmen meiner Forschung auf den Prüfstand gestellt.

Dazu gehören:

- Die Effizienz von GPU-Beschleunigung bei kleinen Berechnungsfeldern.
- Die prozessübergreifende Akkumulation neuronaler Bedrohungszustände.
- Die Bedeutung aussagekräftiger sensorischer Informationen.
- Die Auswirkungen sensorischer Überreizung.
- Die kontextabhängige Differenzierung legitimer und auffälliger Aktivitäten.
- Die Notwendigkeit unabhängiger experimenteller Sicherheitsvalidierung.

Die nächsten wissenschaftlichen Untersuchungen sollen insbesondere zeigen, ob TATARUS gefährliche Entwicklungen tatsächlich früher erkennen kann als konventionelle Verfahren, wenn allen Vergleichsarchitekturen dieselben Sensorinformationen zur Verfügung stehen.

Auch der eigenständige Beitrag von TACMR und Mycelia soll durch weitere Ablationsstudien untersucht werden.

Negative Forschungsergebnisse werden dabei ebenso berücksichtigt wie positive.

---

# 18. Schlusswort des Entwicklers

TATARUS AEGIS Sentinel ist aus einer einfachen, aber grundlegenden Frage entstanden:

**Kann ich meine Forschung nutzen, um eine digitale Medizin gegen Schadsoftware zu entwickeln?**

Anstatt meine Forschungsprojekte ausschließlich innerhalb synthetischer Simulationen zu untersuchen, wollte ich sie mit einem realen Problem konfrontieren.

Ein Problem, das Unternehmen ihre wirtschaftliche Existenz kosten kann. Ein Problem, bei dem vertrauliche Informationen über Monate unbemerkt nach außen gelangen können.

Sentinel ist mein Versuch, darauf mit den Technologien meiner bisherigen Forschung eine praktische Antwort zu entwickeln.

Es geht mir dabei nicht darum, zu behaupten, dass ich ein unüberwindbares Sicherheitssystem geschaffen habe.

Es geht darum, neue Wege der Computerverteidigung zu erforschen.

Ein digitales System, das seine Umgebung wahrnimmt, Veränderungen erkennt, Erfahrungen verarbeitet, Gefahren bewertet und auf bestätigte Bedrohungen kontrolliert reagiert.

Ob diese Architektur eines Tages einen wesentlichen Beitrag zur Sicherheit von Computern und Unternehmen leisten kann, wird nicht durch Werbeversprechen entschieden, sondern durch reproduzierbare Experimente, nachvollziehbare Ergebnisse und kontinuierliche wissenschaftliche Überprüfung.

**Die Forschung beginnt dort, wo die Theorie auf die Realität trifft.**

---

**TATARUS AEGIS SENTINEL 1.4.0 – Fused Immunity**

*Biologically Inspired Adaptive Endpoint Defense & Forensic Research Platform*

**Ralf Krümmel**  
**KR Research Labs**

24. Dezember 2026
