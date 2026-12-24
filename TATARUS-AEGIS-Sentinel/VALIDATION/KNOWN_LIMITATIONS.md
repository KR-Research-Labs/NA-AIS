# SECURITY EVALUATION & KNOWN LIMITATIONS

## Aktiver Betriebsmodus

**USER-MODE PILOT (`Observe` Default)**
- Es wurden **keine** unsignierten Kernel-Treiber (`WFP`, `Minifilter`, `ProcessGuard`) auf dem Hostsystem installiert.
- Windows Defender, HVCI, UAC und Secure Boot wurden **nicht** deaktiviert oder abgeschwächt.

## Vertrauensgrenzen & Bekannte Einschränkungen

1. **Kompromittierter Administrator / Kernel / Hardware:** Eine lokale Hash-/HMAC-Kette schützt vor unbemerkter Veränderung durch nicht-privilegierte Prozesse und erkennt nachträgliche Manipulationen bei getrennt verwaltetem Collector-Schlüssel. Gegen einen vollständig kompromittierten Administrator mit Zugriff auf `vault.key` oder gegen einen kompromittierten Kernel besteht **kein absoluter Schutz**.
2. **Kein universeller Screenshot-Schutz:** Windows bietet keine allgemeine API zur vollständigen Erkennung und Blockierung sämtlicher Bildschirmaufnahmen beliebiger Prozesse. Sentinel nutzt stattdessen Prozessintegrität, Autorisierung, Netzwerküberwachung und Korrelation.
3. **Speicherintegrität (User-Mode):** `VirtualQueryEx` kann auf geschützte/SYSTEM-/PPL-Prozesse nicht zugreifen (`ACCESS_DENIED`). Dies wird im Sensorstatus transparent als `DEGRADED`/Zähler ausgewiesen und niemals erfunden.
4. **Mycelia GPU-Nutzen bei 64×64:** Auf der RX 6500M (`gfx1034`) ist die CPU-Implementierung (`0,0297 ms`) für 64×64 etwa 17× schneller als GPU inkl. Transfer (`0,5066 ms`).
5. **Lizenzklärung vor externer Distribution:** `TATARUS-Research` steht unter **GPLv3**, `AI-Shield` und `Cerberus-Guard` unter **Apache 2.0**. Da alle Projekte KR Research Labs / Ralf Krümmel gehören, ist für externe Releases eine einheitliche Lizenzierung/Ausnahmegenehmigung festzulegen.
6. **Ausstehende Langzeittests:** 168-Stunden-Dauertest (`SENT-A14`), isolierte VM-Recovery/Stromausfall-Tests (`SENT-A13`) und ein externes Security-Audit stehen aus.
