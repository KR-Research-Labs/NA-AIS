# Reale Netzwerkblockierungs-Prüfung (Elevated Admin-Läufe, 2026-12-24)

## Durchgeführte Tests

| Test | Ziel | Regel | Vor Blockierung | Nach Blockierung | Blockiert | Bereinigung |
|---|---|---|---|---|---|---|
| 1 | `127.0.0.1:49999` (Loopback) | `TAS130_ADMIN_TEST_NETBLOCK` (`exit=0`) | `connected=True` | `connected=True` | `False` | `exit=0` |
| 2 | `192.168.178.62:49999` (Self-IP) | `TAS130_ADMIN_TEST_NETBLOCK_LAN` (`exit=0`) | `connected=True` | `connected=True` | `False` | `exit=0` |
| **3** | **`192.168.178.1:80` (Off-Host LAN-Gateway)** | **`TAS130_ADMIN_TEST_NETBLOCK_OFFHOST` (`exit=0`)** | **`connected=True`** | **`connected=False` (`WSAEACCES`: Zugriff auf Socket unzulässig)** | **`True`** | **`exit=0`** |

## Fazit

- **Off-Host-Datenverkehr wird nachweislich real auf Betriebssystemebene blockiert (`traffic_actually_blocked: True`)** und nach dem Test rückstandsfrei freigegeben (`exit=0`).
- **Loopback (`127.0.0.1`) und Self-IP (`192.168.178.62 → 192.168.178.62`)** umgehen den regulären Outbound-Layer der Windows Defender Firewall (`netsh advfirewall`) und erfordern für eine Blockierung einen **WFP-Filter (`FwpmFilterAdd0` / signierter WFP-Callout-Treiber)**.

## Nachweisdateien

- [admin_netblock_result.json](file:///H:/AI_Secure/TATARUS-AEGIS-Sentinel/VALIDATION/admin_netblock_result.json)
- [admin_netblock_result_lan.json](file:///H:/AI_Secure/TATARUS-AEGIS-Sentinel/VALIDATION/admin_netblock_result_lan.json)
- [admin_netblock_result_offhost.json](file:///H:/AI_Secure/TATARUS-AEGIS-Sentinel/VALIDATION/admin_netblock_result_offhost.json)
