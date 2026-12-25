# NA-AIS v1.9.5 — Release Readiness Summary

- **Version:** `1.9.5` (*Lossless Collector Outbox & Idempotent ACK*)
- **Local Test Environment:** `TEMP=H:\AI_Secure\tmp`, `TMP=H:\AI_Secure\tmp`, `/W4 /WX`, 0 warnings
- **Highlights:** Durable bounded `collector_outbox.tsv` (max 4,096 entries) with FIFO drain after authenticated `ACK|<seq>|OK|<hmac>` + idempotent collector retransmission handling.
- **Long-Term Soak (`SOAK-01`):** `NOT_RUN_BY_REQUEST`
- **Signing:** Local self-signed Authenticode certificate (`CN=Ralf Krümmel, O=KR Research Labs, C=DE`).
- **Installer Default:** `Observe` mode.
