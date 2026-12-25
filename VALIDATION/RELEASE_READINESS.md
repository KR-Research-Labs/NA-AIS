# NA-AIS v1.9.3 — Release Readiness Summary

- **Version:** `1.9.3` (*Security, Forensic Integrity & Reproducible Release*)
- **Local Test Environment:** `TEMP=H:\AI_Secure\tmp`, `TMP=H:\AI_Secure\tmp`, `/W4 /WX`, 0 warnings
- **Local Suites:** 6 / 6 PASS (`na_ais_tests` 79/79, `na_ais_vi_suite` 12/12, `na_ais_real_e2e` PASS, `na_ais_collector --self-test` PASS, `tatarus_sdk_integration_test` PASS, `na_ais_watchdog_crash_test` 4/4)
- **Long-Term Soak (`SOAK-01`):** `NOT_RUN_BY_REQUEST`
- **Signing:** Local self-signed Authenticode certificate (`CN=Ralf Krümmel, O=KR Research Labs, C=DE`) — not a publicly trusted OV/EV CA or WHQL driver signature.
- **Pinned Dependencies:** See `VALIDATION/DEPENDENCY_LOCK.json` (`TATARUS-Research` pinned at `399f7ceae98c94a5b98337b4cf2cf74923813c36`).
- **Installer Default:** `Observe` mode (non-destructive).
- **Existing Production Data on `C:\ProgramData\NA-AIS\`:** Untouched.
