# NA-AIS v1.9.4 — Release Readiness Summary

- **Version:** `1.9.4` (*Transactional Recovery & Zero-Fallback Hardening*)
- **Local Test Environment:** `TEMP=H:\AI_Secure\tmp`, `TMP=H:\AI_Secure\tmp`, `/W4 /WX`, 0 warnings
- **Local Suites:** 6 / 6 PASS (`na_ais_tests` 81/81, `na_ais_vi_suite` 12/12, `na_ais_real_e2e` PASS, `na_ais_collector --self-test` PASS incl. gap detection, `tatarus_sdk_integration_test` PASS, `na_ais_watchdog_crash_test` 4/4)
- **Long-Term Soak (`SOAK-01`):** `NOT_RUN_BY_REQUEST`
- **Signing:** Local self-signed Authenticode certificate (`CN=Ralf Krümmel, O=KR Research Labs, C=DE`).
- **Installer Default:** `Observe` mode.
