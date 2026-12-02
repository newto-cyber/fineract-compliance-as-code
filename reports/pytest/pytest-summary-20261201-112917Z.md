# CBSL API Compliance Test Report

- **Generated (UTC):** `2026-12-01T16:59:13.223100+05:30`
- **Total:** 13 | **Passed:** 10 | **Failed:** 3 | **Errors:** 0 | **Skipped:** 0

| Status | Test Case | Details |
|---|---|---|
| PASS | `test_cbsl_enc_01_tls_version_is_1_2_or_1_3` | Compliant |
| PASS | `test_cbsl_enc_01_cleartext_http_port_closed` | Compliant |
| PASS | `test_cbsl_enc_01_plain_http_on_tls_port_rejected` | Compliant |
| PASS | `test_cbsl_ac_01_unauthenticated_requests_denied[/clients]` | Compliant |
| PASS | `test_cbsl_ac_01_unauthenticated_requests_denied[/users]` | Compliant |
| PASS | `test_cbsl_ac_01_unauthenticated_requests_denied[/roles]` | Compliant |
| PASS | `test_cbsl_ac_01_unauthenticated_requests_denied[/loans]` | Compliant |
| PASS | `test_cbsl_ac_01_unauthenticated_requests_denied[/glaccounts]` | Compliant |
| PASS | `test_cbsl_ac_01_unauthenticated_requests_denied[/audits]` | Compliant |
| PASS | `test_cbsl_ac_01_invalid_credentials_denied` | Compliant |
| FAIL | `test_cbsl_ac_02_default_credentials_disabled` | AssertionError: CBSL-AC-02 violation: default superuser credentials 'mifos:password' are still active |
| FAIL | `test_cbsl_ac_02_superuser_count_bounded` | AssertionError: CBSL-AC-02 violation: 2 users hold 'Super user' role (max allowed: 1): ['interopUser', 'mifos'] |
| FAIL | `test_cbsl_log_01_audit_trail_records_accountability_fields` | AssertionError: CBSL-LOG-01 violation: no audit records found in /audits after executing a write command |
