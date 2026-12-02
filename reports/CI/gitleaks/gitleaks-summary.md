# CBSL Secret Scan Report (Gitleaks)

- **Control:** `CBSL-SEC-01` (CBSL 5.2, 5.5 - No hard-coded secrets in repository)
- **Generated (UTC):** `2026-12-02T12:01:11Z`
- **Overall Status:** **FAIL** (`1` secret findings)

| Rule ID | File | Line | Commit | Description |
|---|---|---|---|---|
| `generic-api-key` | `README.md` | 66 | `26e4906e` | Detected a Generic API Key, potentially exposing access to various services and sensitive operations. |
