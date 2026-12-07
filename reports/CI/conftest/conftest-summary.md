# CBSL IaC Policy Report (OPA/Conftest)

- **Controls:** `CBSL-ENC-01`, `CBSL-ENC-02`, `CBSL-SEC-01`, `CBSL-INF-01..03`
- **Generated (UTC):** `2026-12-07T02:00:28Z`
- **Overall Status:** **PASS** | Passed: 8 | Failed: 0 | Warnings: 2

| Result | File | Message |
|---|---|---|
| WARN | `deploy/docker-compose.yml` | CBSL-ENC-02: Service 'fineract' JDBC URL does not enforce SSL (sslmode=require/verify-full) |
| WARN | `deploy/docker-compose.yml` | CBSL-ENC-02: Volume 'fineract-db-data' has no explicit encryption driver_opts; verify host-level disk/TDE encryption |
