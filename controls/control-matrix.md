# CBSL Compliance Control Matrix — Apache Fineract

**Regulatory Baseline:** Central Bank of Sri Lanka (CBSL) — Banking Act Directions No. 16 of 2021 (as amended by Directions No. 05 of 2023) (*Regulatory Framework on Technology Risk Management and Resilience for Licensed Banks*)  

**System Classification:** Critical Information System (per **Section 3.2** & **4.3.2** — transaction processing & general ledger)

---

## 1. Automated Technical Controls

| Control ID | CBSL Ref | Control | Enforcement | Status |
|---|---|---|---|---|
| `CBSL-AC-01` | 5.2.1, 5.2.2 | Deny unauthenticated API access | Blocking CI Gate | Implemented |
| `CBSL-AC-02` | 5.2.3 | Least-privilege roles & no default credentials | Blocking CI Gate | Implemented |
| `CBSL-LOG-01` | 5.3.1, 5.3.5 | Audit logging enabled for non-repudiation | Blocking CI Gate | Implemented |
| `CBSL-ENC-01` | 5.5.1(ii)(b) | Enforce TLS 1.2/1.3 & reject cleartext HTTP | Blocking CI Gate | Implemented |
| `CBSL-ENC-02` | 5.5.1(ii)(a) | Data-at-rest & DB SSL configuration | Advisory (Infra-Dependent) | Implemented |
| `CBSL-SEC-01` | 5.2, 5.5 | No hard-coded secrets in repo or manifests | Blocking CI Gate | Implemented |
| `CBSL-INF-01` | 5.8.1(ii)(c) | Containers must not run as `root` | Blocking CI Gate | Implemented |
| `CBSL-INF-02` | 5.8.1(ii)(c) | Database port (`5432`) not exposed publicly | Blocking CI Gate | Implemented |
| `CBSL-INF-03` | 5.8.1(ii)(c) | Pinned container image tags (no `:latest`) | Blocking CI Gate | Implemented |
| `CBSL-VUL-01` | 5.8.1(ii)(d), 5.8.2 | Container OS, language dep & Docker config scans | Blocking CI Gate (Critical/High) | Implemented |
| `CBSL-SBOM-01` | 4.3.4, 5.8 | CycloneDX SBOM inventory for Fineract & DB | Audit Artifact (Every Release) | Implemented |

<details>
<summary><strong>View Technical Evidence & Target Mapping (CBSL-AC-01 – CBSL-SBOM-01)</strong></summary>

- **`CBSL-AC-01` (Unauthenticated API Access):** `pytest` (`tests/api/`) against `/fineract-provider/api/v1/*`. Artifact: `reports/pytest-results.xml`, `reports/pytest-summary.md`.
- **`CBSL-AC-02` (Privileged Access & Default Creds):** `pytest` (`tests/api/`) against Fineract Users/Roles API. Artifact: `reports/pytest-results.xml`, `reports/pytest-summary.md`.
- **`CBSL-LOG-01` (Audit Logging):** `pytest` (`tests/api/`) verifying Fineract Audit API / `m_portfolio_command_source`. Artifact: `reports/pytest-results.xml`, `reports/pytest-summary.md`.
- **`CBSL-ENC-01` (TLS 1.2/1.3 & No HTTP 8080):** OPA/Conftest on `deploy/docker-compose.yml` + `pytest` TLS handshake check. Artifacts: `reports/conftest-report.json`, `reports/pytest-results.xml`.
- **`CBSL-ENC-02` (Data-at-Rest):** OPA/Conftest on `deploy/docker-compose.yml` for encrypted storage/DB SSL config. *Partial / Infrastructure-Dependent: host-level disk/TDE encryption is verified at the infrastructure layer.* Artifact: `reports/conftest-report.json`.
- **`CBSL-SEC-01` (No Hard-Coded Secrets):** Gitleaks across repo + OPA/Conftest on `deploy/docker-compose.yml`. Artifacts: `reports/gitleaks-report.json`, `reports/gitleaks-summary.md`, `reports/conftest-report.json`.
- **`CBSL-INF-01` (Non-Root Containers):** OPA/Conftest (`policies/opa/`) scanning `deploy/docker-compose.yml`. Artifact: `reports/conftest-report.json`.
- **`CBSL-INF-02` (DB Port Exposure):** OPA/Conftest (`policies/opa/`) verifying port `5432` is not published on `deploy/docker-compose.yml`. Artifact: `reports/conftest-report.json`.
- **`CBSL-INF-03` (Pinned Image Tags):** OPA/Conftest (`policies/opa/`) rejecting `:latest` in `deploy/docker-compose.yml`. Artifact: `reports/conftest-report.json`.
- **`CBSL-VUL-01` (Vulnerability & Docker Config Assessments):** Trivy scanning both `apache/fineract` and `postgres:16-alpine` for OS packages, Java/Go language dependencies, and Docker image misconfigurations (`--image-config-scanners misconfig`). Artifacts: `reports/trivy-report.sarif`, `reports/trivy-postgres-report.sarif`, `reports/trivy-summary.md`.
- **`CBSL-SBOM-01` (Software Bill of Materials):** Trivy CycloneDX 1.5 SBOM generation for `apache/fineract` (379 Maven JARs + 20 Alpine packages) and `postgres:16-alpine` (45 Alpine packages + 4 Go modules). Artifacts: `reports/sbom-fineract.cdx.json`, `reports/sbom-postgres.cdx.json`, `reports/sbom-summary.md`.

</details>

---

## 2. Governance & Policy Controls (Manual / Audit Evidence)

| Control ID | CBSL Ref | Requirement Summary | Evidence / Owner |
|---|---|---|---|
| `CBSL-GOV-01` | 4.4 | Fair and ethical use of customer data | Board-approved Data Privacy Policy |
| `CBSL-GOV-02` | 4.6.2 | Technology risk appetite & measurable risk indicators | BIRMC / Board Risk Framework |
| `CBSL-GOV-03` | 5.4.1 | Information classification and labelling | Information Classification Policy |
| `CBSL-STD-01` | 8.1.1 | ISO/IEC 27001 certification / assurance | Accredited Certification Body / Auditor |
