# Compliance & Audit Reports

This directory stores generated compliance evidence for **Apache Fineract** against **CBSL Banking Act Directions No. 16 of 2021 (as amended by No. 05 of 2023)**.

> **Note on Execution Context:**
> The reports currently committed here are **locally executed baseline audit runs** generated against the local `deploy/docker-compose.yml` Fineract stack during development and hardening (including pre-remediation and post-remediation snapshots).
> Automated CI/CD runs in `.github/workflows/compliance.yml` produce fresh per-run reports and upload them as GitHub Actions build artifacts.

---

## Directory Breakdown

| Directory | Tool | CBSL Controls Covered | Contents |
|---|---|---|---|
| [conftest/](./conftest/) | OPA / Conftest | `CBSL-ENC-01`, `CBSL-ENC-02`, `CBSL-SEC-01`, `CBSL-INF-01..03` | Timestamped JSON policy evaluation results against `deploy/docker-compose.yml` (initial failures -> remediated pass). |
| [pytest/](./pytest/) | `pytest` (`tests/api/`) | `CBSL-AC-01`, `CBSL-AC-02`, `CBSL-LOG-01`, `CBSL-ENC-01` | JUnit XML (`pytest-results*.xml`) and human-readable Markdown summaries (`pytest-summary*.md`) from live API & TLS checks. |
| [gitleaks/](./gitleaks/) | Gitleaks | `CBSL-SEC-01` | Git history secret scan JSON (`gitleaks-report*.json`) and Markdown summary (`gitleaks-summary*.md`). |
| [trivy/](./trivy/) | Trivy | `CBSL-VUL-01` | SARIF vulnerability & Docker image misconfiguration reports (`trivy-report*.sarif`, `trivy-postgres-report*.sarif`) and Markdown summary (`trivy-summary*.md`). |
| [sbom/](./sbom/) | Trivy (CycloneDX) | `CBSL-SBOM-01` (4.3.4, 5.8) | CycloneDX 1.5 JSON SBOMs (`sbom-fineract.cdx*.json`, `sbom-postgres.cdx*.json`) and component inventory summary (`sbom-summary*.md`). |

---

## Quick Links to Latest Summaries

- **API & TLS Compliance:** [pytest/pytest-summary.md](./pytest/pytest-summary.md)
- **Secret Scan:** [gitleaks/gitleaks-summary.md](./gitleaks/gitleaks-summary.md)
- **Container & Dependency Vulnerabilities:** [trivy/trivy-summary.md](./trivy/trivy-summary.md)
- **Software Bill of Materials (SBOM):** [sbom/sbom-summary.md](./sbom/sbom-summary.md)
- **IaC / Docker Compose Policy Check:** [conftest/conftest-report.json](./conftest/conftest-report.json)
c