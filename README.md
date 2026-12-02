# Fineract Compliance as Code

Automated Compliance-as-Code framework for **Apache Fineract**, aligned with **Central Bank of Sri Lanka (CBSL)** regulatory requirements.

## System Under Compliance: Apache Fineract

[Apache Fineract](https://fineract.apache.org/) is an open-source core banking platform built on Java/Spring Boot, providing REST APIs for client management, loans, savings, accounting, and payment processing.

### Scope & Components
- **Application:** `apache/fineract` container and REST API (`https://localhost:8443/fineract-provider/api/v1/*`)
- **Database:** **PostgreSQL 16** (`postgres:16-alpine`) storing `fineract_tenants` and `fineract_default` (customer PII, account balances, transactions, and credentials)
- **Deployment & Infrastructure:** **Docker Compose** (`deploy/docker-compose.yml`)
- **Regulatory Baseline:** **Central Bank of Sri Lanka (CBSL) — Banking Act Directions No. 16 of 2021 (as amended by Directions No. 05 of 2023)** (*Regulatory Framework on Technology Risk Management and Resilience for Licensed Banks*)

---

## Repository Structure

| Path | Purpose |
|---|---|
| [`controls/control-matrix.md`](controls/control-matrix.md) | Maps CBSL Directions No. 16 of 2021 (as amended by No. 05 of 2023) to automated checks |
| [`deploy/`](deploy/) | Docker Compose target (`docker-compose.yml`), DB init (`init-db.sql`), `.env.example`, and CBSL hardening script (`harden-fineract.py`) |
| [`policies/opa/`](policies/opa/) | Open Policy Agent (Rego) rules validating `deploy/docker-compose.yml` (`docker_compose.rego`) |
| [`tests/api/`](tests/api/) | `pytest` API and TLS compliance suite (`conftest.py`, `test_cbsl_api_compliance.py`) |
| [`scripts/`](scripts/) | Report wrapper and Markdown summary generator (`generate_scan_summaries.py`) |
| [`.github/workflows/compliance.yml`](.github/workflows/compliance.yml) | Weekly and push/release CI/CD continuous compliance pipeline |
| [`reports/`](reports/) | Local baseline audit evidence organized by tool: [`conftest/`](reports/conftest/), [`pytest/`](reports/pytest/), [`gitleaks/`](reports/gitleaks/), [`trivy/`](reports/trivy/), [`sbom/`](reports/sbom/) |
| [`reports/CI/`](reports/CI/) | Automated CI/CD reports and SBOMs committed per pipeline run |

---

## Prerequisites

### Required Locally
- **Git**
- **Docker** and **Docker Compose** (runs the Fineract + PostgreSQL target environment and all security scanners)
- **Python 3.10+** (runs `pytest` API checks and report summary scripts)

### Compliance & Security Tools (Run via Docker)
Running **Conftest**, **Gitleaks**, and **Trivy** via their official Docker images is recommended so you don't need to install or maintain separate local binaries—and your local scans match the CI runner environment:
- **`openpolicyagent/conftest`** — OPA/Rego policy checks against `deploy/docker-compose.yml`
- **`zricethezav/gitleaks`** — Git history secret scanning
- **`aquasec/trivy`** — Container OS, Java/Go dependency, Docker misconfiguration, and CycloneDX SBOM scanning

---

## Quick Start

### 1. Clone the repository
```bash
git clone https://github.com/newto-cyber/fineract-compliance-as-code.git
cd fineract-compliance-as-code
```

### 2. Configure runtime secrets (`deploy/.env`)
Copy [`deploy/.env.example`](deploy/.env.example) to `deploy/.env`:

```powershell
Copy-Item deploy\.env.example deploy\.env
```
*(In Bash/Linux/macOS: `cp deploy/.env.example deploy/.env`.)*

Open `deploy/.env` and replace the placeholder passwords:

```env
FINERACT_DB_PASSWORD=YourStrongDbPass9xK4mP2v
FINERACT_API_USER=mifos
FINERACT_API_PASSWORD=YourStrongApi!Pass#7zR3
```

- `FINERACT_DB_PASSWORD`: Used by PostgreSQL and Fineract's database connection pool.
- `FINERACT_API_USER` / `FINERACT_API_PASSWORD`: Used by `deploy/harden-fineract.py` to rotate the default `mifos:password` credentials, and by `pytest` to run authenticated compliance checks. `FINERACT_API_PASSWORD` must be 12–50 characters with uppercase, lowercase, a digit, a non-word special character (`!`, `@`, `#`, `$`, etc.), no spaces, and no consecutive repeating characters.
- `deploy/.env` is git-ignored so secrets are never committed (`CBSL-SEC-01`).

### 3. Start Fineract and apply CBSL hardening
```powershell
docker compose -f deploy/docker-compose.yml up -d
```
Wait ~1–2 minutes for PostgreSQL healthcheck and Liquibase migrations, verify Fineract is up:
```powershell
curl -k https://localhost:8443/fineract-provider/actuator/health
```
Set up the Python virtual environment and run the idempotent hardening script (enables `maker-checker` audit logging, removes `Super user` from `interopUser`, and rotates `mifos:password` to `FINERACT_API_PASSWORD` from `deploy/.env`):
```powershell
python -m venv .venv
.venv\Scripts\pip install -r requirements.txt
.venv\Scripts\python deploy\harden-fineract.py
```

### 4. Run Policy-as-Code checks (OPA/Conftest via Docker)
```powershell
docker run --rm -v "${PWD}:/project" openpolicyagent/conftest test /project/deploy/docker-compose.yml -p /project/policies/opa/
```

### 5. Run Secret Scan (Gitleaks via Docker)
```powershell
docker run --rm -v "${PWD}:/project" zricethezav/gitleaks:latest git /project --redact --report-format json --report-path /project/reports/gitleaks/gitleaks-report.json
```

### 6. Run Vulnerability & SBOM Scans (Trivy via Docker)
Scan both `apache/fineract` and `postgres:16-alpine` for OS/Java/Go CVEs and Docker image misconfigurations, then generate CycloneDX SBOMs:
```powershell
docker run --rm -v //var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/ -v "${PWD}:/project" aquasec/trivy:latest image --scanners vuln,misconfig --image-config-scanners misconfig --timeout 10m apache/fineract@sha256:427aa242c504bfcd8ed034ee6e753c1ca1896a55f1394d61a723a289cbce244a --format sarif --output /project/reports/trivy/trivy-report.sarif

docker run --rm -v //var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/ -v "${PWD}:/project" aquasec/trivy:latest image --scanners vuln,misconfig --image-config-scanners misconfig --timeout 10m postgres:16-alpine --format sarif --output /project/reports/trivy/trivy-postgres-report.sarif

docker run --rm -v //var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/ -v "${PWD}:/project" aquasec/trivy:latest image --format cyclonedx --output /project/reports/sbom/sbom-fineract.cdx.json apache/fineract@sha256:427aa242c504bfcd8ed034ee6e753c1ca1896a55f1394d61a723a289cbce244a

docker run --rm -v //var/run/docker.sock:/var/run/docker.sock -v trivy-cache:/root/.cache/ -v "${PWD}:/project" aquasec/trivy:latest image --format cyclonedx --output /project/reports/sbom/sbom-postgres.cdx.json postgres:16-alpine
```
Generate timestamped copies and human-readable Markdown summaries:
```powershell
.venv\Scripts\python scripts\generate_scan_summaries.py
```

### 7. Run API & TLS Compliance Tests (`pytest`)
Make sure Fineract is running and hardened (Step 3), then run:
```powershell
.venv\Scripts\pytest
```
This automatically generates:
- `reports/pytest/pytest-results.xml` (+ timestamped copy)
- `reports/pytest/pytest-summary.md` (+ timestamped copy, readable in VS Code with `Ctrl+Shift+V`)

---

## CI/CD Continuous Compliance Pipeline

[`.github/workflows/compliance.yml`](.github/workflows/compliance.yml) runs every CBSL gate automatically.

**Triggers**

| Trigger | Purpose |
|---|---|
| `push` / `pull_request` to `main` | Block non-compliant changes |
| `schedule` (weekly, Sunday 20:30 UTC / Monday 02:00 Asia/Colombo) | Catch newly disclosed CVEs (CBSL 5.8.2) |
| `workflow_dispatch` (`fineract_image` input) | Assess a specific Fineract release on demand |
| `repository_dispatch` (`fineract-release`) | Called by the Fineract release pipeline with `{"fineract_image": "apache/fineract:<tag>"}` |

**Jobs**

| Job | Tool | CBSL Controls | Gate |
|---|---|---|---|
| `policy-as-code` | OPA/Conftest | CBSL-ENC-01/02, CBSL-SEC-01, CBSL-INF-01..03 | Blocking (`deny`), advisory (`warn`) |
| `secret-scan` | Gitleaks (full history) | CBSL-SEC-01 | Blocking |
| `vulnerability-scan` | Trivy | CBSL-VUL-01, CBSL-SBOM-01 | Blocking on Critical/High |
| `runtime-api-tests` | Docker Compose + `pytest` | CBSL-AC-01/02, CBSL-LOG-01, CBSL-ENC-01 | Blocking |
| `compliance-summary` | - | All | Consolidated verdict |

**Evidence:** each job uploads its reports as `cbsl-<tool>-<run_number>` artifacts (90-day retention), writes a Markdown summary to the run page, and commits the latest CI reports + SBOMs to [`reports/CI/`](reports/CI/) on `main` (`[skip ci]`). Trivy SARIF is also uploaded to GitHub code scanning (available natively on this public repo).

**Credentials:** the runtime job generates random per-run database and API passwords. No repository secrets are required.

**Risk acceptance:** Critical/High CVEs that cannot be fixed upstream can be listed with justification in a root-level `.trivyignore` file.

---

## TODO

### Completed
- [x] Populate `controls/control-matrix.md` with CBSL Directions No. 16 of 2021 (as amended by No. 05 of 2023) mappings.
- [x] Add and harden `deploy/docker-compose.yml` (`deploy/init-db.sql`, `deploy/.env.example`, `deploy/harden-fineract.py`) for the Fineract target environment.
- [x] Implement OPA/Rego policies in `policies/opa/docker_compose.rego` (`CBSL-ENC-01`, `CBSL-ENC-02`, `CBSL-SEC-01`, `CBSL-INF-01..03`) and verify via Conftest.
- [x] Implement & pass `tests/api/` (`pytest`) CBSL compliance suite (`CBSL-AC-01`, `CBSL-AC-02`, `CBSL-LOG-01`, `CBSL-ENC-01`) with timestamped XML and Markdown reports.
- [x] Execute Gitleaks (`CBSL-SEC-01`), full-stack Trivy OS/Java/Go/Docker-config scans (`CBSL-VUL-01`), and CycloneDX SBOM generation (`CBSL-SBOM-01`) with timestamped JSON/SARIF/CDX and Markdown summary reports (`scripts/generate_scan_summaries.py`).
- [x] Configure `.github/workflows/compliance.yml` with weekly schedule, release triggers, and `reports/CI/` persistence.
- [x] Polish `README.md` with accurate scope, clickable directory links, `.env` setup, and Docker-based Quick Start.

### Remaining Work
- [ ] Remediate or risk-accept (`.trivyignore`) the open Critical/High base-image CVEs so the `CBSL-VUL-01` gate passes in CI.
