# Fineract Compliance as Code

Automated Compliance-as-Code framework for **Apache Fineract**, aligned with **Central Bank of Sri Lanka (CBSL)** regulatory requirements and industry security baselines (CIS, PCI DSS, ISO 27001).

## System Under Compliance: Apache Fineract

[Apache Fineract](https://fineract.apache.org/) is an open-source core banking platform built on Java/Spring Boot, providing REST APIs for client management, loans, savings, accounting, and payment processing, backed by a relational database (MySQL, MariaDB, or PostgreSQL).

### Scope & Components
- **Application:** `apache/fineract` container / REST API
- **Database:** MySQL / PostgreSQL backend storing customer PII, account balances, transactions, and credentials
- **Deployment & Infrastructure:** Docker Compose / Kubernetes manifests in `deploy/`
- **Regulatory Baseline:** Central Bank of Sri Lanka (CBSL) cybersecurity, data protection, access control, and audit logging guidelines, mapped alongside CIS Benchmarks and PCI DSS controls.

---

## Repository Structure

```text
finereact-compliance-as-code/
├── README.md                     # System overview, prerequisites, and quickstart guide
├── controls/
│   └── control-matrix.md         # Maps CBSL & security controls to automated checks
├── deploy/
│   └── docker-compose.yml        # Spins up Fineract + DB for local/CI compliance testing
├── policies/
│   └── opa/                      # Rego policies for deployment/config validation
├── tests/
│   └── api/                      # Automated API compliance tests against Fineract
├── .github/
│   └── workflows/
│       └── compliance.yml        # CI/CD continuous compliance pipeline
└── reports/                      # Generated compliance & audit evidence
```

---

## Prerequisites

### Required Locally
- **Git**
- **Docker** and **Docker Compose** (to run the `apache/fineract` target environment)
- **Python 3.10+** (for API compliance tests)

### Compliance & Security CLI Tools
*(Used locally and in CI/CD)*
- **Conftest / OPA** — Policy-as-Code checks against `deploy/` manifests
- **Trivy** — Container image and configuration vulnerability scanning
- **Gitleaks** — Secret detection across the repository

---

## Quick Start

1. **Clone the repository**
   ```bash
   git clone <your-repo-url>
   cd finereact-compliance-as-code
   ```

2. **Start the Fineract test environment**
   ```bash
   docker compose -f deploy/docker-compose.yml up -d
   ```

3. **Run Policy-as-Code checks (OPA/Conftest)**
   ```bash
   conftest test deploy/ -p policies/opa/
   ```

4. **Run container & config scans (Trivy)**
   ```bash
   trivy config deploy/
   trivy image apache/fineract:latest
   ```

5. **Run API compliance tests**
   ```bash
   pytest tests/api/
   ```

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

**Evidence:** each job uploads its reports as `cbsl-<tool>-<run_number>` artifacts (90-day retention), writes a Markdown summary to the run page, and commits the latest CI reports + SBOMs to `reports/CI/` on `main` (`[skip ci]`). Trivy SARIF is also uploaded to GitHub code scanning (available natively on this public repo).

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

### Remaining Work
- [x] **CI/CD Continuous Compliance Pipeline (`.github/workflows/compliance.yml`):**
  - [x] Configure `push`, `pull_request`, `schedule` (weekly, covers CBSL 5.8.2), `workflow_dispatch`, and `repository_dispatch` triggers.
  - [x] Automate static gates (Gitleaks, Conftest, Trivy, SBOM) and runtime gates (Docker Compose + `pytest`).
  - [x] Upload `reports/` outputs as GitHub Actions audit artifacts and persist CI reports to `reports/CI/`.
  - [ ] Push to GitHub and verify the first pipeline run.
  - [ ] Remediate or risk-accept (`.trivyignore`) the open Critical/High base-image CVEs so the `CBSL-VUL-01` gate passes.
- [ ] **Final Documentation Polish:**
  - [ ] Update `README.md` Quick Start (`deploy/.env` step, Docker-based CLI commands) and mark all completed controls in `controls/control-matrix.md`.

