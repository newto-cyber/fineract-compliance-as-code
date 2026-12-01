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

The `.github/workflows/compliance.yml` pipeline automates compliance verification on every change and release:

- **Triggers:** Runs on every push/PR to `main`, on a scheduled cron (e.g., daily), and via `workflow_dispatch` / `repository_dispatch` when a new `apache/fineract` release tag is published.
- **Static & Policy Gates:** Runs Gitleaks (secrets), Trivy (image/config vulnerabilities), and Conftest/OPA (deployment policies).
- **Runtime & API Gates:** Spins up the target `apache/fineract` release in CI and executes `tests/api/` to verify authentication, access control, TLS/transport, and audit logging.
- **Audit Evidence:** Uploads generated compliance reports to `reports/` (or CI artifacts) and fails the build if any mandatory control is violated.

---

## TODO

### Completed
- [x] Populate `controls/control-matrix.md` with CBSL Directions No. 16 of 2021 (as amended by No. 05 of 2023) mappings.
- [x] Add and harden `deploy/docker-compose.yml` (`deploy/init-db.sql`, `deploy/.env.example`) for the Fineract target environment.
- [x] Implement OPA/Rego policies in `policies/opa/docker_compose.rego` (`CBSL-ENC-01`, `CBSL-ENC-02`, `CBSL-SEC-01`, `CBSL-INF-01..03`) and verify via Conftest.

### Remaining Work
- [ ] **Runtime & API Compliance Tests (`tests/api/`):**
  - [ ] Add `requirements.txt` / `pytest` configuration.
  - [ ] `CBSL-AC-01`: Verify unauthenticated requests to `/fineract-provider/api/v1/*` are rejected (`401`).
  - [ ] `CBSL-AC-02`: Check for active default credentials (`mifos:password`) and verify privileged role separation.
  - [ ] `CBSL-LOG-01`: Verify user/admin actions are recorded in Fineract's audit trail (`/audits`) for non-repudiation.
  - [ ] `CBSL-ENC-01`: Verify TLS 1.2/1.3 handshake on port `8443` and confirm cleartext HTTP is unreachable.
  - [ ] Generate timestamped / JUnit audit evidence (`reports/pytest-results.xml`).
- [ ] **Secret & Vulnerability Scanning (`CBSL-SEC-01`, `CBSL-VUL-01`):**
  - [ ] Run Gitleaks secret scan across repository and generate `reports/gitleaks-report.json`.
  - [ ] Run Trivy config and image vulnerability scan against `deploy/` and `apache/fineract` (`reports/trivy-report.sarif`).
- [ ] **CI/CD Continuous Compliance Pipeline (`.github/workflows/compliance.yml`):**
  - [ ] Configure `push`, `pull_request`, `schedule` (periodic/quarterly per CBSL 5.8.2), and `workflow_dispatch` triggers.
  - [ ] Automate static gates (Gitleaks, Conftest, Trivy) and runtime gates (Docker Compose + `pytest`).
  - [ ] Upload `reports/` outputs as GitHub Actions audit artifacts.
- [ ] **Final Documentation Polish:**
  - [ ] Update `README.md` Quick Start (`deploy/.env` step, Docker-based CLI commands) and mark all completed controls in `controls/control-matrix.md`.

