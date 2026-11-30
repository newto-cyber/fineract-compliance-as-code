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

- [ ] Update `README.md` as CBSL control mappings, policies, and CI/CD workflows are implemented.
- [ ] Populate `controls/control-matrix.md` with CBSL regulatory mappings.
- [ ] Add `deploy/docker-compose.yml` for the local/CI Fineract target environment.
- [ ] Implement OPA/Rego policies in `policies/opa/`.
- [ ] Add API compliance tests in `tests/api/`.
- [ ] Configure `.github/workflows/compliance.yml`.

