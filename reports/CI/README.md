# CI/CD Automated Compliance Reports

This directory is populated automatically by [`.github/workflows/compliance.yml`](../../.github/workflows/compliance.yml) on scheduled weekly scans, pushes to `main`, and Fineract release triggers.

Subdirectories created per CI run:
- `conftest/` — OPA/Conftest IaC policy reports
- `gitleaks/` — Gitleaks secret scan reports
- `trivy/` — Trivy OS, dependency, and Docker misconfiguration SARIF + Markdown summaries
- `sbom/` — CycloneDX 1.5 SBOMs for `apache/fineract` and `postgres:16-alpine`
- `pytest/` — Live Fineract API & TLS compliance XML + Markdown summaries
