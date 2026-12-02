"""Generate timestamped audit copies and Markdown summaries for Conftest, Gitleaks, Trivy, and SBOMs.

Usage: python scripts/generate_scan_summaries.py [all|conftest|gitleaks|trivy|sbom]
"""

import json
import shutil
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path


def _utc_now() -> tuple[str, str]:
    now = datetime.now(timezone.utc)
    return now.strftime("%Y-%m-%dT%H:%M:%SZ"), now.strftime("%Y%m%d-%H%M%SZ")


def summarize_conftest(reports_dir: Path, iso_ts: str, file_ts: str) -> None:
    conftest_dir = reports_dir / "conftest"
    conftest_dir.mkdir(parents=True, exist_ok=True)
    raw_path = conftest_dir / "conftest-raw.json"
    if not raw_path.exists():
        return

    raw = json.loads(raw_path.read_text(encoding="utf-8") or "[]")
    results = raw if isinstance(raw, list) else [raw]

    wrapped = {"generated_at_utc": iso_ts, "results": results}
    formatted_json = json.dumps(wrapped, indent=2) + "\n"
    (conftest_dir / "conftest-report.json").write_text(formatted_json, encoding="utf-8")
    (conftest_dir / f"conftest-report-{file_ts}.json").write_text(formatted_json, encoding="utf-8")
    raw_path.unlink()

    successes = 0
    rows: list[tuple[str, str, str]] = []
    for result in results:
        fname = str(result.get("filename", "-")).replace("/project/", "")
        successes += int(result.get("successes", 0))
        for item in result.get("failures") or []:
            rows.append(("FAIL", fname, str(item.get("msg", ""))))
        for item in result.get("warnings") or []:
            rows.append(("WARN", fname, str(item.get("msg", ""))))

    fail_count = sum(1 for r in rows if r[0] == "FAIL")
    warn_count = sum(1 for r in rows if r[0] == "WARN")
    status = "PASS" if fail_count == 0 else "FAIL"

    lines = [
        "# CBSL IaC Policy Report (OPA/Conftest)",
        "",
        "- **Controls:** `CBSL-ENC-01`, `CBSL-ENC-02`, `CBSL-SEC-01`, `CBSL-INF-01..03`",
        f"- **Generated (UTC):** `{iso_ts}`",
        f"- **Overall Status:** **{status}** | Passed: {successes} | Failed: {fail_count} | Warnings: {warn_count}",
        "",
        "| Result | File | Message |",
        "|---|---|---|",
    ]
    if not rows:
        lines.append("| PASS | `deploy/docker-compose.yml` | All policies passed |")
    for result_type, fname, msg in rows:
        lines.append(f"| {result_type} | `{fname}` | {msg.replace('|', chr(92) + '|')} |")

    md = "\n".join(lines) + "\n"
    (conftest_dir / "conftest-summary.md").write_text(md, encoding="utf-8")
    (conftest_dir / f"conftest-summary-{file_ts}.md").write_text(md, encoding="utf-8")


def summarize_gitleaks(reports_dir: Path, iso_ts: str, file_ts: str) -> None:
    gitleaks_dir = reports_dir / "gitleaks"
    gitleaks_dir.mkdir(parents=True, exist_ok=True)
    src = gitleaks_dir / "gitleaks-report.json"
    if not src.exists():
        return

    raw = json.loads(src.read_text(encoding="utf-8") or "[]")
    findings = raw if isinstance(raw, list) else raw.get("findings", [])

    wrapped = {
        "generated_at_utc": iso_ts,
        "control_id": "CBSL-SEC-01",
        "finding_count": len(findings),
        "findings": findings,
    }
    formatted_json = json.dumps(wrapped, indent=2) + "\n"
    src.write_text(formatted_json, encoding="utf-8")
    (gitleaks_dir / f"gitleaks-report-{file_ts}.json").write_text(formatted_json, encoding="utf-8")

    status = "PASS" if len(findings) == 0 else "FAIL"
    lines = [
        "# CBSL Secret Scan Report (Gitleaks)",
        "",
        "- **Control:** `CBSL-SEC-01` (CBSL 5.2, 5.5 - No hard-coded secrets in repository)",
        f"- **Generated (UTC):** `{iso_ts}`",
        f"- **Overall Status:** **{status}** (`{len(findings)}` secret findings)",
        "",
    ]

    if not findings:
        lines.extend(
            [
                "| Status | Scope | Details |",
                "|---|---|---|",
                "| PASS | Git repository history & tracked files | Zero leaked secrets detected |",
            ]
        )
    else:
        lines.extend(
            [
                "| Rule ID | File | Line | Commit | Description |",
                "|---|---|---|---|---|",
            ]
        )
        for item in findings:
            rule = str(item.get("RuleID", "unknown")).replace("|", "\\|")
            fpath = str(item.get("File", "unknown")).replace("|", "\\|")
            line_no = str(item.get("StartLine", "-"))
            commit = str(item.get("Commit", "-"))[:8]
            desc = str(item.get("Description", "")).replace("|", "\\|")
            lines.append(f"| `{rule}` | `{fpath}` | {line_no} | `{commit}` | {desc} |")

    md = "\n".join(lines) + "\n"
    (gitleaks_dir / "gitleaks-summary.md").write_text(md, encoding="utf-8")
    (gitleaks_dir / f"gitleaks-summary-{file_ts}.md").write_text(md, encoding="utf-8")


def _collect_sarif_findings(
    sarif_path: Path, target_label: str
) -> list[tuple[str, str, str, str, str, str]]:
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    collected: list[tuple[str, str, str, str, str, str]] = []

    for run in sarif.get("runs", []):
        rules_by_id = {}
        driver_rules = run.get("tool", {}).get("driver", {}).get("rules", [])
        for r in driver_rules:
            rid = r.get("id", "")
            rname = r.get("name", "")
            props = r.get("properties", {})
            tags = [t.upper() for t in props.get("tags", [])]
            sev = "UNKNOWN"
            for candidate in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
                if candidate in tags:
                    sev = candidate
                    break
            if sev == "UNKNOWN":
                sec_sev = float(props.get("security-severity", "0") or 0)
                if sec_sev >= 9.0:
                    sev = "CRITICAL"
                elif sec_sev >= 7.0:
                    sev = "HIGH"
                elif sec_sev >= 4.0:
                    sev = "MEDIUM"
                elif sec_sev > 0:
                    sev = "LOW"
            rules_by_id[rid] = (sev, rname, r.get("shortDescription", {}).get("text", ""))

        for res in run.get("results", []):
            rid = res.get("ruleId", "unknown")
            sev, rname, short_desc = rules_by_id.get(rid, ("UNKNOWN", "", ""))
            if sev == "UNKNOWN":
                lvl = res.get("level", "note").lower()
                sev = "HIGH" if lvl == "error" else ("MEDIUM" if lvl == "warning" else "LOW")

            msg_text = res.get("message", {}).get("text") or ""
            msg_lines = msg_text.splitlines()
            kv = {}
            for ln in msg_lines:
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    kv[k.strip().lower()] = v.strip()

            locs = res.get("locations", [])
            loc_uri = ""
            if locs:
                loc_uri = (
                    locs[0]
                    .get("physicalLocation", {})
                    .get("artifactLocation", {})
                    .get("uri", "")
                )

            pkg = kv.get("package", loc_uri or rname or "-")
            installed = kv.get("installed version", "")
            fixed = kv.get("fixed version", "none")
            version_info = f"{installed} -> {fixed}" if installed else "config/misconfig"
            title = short_desc or (msg_lines[0] if msg_lines else "-")
            collected.append((target_label, sev, rid, pkg, version_info, title))

    return collected


def summarize_trivy(reports_dir: Path, iso_ts: str, file_ts: str) -> None:
    trivy_dir = reports_dir / "trivy"
    trivy_dir.mkdir(parents=True, exist_ok=True)
    targets = [
        (trivy_dir / "trivy-report.sarif", "fineract-image"),
        (trivy_dir / "trivy-postgres-report.sarif", "postgres-image"),
    ]
    existing = [(p, lbl) for p, lbl in targets if p.exists()]
    if not existing:
        return

    results_list: list[tuple[str, str, str, str, str, str]] = []
    for sarif_path, label in existing:
        shutil.copy2(sarif_path, trivy_dir / f"{sarif_path.stem}-{file_ts}{sarif_path.suffix}")
        results_list.extend(_collect_sarif_findings(sarif_path, label))

    severity_counts: Counter[str] = Counter(item[1] for item in results_list)
    crit = severity_counts.get("CRITICAL", 0)
    high = severity_counts.get("HIGH", 0)
    med = severity_counts.get("MEDIUM", 0)
    low = severity_counts.get("LOW", 0)
    total = sum(severity_counts.values())
    gate_status = "PASS" if (crit + high) == 0 else f"FINDINGS DETECTED ({crit} Critical, {high} High)"

    scanned_names = ", ".join(f"`{lbl}`" for _, lbl in existing)
    lines = [
        "# CBSL Vulnerability, Dependency & Docker Config Assessment (Trivy)",
        "",
        "- **Control:** `CBSL-VUL-01` (CBSL 5.8.1(ii)(c)-(d), 5.8.2)",
        f"- **Targets Scanned:** {scanned_names}",
        f"- **Generated (UTC):** `{iso_ts}`",
        f"- **CI Gate Status (Critical/High):** **{gate_status}**",
        f"- **Severity Breakdown:** Total: {total} | Critical: {crit} | High: {high} | Medium: {med} | Low: {low}",
        "",
    ]

    if not results_list:
        lines.extend(
            [
                "| Target | Severity | ID | Package / Resource | Version / Type | Title |",
                "|---|---|---|---|---|---|",
                "| all | NONE | - | - | - | Zero vulnerabilities or misconfigurations reported |",
            ]
        )
    else:
        order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
        results_list.sort(key=lambda x: (order.get(x[1], 9), x[0], x[2], x[3]))
        shown = results_list[:75]
        lines.extend(
            [
                f"| Target | Severity | ID | Package / Resource | Version / Type | Title (Top {len(shown)} of {len(results_list)}) |",
                "|---|---|---|---|---|---|",
            ]
        )
        for tgt, sev, rid, pkg, ver, title in shown:
            pkg_clean = pkg.replace("|", "\\|")
            ver_clean = ver.replace("|", "\\|")
            title_clean = title.replace("|", "\\|")[:110]
            lines.append(
                f"| `{tgt}` | **{sev}** | `{rid}` | `{pkg_clean}` | `{ver_clean}` | {title_clean} |"
            )

    md = "\n".join(lines) + "\n"
    (trivy_dir / "trivy-summary.md").write_text(md, encoding="utf-8")
    (trivy_dir / f"trivy-summary-{file_ts}.md").write_text(md, encoding="utf-8")


def summarize_sbom(reports_dir: Path, iso_ts: str, file_ts: str) -> None:
    sbom_dir = reports_dir / "sbom"
    sbom_dir.mkdir(parents=True, exist_ok=True)
    sbom_files = [
        (sbom_dir / "sbom-fineract.cdx.json", "apache/fineract"),
        (sbom_dir / "sbom-postgres.cdx.json", "postgres:16-alpine"),
    ]
    existing = [(p, lbl) for p, lbl in sbom_files if p.exists()]
    if not existing:
        return

    lines = [
        "# CBSL Software Bill of Materials (SBOM) Inventory Summary",
        "",
        "- **CBSL Alignment:** Section 4.3.4 & 5.8 (Information System & Dependency Inventory)",
        "- **Format:** CycloneDX 1.5 JSON",
        f"- **Generated (UTC):** `{iso_ts}`",
        "",
        "| Target | Artifact | Total Components | Ecosystem Breakdown |",
        "|---|---|---|---|",
    ]

    for sbom_path, label in existing:
        shutil.copy2(sbom_path, sbom_dir / f"{sbom_path.stem}-{file_ts}.json")
        data = json.loads(sbom_path.read_text(encoding="utf-8"))
        components = data.get("components", [])
        eco_counts: Counter[str] = Counter()
        for comp in components:
            purl = comp.get("purl", "")
            if purl.startswith("pkg:"):
                eco = purl.split(":", 1)[1].split("/", 1)[0]
            else:
                eco = comp.get("type", "other")
            eco_counts[eco] += 1

        breakdown = ", ".join(f"`{k}`: {v}" for k, v in sorted(eco_counts.items())) or "none"
        lines.append(f"| `{label}` | `{sbom_path.name}` | {len(components)} | {breakdown} |")

    md = "\n".join(lines) + "\n"
    (sbom_dir / "sbom-summary.md").write_text(md, encoding="utf-8")
    (sbom_dir / f"sbom-summary-{file_ts}.md").write_text(md, encoding="utf-8")


def main() -> int:
    repo_root = Path(__file__).resolve().parents[1]
    reports_dir = repo_root / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    target = sys.argv[1] if len(sys.argv) > 1 else "all"
    iso_ts, file_ts = _utc_now()

    if target in ("all", "conftest"):
        summarize_conftest(reports_dir, iso_ts, file_ts)
    if target in ("all", "gitleaks"):
        summarize_gitleaks(reports_dir, iso_ts, file_ts)
    if target in ("all", "trivy"):
        summarize_trivy(reports_dir, iso_ts, file_ts)
    if target in ("all", "sbom"):
        summarize_sbom(reports_dir, iso_ts, file_ts)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
