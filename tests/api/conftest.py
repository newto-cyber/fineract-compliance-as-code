import os
import shutil
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
import pytest
import requests
import urllib3


def _load_deploy_env() -> None:
    env_file = Path(__file__).resolve().parents[2] / "deploy" / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in ("1", "true", "yes")


@pytest.fixture(scope="session")
def fineract_config() -> dict:
    _load_deploy_env()
    host = os.getenv("FINERACT_HOST", "localhost")
    https_port = int(os.getenv("FINERACT_HTTPS_PORT", "8443"))
    http_port = int(os.getenv("FINERACT_HTTP_PORT", "8080"))
    tenant_id = os.getenv("FINERACT_TENANT_ID", "default")
    verify_ssl = _env_bool("FINERACT_VERIFY_SSL", default=False)

    if not verify_ssl:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

    base_url = f"https://{host}:{https_port}/fineract-provider"
    return {
        "host": host,
        "https_port": https_port,
        "http_port": http_port,
        "tenant_id": tenant_id,
        "verify_ssl": verify_ssl,
        "base_url": base_url,
        "api_v1_url": f"{base_url}/api/v1",
        "api_user": os.getenv("FINERACT_API_USER", "mifos"),
        "api_password": os.getenv("FINERACT_API_PASSWORD", "password"),
    }


@pytest.fixture(scope="session", autouse=True)
def verify_fineract_reachable(fineract_config: dict) -> None:
    health_url = f"{fineract_config['base_url']}/actuator/health"
    try:
        resp = requests.get(
            health_url,
            verify=fineract_config["verify_ssl"],
            timeout=10,
        )
    except requests.RequestException as exc:
        pytest.exit(
            f"Fineract target is not reachable at {health_url} ({exc}). "
            "Start it first with: docker compose -f deploy/docker-compose.yml up -d",
            returncode=2,
        )

    if resp.status_code != 200:
        pytest.exit(
            f"Fineract health endpoint returned HTTP {resp.status_code} at {health_url}. "
            "Wait for database migrations to finish and retry.",
            returncode=2,
        )


@pytest.fixture(scope="session")
def api_session(fineract_config: dict) -> requests.Session:
    session = requests.Session()
    session.verify = fineract_config["verify_ssl"]
    session.auth = (fineract_config["api_user"], fineract_config["api_password"])
    session.headers.update(
        {
            "Fineract-Platform-TenantId": fineract_config["tenant_id"],
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
    )
    return session


def _write_markdown_summary(xml_path: Path, ts: str) -> None:
    tree = ET.parse(xml_path)
    root = tree.getroot()
    suite = root.find("testsuite") if root.tag == "testsuites" else root
    if suite is None:
        return

    total = int(suite.attrib.get("tests", 0))
    failures = int(suite.attrib.get("failures", 0))
    errors = int(suite.attrib.get("errors", 0))
    skipped = int(suite.attrib.get("skipped", 0))
    passed = total - failures - errors - skipped
    suite_ts = suite.attrib.get("timestamp", ts)

    lines = [
        "# CBSL API Compliance Test Report",
        "",
        f"- **Generated (UTC):** `{suite_ts}`",
        f"- **Total:** {total} | **Passed:** {passed} | **Failed:** {failures} | **Errors:** {errors} | **Skipped:** {skipped}",
        "",
        "| Status | Test Case | Details |",
        "|---|---|---|",
    ]

    for case in suite.findall("testcase"):
        name = case.attrib.get("name", "unknown")
        failure = case.find("failure")
        error = case.find("error")
        skip = case.find("skipped")
        if failure is not None:
            status = "FAIL"
            detail = (failure.attrib.get("message") or "").splitlines()[0]
        elif error is not None:
            status = "ERROR"
            detail = (error.attrib.get("message") or "").splitlines()[0]
        elif skip is not None:
            status = "SKIP"
            detail = skip.attrib.get("message") or ""
        else:
            status = "PASS"
            detail = "Compliant"

        detail = detail.replace("|", "\\|")
        lines.append(f"| {status} | `{name}` | {detail} |")

    content = "\n".join(lines) + "\n"
    xml_path.with_name("pytest-summary.md").write_text(content, encoding="utf-8")
    xml_path.with_name(f"pytest-summary-{ts}.md").write_text(content, encoding="utf-8")


def pytest_unconfigure(config: pytest.Config) -> None:
    """Persist timestamped XML and Markdown summary reports for audit history."""
    xmlpath = getattr(config.option, "xmlpath", None)
    if not xmlpath:
        return
    src = Path(xmlpath)
    if src.exists():
        ts = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%SZ")
        dst = src.with_name(f"{src.stem}-{ts}{src.suffix}")
        shutil.copy2(src, dst)
        _write_markdown_summary(src, ts)

