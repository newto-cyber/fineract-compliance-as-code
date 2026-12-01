import os
import socket
import ssl
import pytest
import requests


# ---------------------------------------------------------------------------
# CBSL-ENC-01: Data-in-Transit Encryption (Section 5.5.1(ii)(b))
# ---------------------------------------------------------------------------


@pytest.mark.cbsl_enc
def test_cbsl_enc_01_tls_version_is_1_2_or_1_3(fineract_config: dict) -> None:
    """CBSL-ENC-01: Fineract HTTPS endpoint must negotiate TLS 1.2 or TLS 1.3."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    with socket.create_connection(
        (fineract_config["host"], fineract_config["https_port"]), timeout=10
    ) as raw_sock:
        with ctx.wrap_socket(raw_sock, server_hostname=fineract_config["host"]) as tls_sock:
            negotiated = tls_sock.version()

    assert negotiated in ("TLSv1.2", "TLSv1.3"), (
        f"CBSL-ENC-01 violation: expected TLSv1.2 or TLSv1.3, got {negotiated}"
    )


@pytest.mark.cbsl_enc
def test_cbsl_enc_01_cleartext_http_port_closed(fineract_config: dict) -> None:
    """CBSL-ENC-01: Cleartext HTTP port (8080) must not accept connections."""
    cleartext_url = (
        f"http://{fineract_config['host']}:{fineract_config['http_port']}"
        "/fineract-provider/actuator/health"
    )
    with pytest.raises(requests.ConnectionError):
        requests.get(cleartext_url, timeout=3)


@pytest.mark.cbsl_enc
def test_cbsl_enc_01_plain_http_on_tls_port_rejected(fineract_config: dict) -> None:
    """CBSL-ENC-01: Plain HTTP sent to HTTPS port 8443 must not serve API traffic."""
    plain_on_tls_url = (
        f"http://{fineract_config['host']}:{fineract_config['https_port']}"
        "/fineract-provider/api/v1/users"
    )
    try:
        resp = requests.get(
            plain_on_tls_url,
            headers={"Fineract-Platform-TenantId": fineract_config["tenant_id"]},
            timeout=5,
        )
    except requests.RequestException:
        return

    assert resp.status_code == 400, (
        f"CBSL-ENC-01 violation: plain HTTP on TLS port returned status {resp.status_code}"
    )


# ---------------------------------------------------------------------------
# CBSL-AC-01: Deny Unauthenticated API Access (Section 5.2.1, 5.2.2)
# ---------------------------------------------------------------------------


@pytest.mark.cbsl_ac
@pytest.mark.parametrize(
    "endpoint",
    [
        "/clients",
        "/users",
        "/roles",
        "/loans",
        "/glaccounts",
        "/audits",
    ],
)
def test_cbsl_ac_01_unauthenticated_requests_denied(
    fineract_config: dict, endpoint: str
) -> None:
    """CBSL-AC-01: Protected banking endpoints must reject unauthenticated requests."""
    url = f"{fineract_config['api_v1_url']}{endpoint}"
    resp = requests.get(
        url,
        headers={"Fineract-Platform-TenantId": fineract_config["tenant_id"]},
        verify=fineract_config["verify_ssl"],
        timeout=10,
    )
    assert resp.status_code in (401, 403), (
        f"CBSL-AC-01 violation: unauthenticated GET {endpoint} returned {resp.status_code}"
    )


@pytest.mark.cbsl_ac
def test_cbsl_ac_01_invalid_credentials_denied(fineract_config: dict) -> None:
    """CBSL-AC-01: Requests with invalid credentials must be rejected."""
    url = f"{fineract_config['api_v1_url']}/users"
    resp = requests.get(
        url,
        auth=("invalid_auditor_probe", "wrong_secret_value"),
        headers={"Fineract-Platform-TenantId": fineract_config["tenant_id"]},
        verify=fineract_config["verify_ssl"],
        timeout=10,
    )
    assert resp.status_code == 401, (
        f"CBSL-AC-01 violation: invalid credentials returned HTTP {resp.status_code}"
    )


# ---------------------------------------------------------------------------
# CBSL-AC-02: Privileged Access & Default Credentials (Section 5.2.3)
# ---------------------------------------------------------------------------


@pytest.mark.cbsl_ac
def test_cbsl_ac_02_default_credentials_disabled(fineract_config: dict) -> None:
    """CBSL-AC-02: Default vendor superuser credentials ('mifos:password') must be rotated."""
    url = f"{fineract_config['api_v1_url']}/users"
    resp = requests.get(
        url,
        auth=("mifos", "password"),
        headers={"Fineract-Platform-TenantId": fineract_config["tenant_id"]},
        verify=fineract_config["verify_ssl"],
        timeout=10,
    )
    assert resp.status_code == 401, (
        "CBSL-AC-02 violation: default superuser credentials 'mifos:password' are still active"
    )


@pytest.mark.cbsl_ac
def test_cbsl_ac_02_superuser_count_bounded(api_session: requests.Session, fineract_config: dict) -> None:
    """CBSL-AC-02: Number of accounts holding unrestricted 'Super user' role must be bounded."""
    max_superusers = int(os.getenv("FINERACT_MAX_SUPERUSERS", "1"))
    resp = api_session.get(f"{fineract_config['api_v1_url']}/users", timeout=10)
    assert resp.status_code == 200, f"Failed to query /users: HTTP {resp.status_code}"

    users = resp.json()
    superusers = [
        u["username"]
        for u in users
        if any(r.get("name", "").lower() == "super user" for r in u.get("selectedRoles", []))
    ]
    assert len(superusers) <= max_superusers, (
        f"CBSL-AC-02 violation: {len(superusers)} users hold 'Super user' role "
        f"(max allowed: {max_superusers}): {superusers}"
    )


# ---------------------------------------------------------------------------
# CBSL-LOG-01: User Activity & Audit Logging (Section 5.3.1, 5.3.5)
# ---------------------------------------------------------------------------


@pytest.mark.cbsl_log
def test_cbsl_log_01_audit_trail_records_accountability_fields(
    api_session: requests.Session, fineract_config: dict
) -> None:
    """CBSL-LOG-01: Fineract must record non-repudiation audit entries for state-changing commands."""
    office_url = f"{fineract_config['api_v1_url']}/offices/1"
    office_resp = api_session.get(office_url, timeout=10)
    assert office_resp.status_code == 200, (
        f"Failed to read Head Office for audit probe: HTTP {office_resp.status_code}"
    )
    current_name = office_resp.json()["name"]

    # Execute an idempotent state command so at least one audit entry exists even on a fresh DB
    update_resp = api_session.put(office_url, json={"name": current_name}, timeout=10)
    assert update_resp.status_code == 200, (
        f"Failed to execute idempotent office update for audit probe: HTTP {update_resp.status_code}"
    )

    audits_url = f"{fineract_config['api_v1_url']}/audits"
    audits_resp = api_session.get(audits_url, params={"paged": "false"}, timeout=10)
    assert audits_resp.status_code == 200, (
        f"CBSL-LOG-01 violation: /audits endpoint returned HTTP {audits_resp.status_code}"
    )

    audits = audits_resp.json()
    if isinstance(audits, dict) and "pageItems" in audits:
        audits = audits["pageItems"]

    assert isinstance(audits, list) and len(audits) > 0, (
        "CBSL-LOG-01 violation: no audit records found in /audits after executing a write command"
    )

    latest = audits[0]
    required_fields = {"id", "actionName", "entityName", "maker", "madeOnDate", "processingResult"}
    missing = required_fields - set(latest.keys())
    assert not missing, (
        f"CBSL-LOG-01 violation: audit record is missing non-repudiation fields: {sorted(missing)}"
    )
