"""Idempotent CBSL hardening script for a freshly booted Apache Fineract instance.

Applies:
1. CBSL-LOG-01: Enables 'maker-checker' global configuration so Fineract logs commands to /audits.
2. CBSL-AC-02: Removes unrestricted 'Super user' role from 'interopUser' (least privilege).
3. CBSL-AC-02: Rotates default 'mifos:password' credentials to FINERACT_API_PASSWORD.
"""

import os
import sys
from pathlib import Path
import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)


def _load_deploy_env() -> None:
    env_file = Path(__file__).resolve().parent / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        os.environ.setdefault(k.strip(), v.strip())


def main() -> int:
    _load_deploy_env()
    host = os.getenv("FINERACT_HOST", "localhost")
    port = os.getenv("FINERACT_HTTPS_PORT", "8443")
    tenant = os.getenv("FINERACT_TENANT_ID", "default")
    api_user = os.getenv("FINERACT_API_USER", "mifos")
    new_password = os.getenv("FINERACT_API_PASSWORD")

    if not new_password or new_password == "password":
        print("ERROR: Set FINERACT_API_PASSWORD to a non-default strong password.", file=sys.stderr)
        return 1

    base_url = f"https://{host}:{port}/fineract-provider/api/v1"
    headers = {
        "Fineract-Platform-TenantId": tenant,
        "Accept": "application/json",
        "Content-Type": "application/json",
    }

    session = requests.Session()
    session.verify = False
    session.headers.update(headers)

    # Try new password first (idempotent); fall back to default 'password' on fresh boot
    session.auth = (api_user, new_password)
    probe = session.get(f"{base_url}/users", timeout=10)
    if probe.status_code == 401:
        session.auth = (api_user, "password")
        probe = session.get(f"{base_url}/users", timeout=10)
        needs_password_rotation = True
    else:
        needs_password_rotation = False

    if probe.status_code != 200:
        print(f"ERROR: Could not authenticate to Fineract ({probe.status_code}).", file=sys.stderr)
        return 1

    # 1. CBSL-LOG-01: Enable maker-checker audit logging
    cfg_resp = session.get(f"{base_url}/configurations/1", timeout=10)
    cfg_resp.raise_for_status()
    if not cfg_resp.json().get("enabled", False):
        upd = session.put(f"{base_url}/configurations/1", json={"enabled": True}, timeout=10)
        upd.raise_for_status()
        print("CBSL-LOG-01: Enabled 'maker-checker' audit logging.")
    else:
        print("CBSL-LOG-01: 'maker-checker' already enabled.")

    # 2. CBSL-AC-02: Remove 'Super user' role from interopUser
    users = probe.json()
    roles_resp = session.get(f"{base_url}/roles", timeout=10)
    roles_resp.raise_for_status()
    non_super_role_ids = [
        r["id"] for r in roles_resp.json() if r.get("name", "").lower() != "super user"
    ]
    fallback_roles = non_super_role_ids[:1]

    for user in users:
        if user.get("username") == "interopUser":
            role_names = [r.get("name", "").lower() for r in user.get("selectedRoles", [])]
            if "super user" in role_names:
                upd = session.put(
                    f"{base_url}/users/{user['id']}",
                    json={"roles": fallback_roles},
                    timeout=10,
                )
                upd.raise_for_status()
                print(f"CBSL-AC-02: Removed 'Super user' role from 'interopUser' (roles={fallback_roles}).")
            else:
                print("CBSL-AC-02: 'interopUser' does not hold 'Super user' role.")

    # 3. CBSL-AC-02: Rotate default mifos password
    if needs_password_rotation:
        target = next((u for u in users if u.get("username") == api_user), None)
        if not target:
            print(f"ERROR: User '{api_user}' not found.", file=sys.stderr)
            return 1
        upd = session.put(
            f"{base_url}/users/{target['id']}",
            json={"password": new_password, "repeatPassword": new_password},
            timeout=10,
        )
        upd.raise_for_status()
        print(f"CBSL-AC-02: Rotated password for '{api_user}'.")
    else:
        print(f"CBSL-AC-02: Password for '{api_user}' already rotated.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
