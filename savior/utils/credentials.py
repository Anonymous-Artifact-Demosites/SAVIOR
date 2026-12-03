"""Credential helpers for interactive and cached credential input."""

import getpass
import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse


def _env_t1_credentials(step):
    """Non-interactive bypass: read T1 credentials from SAVIOR_* env vars.

    Only affects how credentials are supplied (no prompt); the values returned
    are identical in shape to the interactive path.
    """
    email = os.environ.get("SAVIOR_EMAIL")
    if not email:
        return None
    if step == 1:
        password = os.environ.get("SAVIOR_REG_PASSWORD")
        if not password:
            return None
        return {"Email": email, "Password": password,
                "Username": os.environ.get("SAVIOR_USERNAME", "")}
    password = os.environ.get("SAVIOR_GMAIL_PASSWORD")
    if not password:
        return None
    return {"Email": email, "Password": password}


def get_t1_credentials(url, step=1):
    """Get cached or interactive T1 credentials."""
    env_creds = _env_t1_credentials(step)
    if env_creds is not None:
        print(f"\nUsing credentials from SAVIOR_* environment variables (email: {env_creds['Email']})")
        return env_creds

    domain = get_domain_name(url)
    cred_file = Path(os.environ.get("TEMP", os.environ.get("TMP", "/tmp"))) / f"oauth_test_t1_{domain}.json"

    saved = {}
    if cred_file.is_file():
        try:
            cached = json.loads(cred_file.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            cached = {}
        if isinstance(cached, dict):
            saved = {key: cached[key] for key in ("Email", "Username") if key in cached}
            if saved != cached:
                cred_file.write_text(json.dumps(saved, ensure_ascii=False, indent=2), encoding="utf-8")

    reuse = False
    if saved.get("Email"):
        print(f"Saved email: {saved['Email']}")
        if step == 1 and saved.get("Username"):
            print(f"Saved username: {saved['Username']}")
        reuse = input("Use saved account details? (Y/n): ").strip().lower() in ("", "y")

    email = saved["Email"] if reuse else input("Email: ").strip()
    account = {"Email": email}
    if step == 1:
        password = getpass.getpass("Registration Password: ").strip()
        account["Username"] = saved.get("Username", "") if reuse else input("Username (optional): ").strip()
    else:
        password = getpass.getpass("Gmail Password: ").strip()
        if email == saved.get("Email") and "Username" in saved:
            account["Username"] = saved["Username"]
    cred_file.write_text(json.dumps(account, ensure_ascii=False, indent=2), encoding="utf-8")
    if step == 1:
        return {**account, "Password": password}
    return {"Email": email, "Password": password}


def get_secure_input(prompt):
    """Get secure input via getpass."""
    prompt_clean = prompt.rstrip(" :")
    return getpass.getpass(f"{prompt_clean}: ")


def get_domain_name(url):
    """Extract the sanitized, host-unique name used by the task scripts for result files."""
    try:
        parsed = urlparse(url)
        domain = parsed.hostname or url
        domain = re.sub(r"^www\.", "", domain)
        domain = domain.strip(".")
        return domain.replace(".", "_") or "site"
    except Exception:
        return re.sub(r"[^a-zA-Z0-9-.]", "_", url)

