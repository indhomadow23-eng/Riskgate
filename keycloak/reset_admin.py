"""Reset the dashboard administrator's password to one you choose (typed, never shown or stored).

Run from the adaptive-mfa folder with the lab running:   .\\lab.ps1 admin-reset
(or: python keycloak\\reset_admin.py)

- Sets the password of the dashboard administrator (DASHBOARD_ADMIN_USER, normally secadmin).
- Clears failed sign-in attempts (brute-force counter).
- Leaves the authenticator (one-time code) as it is; if none is set up yet, Keycloak shows the QR code
  at the next sign-in. Add --new-otp to remove the current authenticator and scan a new QR code.
"""
from __future__ import annotations

import argparse
import getpass
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

FWD = {"X-Forwarded-Proto": "https", "X-Forwarded-Host": "sso.unilab.test", "X-Forwarded-Port": "443"}


def load_env():
    env = {}
    for line in (Path(__file__).with_name(".env")).read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip()
    return env


def call(base, token, method, path, body=None):
    req = urllib.request.Request(base + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json", **FWD})
    with urllib.request.urlopen(req) as r:
        raw = r.read()
        return json.loads(raw) if raw else None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--url", default="http://127.0.0.1:8080")
    ap.add_argument("--new-otp", action="store_true", help="also remove the authenticator so a new QR code is shown")
    a = ap.parse_args()
    env = load_env()
    user = env.get("DASHBOARD_ADMIN_USER", "secadmin")

    print(f"New password for the dashboard administrator '{user}' (at least 8 characters, not the username).")
    print("Nothing is shown while you type.")
    while True:
        pw = getpass.getpass("New password: ")
        if len(pw) < 8 or pw.lower() == user.lower():
            print("  Too short or same as the username - try again.")
            continue
        if getpass.getpass("Type it again: ") != pw:
            print("  The two passwords do not match - try again.")
            continue
        break

    data = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": "admin",
                                   "password": env["KC_ADMIN_PASSWORD"]}).encode()
    with urllib.request.urlopen(urllib.request.Request(f"{a.url}/realms/master/protocol/openid-connect/token", data, FWD)) as r:
        token = json.load(r)["access_token"]
    found = call(a.url, token, "GET", "/admin/realms/adaptive/users?" + urllib.parse.urlencode({"username": user, "exact": "true"}))
    if not found:
        sys.exit(f"User '{user}' not found - run .\\lab.ps1 start first.")
    u = found[0]
    call(a.url, token, "PUT", f"/admin/realms/adaptive/users/{u['id']}/reset-password",
         {"type": "password", "value": pw, "temporary": False})
    actions = [x for x in u.get("requiredActions", []) if x != "UPDATE_PASSWORD"]
    if a.new_otp:
        for c in call(a.url, token, "GET", f"/admin/realms/adaptive/users/{u['id']}/credentials"):
            if c["type"] == "otp":
                call(a.url, token, "DELETE", f"/admin/realms/adaptive/users/{u['id']}/credentials/{c['id']}")
        if "CONFIGURE_TOTP" not in actions:
            actions.append("CONFIGURE_TOTP")
    call(a.url, token, "PUT", f"/admin/realms/adaptive/users/{u['id']}", {**u, "requiredActions": actions})
    call(a.url, token, "DELETE", f"/admin/realms/adaptive/attack-detection/brute-force/users/{u['id']}")
    has_otp = any(c["type"] == "otp" for c in call(a.url, token, "GET", f"/admin/realms/adaptive/users/{u['id']}/credentials"))
    print(f"\nDone. Sign in to https://dashboard.unilab.test as '{user}' with the password you just chose.")
    print("Next step at sign-in: " + ("enter the 6-digit code from your authenticator app."
                                      if has_otp else "scan the QR code with your authenticator app, then enter its code."))


if __name__ == "__main__":
    main()
