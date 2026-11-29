"""Create the 'adaptive' and 'static' test realms through the Keycloak Admin REST API.

  static    built-in browser flow; every user must configure TOTP, so OTP is
            requested at every login (static MFA baseline).
  adaptive  custom flow 'adaptive-browser' (risk score 0-100):
              Cookie                                 ALTERNATIVE
              adaptive-forms (sub-flow)              ALTERNATIVE
                Username Password Form               REQUIRED
                Adaptive MFA - Risk Assessment       REQUIRED   (denies CRITICAL)
                risk-step-up (sub-flow)              CONDITIONAL   MEDIUM 30-59
                  Condition - risk is MEDIUM         REQUIRED
                  OTP Form                           REQUIRED
                risk-strong-mfa (sub-flow)           CONDITIONAL   HIGH 60-84
                  Condition - risk is HIGH           REQUIRED
                  OTP Form (default) or WebAuthn     REQUIRED      --strong-mfa otp|passkey
            Users set up TOTP (and, with --strong-mfa passkey, a passkey) at their first
            login, so a factor is never enrolled during a risky login.
            The dashboard client uses its own flow 'admin-browser': password -> risk
            assessment -> OTP always, with no single-sign-on cookie shortcut.
            Self-registration (--registration-approval risk, the default outside study mode):
            flow 'adaptive-registration' = built-in registration + 'Registration Risk' step;
            accounts the risk engine does not approve at once are held by the required action
            'Wait for registration approval' until an administrator decides on the dashboard.

Both realms get the same test users and an OIDC client 'demo-app'.

Usage: python setup_realms.py --url http://127.0.0.1:8080 --users 45
Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import urllib.error
import urllib.parse
import urllib.request

from directory import GROUPS, setup_directory
from make_env import load_env

ENV = {**load_env(), **os.environ}   # keycloak/.env, overridden by real environment variables
DASHBOARD_ROLE = "risk-admin"

RISK_AUTH = "adaptive-mfa-risk-assessment"
RISK_COND = "adaptive-mfa-condition-risk-medium"
RISK_COND_HIGH = "adaptive-mfa-condition-risk-high"
WEBAUTHN = "webauthn-authenticator"
WEBAUTHN_REGISTER = "webauthn-register"
EVENT_LISTENER = "adaptive-mfa-risk"
REG_RISK = "adaptive-mfa-registration-risk"           # form step: scores "Create account"
REG_APPROVAL = "adaptive-mfa-registration-approval"   # required action: holds unapproved accounts
REG_FLOW = "adaptive-registration"


class Admin:
    def __init__(self, url, user, password, public_url=None):
        self.url = url.rstrip("/")
        # Keycloak's official address is https://sso.unilab.test (behind the Caddy proxy). The
        # script talks to it directly on localhost:8080, so it says which address it means with
        # the X-Forwarded-* headers Keycloak trusts; tokens and admin calls then agree.
        self.fwd = {}
        if public_url:
            u = urllib.parse.urlparse(public_url)
            self.fwd = {"X-Forwarded-Host": u.hostname, "X-Forwarded-Proto": u.scheme,
                        "X-Forwarded-Port": str(u.port or (443 if u.scheme == "https" else 80))}
        self._login = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli",
                                              "username": user, "password": password}).encode()
        self._get_token()

    def _get_token(self):
        req = urllib.request.Request(f"{self.url}/realms/master/protocol/openid-connect/token", self._login, self.fwd)
        with urllib.request.urlopen(req) as r:
            self.token = json.loads(r.read())["access_token"]

    def call(self, method, path, body=None, _retry=True):
        req = urllib.request.Request(f"{self.url}/admin{path}", method=method,
                                     data=None if body is None else json.dumps(body).encode(),
                                     headers={"Authorization": f"Bearer {self.token}",
                                              "Content-Type": "application/json", **self.fwd})
        try:
            with urllib.request.urlopen(req) as r:
                raw = r.read()
                return json.loads(raw) if raw else None
        except urllib.error.HTTPError as e:
            if e.code == 409:   # already exists
                return None
            if e.code == 401 and _retry:   # admin tokens live 60 s; get a new one and try once more
                self._get_token()
                return self.call(method, path, body, _retry=False)
            raise RuntimeError(f"{method} {path} -> {e.code}: {e.read().decode()}") from e


def set_requirement(adm, realm, top_flow, display_name, requirement):
    for ex in adm.call("GET", f"/realms/{realm}/authentication/flows/{top_flow}/executions"):
        if ex.get("displayName") == display_name or ex.get("providerId") == display_name:
            ex["requirement"] = requirement
            adm.call("PUT", f"/realms/{realm}/authentication/flows/{top_flow}/executions", ex)
            return
    raise RuntimeError(f"execution {display_name!r} not found in {top_flow}")


DISPLAY = {"static": ("Static MFA", "System B"), "adaptive": ("RiskGate", "System A")}


def create_realm(adm, realm, adaptive, n_users, user_password, client_secret, app_url, passkeys=True,
                 registration=True, study_mode=False, approval=False):
    name = DISPLAY[realm][1 if study_mode else 0]
    rep = {"realm": realm, "enabled": True, "eventsEnabled": True,
           "displayName": name, "displayNameHtml": f"<b>{name}</b>",
           "loginTheme": "adaptive-lab",   # keycloak.v2 + prompt() fallback for passkey registration
           "eventsListeners": ["jboss-logging"] + ([EVENT_LISTENER] if adaptive else []),
           "enabledEventTypes": ["LOGIN", "LOGIN_ERROR"],
           "otpPolicyType": "totp", "otpPolicyAlgorithm": "HmacSHA1", "otpPolicyDigits": 6,
           "otpPolicyPeriod": 30, "bruteForceProtected": True,
           # Self-registration ("Create account"); new users set up their factors at first sign-in.
           "registrationAllowed": registration, "registrationEmailAsUsername": False,
           "verifyEmail": False, "passwordPolicy": "length(8) and notUsername"}
    if adaptive:
        # Strong factor for HIGH risk, read by the plug-in: "otp" (default) or "passkey".
        rep["attributes"] = {"adaptiveMfaStrongFactor": "passkey" if passkeys else "otp"}
        rep.update({"webAuthnPolicyRpEntityName": "University Portal (test)",
                    "webAuthnPolicyUserVerificationRequirement": "required"})
    adm.call("POST", "/realms", rep)
    adm.call("PUT", f"/realms/{realm}", rep)

    client = {
        "clientId": "demo-app", "protocol": "openid-connect", "enabled": True,
        "publicClient": False, "secret": client_secret, "standardFlowEnabled": True,
        "redirectUris": [f"{app_url}/callback/{realm}"], "webOrigins": [app_url],
        # Where Keycloak may send the browser after sign-out (the demo app's home page).
        "attributes": {"post.logout.redirect.uris": f"{app_url}/"}}
    adm.call("POST", f"/realms/{realm}/clients", client)
    existing = adm.call("GET", f"/realms/{realm}/clients?clientId=demo-app")
    if existing:   # re-running the script updates a client created by an older version
        adm.call("PUT", f"/realms/{realm}/clients/{existing[0]['id']}", {**existing[0], **client,
                 "attributes": {**existing[0].get("attributes", {}), **client["attributes"]}})

    for i in range(1, n_users + 1):
        adm.call("POST", f"/realms/{realm}/users", {
            "username": f"p{i:02d}", "enabled": True, "emailVerified": True,
            "firstName": "Participant", "lastName": f"{i:02d}", "email": f"p{i:02d}@lab.test",
            "credentials": [{"type": "password", "value": user_password, "temporary": False}],
            "requiredActions": ["CONFIGURE_TOTP"] + ([WEBAUTHN_REGISTER] if adaptive and passkeys else [])})

    # Self-registered users get no per-user required actions, so make the factor set-up a
    # realm default: TOTP in both realms, plus a passkey in the adaptive realm.
    defaults = {"CONFIGURE_TOTP": True, WEBAUTHN_REGISTER: bool(adaptive and passkeys)}
    for alias, on in defaults.items():
        ra = adm.call("GET", f"/realms/{realm}/authentication/required-actions/{alias}")
        if ra and bool(ra.get("defaultAction")) != on:
            adm.call("PUT", f"/realms/{realm}/authentication/required-actions/{alias}",
                     {**ra, "enabled": ra.get("enabled") or on, "defaultAction": on})

    if not adaptive:
        return
    setup_registration_approval(adm, realm, registration and approval)
    flows = f"/realms/{realm}/authentication/flows"
    if not any(f["alias"] == "adaptive-browser" for f in adm.call("GET", flows)):
        build_adaptive_flow(adm, realm, flows)
    # Added in the 0-100 points version; older realms get it on a re-run. Checking first
    # avoids duplicate executions (Keycloak does not reject duplicates).
    if not any(e.get("displayName") == "risk-strong-mfa"
               for e in adm.call("GET", f"{flows}/adaptive-browser/executions")):
        adm.call("POST", f"{flows}/adaptive-forms/executions/flow",
                 {"alias": "risk-strong-mfa", "type": "basic-flow", "provider": "registration-page-form"})
        factor = WEBAUTHN if passkeys else "auth-otp-form"
        adm.call("POST", f"{flows}/risk-strong-mfa/executions/execution", {"provider": RISK_COND_HIGH})
        adm.call("POST", f"{flows}/risk-strong-mfa/executions/execution", {"provider": factor})
        set_requirement(adm, realm, "adaptive-browser", "risk-strong-mfa", "CONDITIONAL")
        # Inside the sub-flow, so the OTP form of the MEDIUM sub-flow is not matched by mistake.
        for name, req in [(RISK_COND_HIGH, "REQUIRED"), (factor, "REQUIRED")]:
            set_requirement(adm, realm, "risk-strong-mfa", name, req)
    adm.call("PUT", f"/realms/{realm}", {"realm": realm, "browserFlow": "adaptive-browser"})


def build_adaptive_flow(adm, realm, flows):
    adm.call("POST", flows, {"alias": "adaptive-browser", "providerId": "basic-flow",
                             "topLevel": True, "builtIn": False,
                             "description": "Browser flow with adaptive risk-based MFA"})
    adm.call("POST", f"{flows}/adaptive-browser/executions/execution", {"provider": "auth-cookie"})
    adm.call("POST", f"{flows}/adaptive-browser/executions/flow",
             {"alias": "adaptive-forms", "type": "basic-flow", "provider": "registration-page-form"})
    adm.call("POST", f"{flows}/adaptive-forms/executions/execution", {"provider": "auth-username-password-form"})
    adm.call("POST", f"{flows}/adaptive-forms/executions/execution", {"provider": RISK_AUTH})
    adm.call("POST", f"{flows}/adaptive-forms/executions/flow",
             {"alias": "risk-step-up", "type": "basic-flow", "provider": "registration-page-form"})
    adm.call("POST", f"{flows}/risk-step-up/executions/execution", {"provider": RISK_COND})
    adm.call("POST", f"{flows}/risk-step-up/executions/execution", {"provider": "auth-otp-form"})

    for name, req in [("auth-cookie", "ALTERNATIVE"), ("adaptive-forms", "ALTERNATIVE"),
                      ("auth-username-password-form", "REQUIRED"), (RISK_AUTH, "REQUIRED"),
                      ("risk-step-up", "CONDITIONAL"), (RISK_COND, "REQUIRED"), ("auth-otp-form", "REQUIRED")]:
        set_requirement(adm, realm, "adaptive-browser", name, req)


def setup_registration_approval(adm, realm, on):
    """Risk-based approval of self-registered accounts (adaptive realm). On: the realm uses a copy of
    the registration flow with the 'Registration Risk' step, and the 'wait for approval' required
    action holds accounts the risk engine did not approve. Off: the built-in registration flow."""
    base = f"/realms/{realm}/authentication"
    if not on:
        adm.call("PUT", f"/realms/{realm}", {"realm": realm, "registrationFlow": "registration"})
        return
    if not any(r["alias"] == REG_APPROVAL for r in adm.call("GET", f"{base}/required-actions")):
        adm.call("POST", f"{base}/register-required-action",
                 {"providerId": REG_APPROVAL, "name": "Adaptive MFA - Wait for registration approval"})
    ra = adm.call("GET", f"{base}/required-actions/{REG_APPROVAL}")
    adm.call("PUT", f"{base}/required-actions/{REG_APPROVAL}", {**ra, "enabled": True, "defaultAction": False})
    # First in line, so a held account does not set up its factors before it is approved.
    aliases = [r["alias"] for r in adm.call("GET", f"{base}/required-actions")]
    for _ in range(aliases.index(REG_APPROVAL)):
        adm.call("POST", f"{base}/required-actions/{REG_APPROVAL}/raise-priority")
    if not any(f["alias"] == REG_FLOW for f in adm.call("GET", f"{base}/flows")):
        adm.call("POST", f"{base}/flows/registration/copy", {"newName": REG_FLOW})
    execs = adm.call("GET", f"{base}/flows/{REG_FLOW}/executions")
    if not any(e.get("providerId") == REG_RISK for e in execs):
        form = next(e for e in execs if e.get("authenticationFlow") and e.get("level") == 0)
        adm.call("POST", f"{base}/flows/{urllib.parse.quote(form['displayName'])}/executions/execution",
                 {"provider": REG_RISK})
        set_requirement(adm, realm, REG_FLOW, REG_RISK, "REQUIRED")
    adm.call("PUT", f"/realms/{realm}", {"realm": realm, "registrationFlow": REG_FLOW})


def build_admin_flow(adm, realm):
    """Sign-in flow for the dashboard: password -> risk assessment (blocks clear attacks,
    logs the risk) -> one-time code ALWAYS, whatever the score. No cookie step, so an
    existing portal session never skips the code."""
    flows = f"/realms/{realm}/authentication/flows"
    if not any(f["alias"] == "admin-browser" for f in adm.call("GET", flows)):
        adm.call("POST", flows, {"alias": "admin-browser", "providerId": "basic-flow", "topLevel": True,
                                 "builtIn": False, "description": "Dashboard administrators: risk check + OTP always"})
        adm.call("POST", f"{flows}/admin-browser/executions/flow",
                 {"alias": "admin-forms", "type": "basic-flow", "provider": "registration-page-form"})
        for provider in ("auth-username-password-form", RISK_AUTH, "auth-otp-form"):
            adm.call("POST", f"{flows}/admin-forms/executions/execution", {"provider": provider})
        set_requirement(adm, realm, "admin-browser", "admin-forms", "REQUIRED")
        for provider in ("auth-username-password-form", RISK_AUTH, "auth-otp-form"):
            set_requirement(adm, realm, "admin-forms", provider, "REQUIRED")
    return next(f["id"] for f in adm.call("GET", flows) if f["alias"] == "admin-browser")


def setup_dashboard_admin(adm, dashboard_url, secret, admin_user, admin_password, passkeys=False):
    """Risk dashboard sign-in through the adaptive realm: OIDC client, admin role, first admin."""
    realm = "adaptive"
    client = {"clientId": "risk-dashboard", "name": "RiskGate Dashboard", "protocol": "openid-connect",
              "enabled": True, "publicClient": False, "secret": secret, "standardFlowEnabled": True,
              "directAccessGrantsEnabled": False, "implicitFlowEnabled": False,
              "redirectUris": [f"{dashboard_url}/auth/callback"], "webOrigins": [dashboard_url],
              "attributes": {"post.logout.redirect.uris": f"{dashboard_url}/login",
                             "pkce.code.challenge.method": "S256",
                             "client.session.idle.timeout": "1800", "client.session.max.lifespan": "3600"},
              "authenticationFlowBindingOverrides": {"browser": build_admin_flow(adm, realm)}}
    adm.call("POST", f"/realms/{realm}/clients", client)
    existing = adm.call("GET", f"/realms/{realm}/clients?clientId=risk-dashboard")[0]
    adm.call("PUT", f"/realms/{realm}/clients/{existing['id']}",
             {**existing, **client, "attributes": {**existing.get("attributes", {}), **client["attributes"]}})
    adm.call("POST", f"/realms/{realm}/roles", {"name": DASHBOARD_ROLE,
                                                 "description": "May sign in to the risk monitoring dashboard"})
    if not admin_user:
        return
    # Temporary password: the administrator must choose a new one at first sign-in, and also
    # sets up a one-time code and a passkey (adaptive realm defaults).
    adm.call("POST", f"/realms/{realm}/users", {
        "username": admin_user, "enabled": True, "emailVerified": True, "firstName": "Security",
        "lastName": "Administrator", "email": f"{admin_user}@lab.test",
        "credentials": [{"type": "password", "value": admin_password, "temporary": True}],
        "requiredActions": ["UPDATE_PASSWORD", "CONFIGURE_TOTP"] + ([WEBAUTHN_REGISTER] if passkeys else [])})
    uid = adm.call("GET", f"/realms/{realm}/users?username={urllib.parse.quote(admin_user)}&exact=true")[0]["id"]
    role = adm.call("GET", f"/realms/{realm}/roles/{DASHBOARD_ROLE}")
    adm.call("POST", f"/realms/{realm}/users/{uid}/role-mappings/realm", [role])


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--url", default="http://127.0.0.1:8080", help="where this script reaches Keycloak")
    p.add_argument("--keycloak-public-url", default="https://sso.unilab.test",
                   help="Keycloak's official browser address (KC_HOSTNAME in docker-compose.yml)")
    p.add_argument("--admin", default="admin")
    p.add_argument("--admin-password", default=ENV.get("KC_ADMIN_PASSWORD", "admin"))
    p.add_argument("--users", type=int, default=45)
    p.add_argument("--user-password", default=ENV.get("LAB_USER_PASSWORD", "Lab-Test-Pass-2026"))
    p.add_argument("--client-secret", default=ENV.get("DEMO_CLIENT_SECRET", "demo-app-secret"))
    p.add_argument("--dashboard-url", default="https://dashboard.unilab.test")
    p.add_argument("--app-url", default="https://portal.unilab.test")
    p.add_argument("--strong-mfa", choices=["otp", "passkey"], default="otp",
                   help="second factor for HIGH-risk sign-ins in the adaptive realm (default: otp); "
                        "'passkey' also makes users register a passkey at first sign-in")
    p.add_argument("--no-registration", action="store_true", help="turn off self-registration (Create account)")
    p.add_argument("--study-mode", action="store_true",
                   help="show neutral names (System A / System B) on the Keycloak pages for blind study sessions")
    p.add_argument("--registration-approval", choices=["risk", "off"], default=None,
                   help="adaptive realm: 'risk' = low-risk sign-ups are approved at once, risky ones wait for an "
                        "administrator on the dashboard, clear attacks are refused; 'off' = every sign-up works at "
                        "once. Default: risk, but off in --study-mode so participants never wait")
    a = p.parse_args()
    approval = (a.registration_approval or ("off" if a.study_mode else "risk")) == "risk"
    adm = Admin(a.url, a.admin, a.admin_password, a.keycloak_public_url)
    for realm, adaptive in (("static", False), ("adaptive", True)):
        create_realm(adm, realm, adaptive, a.users, a.user_password, a.client_secret, a.app_url,
                     passkeys=a.strong_mfa == "passkey", registration=not a.no_registration,
                     study_mode=a.study_mode, approval=approval)
        reg = "" if a.no_registration else ", self-registration on" + (
            " (risk-based approval)" if adaptive and approval else "")
        print(f"realm '{realm}' ready: {DISPLAY[realm][1 if a.study_mode else 0]}{reg}")
    if ENV.get("DASHBOARD_OIDC_SECRET"):
        setup_dashboard_admin(adm, a.dashboard_url, ENV["DASHBOARD_OIDC_SECRET"],
                              ENV.get("DASHBOARD_ADMIN_USER"), ENV.get("DASHBOARD_ADMIN_PASSWORD"),
                              passkeys=a.strong_mfa == "passkey")
        print(f"high-risk second factor: {a.strong_mfa}")
        print(f"risk dashboard: sign-in via adaptive realm (risk check + OTP always), role '{DASHBOARD_ROLE}', "
              f"administrator '{ENV.get('DASHBOARD_ADMIN_USER')}' (initial password in .env)")
    else:
        print("risk dashboard: DASHBOARD_OIDC_SECRET not set (run make_env.py) - dashboard client skipped")
    for realm in ("static", "adaptive"):
        n = setup_directory(adm, realm, a.user_password, a.users,
                            ENV.get("DASHBOARD_ADMIN_USER") if realm == "adaptive" else None)
    print(f"directory: {len(GROUPS)} groups, roles and {n} staff/student accounts in both realms "
          f"(Users -> Groups in the admin console)")


if __name__ == "__main__":
    main()
