# Lab guide

The lab is real SSO software running on your PC in Docker. Code: `keycloak/`.
Thesis: Sections 3.2.4 and 4.2.

| What | Address | Who uses it |
|---|---|---|
| University Portal | https://portal.unilab.test | participants: choose *Static MFA* or *RiskGate* (adaptive) |
| Keycloak | https://sso.unilab.test (admin: `/admin`) | the sign-in pages; administrators manage users here |
| Security dashboard | https://dashboard.unilab.test | administrators only (see [DASHBOARD.md](DASHBOARD.md)) |
| Test mail inbox | https://mail.unilab.test (also http://localhost:8025) | every e-mail the lab sends, e.g. new-device alerts; nothing leaves the PC |

## One-time Windows set-up (for the named addresses)

The addresses above go through a small web server (Caddy) that serves them over HTTPS.
Windows has to know that these names mean "this PC" and trust the lab's certificate.
Do this once (and the second step again after `.\lab.ps1 reset`):

1. PowerShell **Run as administrator**, go to the `adaptive-mfa` folder, then: `.\lab.ps1 hosts`
2. Normal PowerShell, after `.\lab.ps1 start`: `.\lab.ps1 trust` and click **Yes** in the Windows prompt.
3. Restart Chrome/Edge. Firefox has its own certificate list: use Chrome or Edge.

If you set up the names before the mail inbox was added, run step 1 once more (it adds `mail.unilab.test`).

`.\lab.ps1 start` and `.\lab.ps1 open` remind you if a step is missing. Everything is reachable
only from this PC.

## Everyday use

```
.\lab.ps1 start      # start (also starts Docker Desktop if needed)
.\lab.ps1 status     # what is running?
.\lab.ps1 open       # open the three pages
.\lab.ps1 stop       # stop; data is kept
```

The containers also restart by themselves whenever Docker Desktop starts. To make
Docker start with Windows: Docker Desktop → *Settings → General → Start Docker
Desktop when you sign in to your computer*.

## New-device alerts ("Was this you?")

When an account that already has a sign-in history signs in successfully from a device it has never used,
the risk engine e-mails the account's address. In the lab every e-mail lands in the **test mail inbox**.
The e-mail shows when, where, which browser and which network, with a link to a page on the portal:

- **Yes, it was me** - nothing else happens.
- **No, it wasn't me** - that device is blocked at once, the block is written to the dashboard's activity
  log (by the user, via *new-device alert*) and the dashboard shows a red notification.

Accounts without an e-mail address get no mail, but the alert still appears on the dashboard.
Turn the feature off with `NEW_DEVICE_ALERTS=0` in `keycloak\.env`, then `.\lab.ps1 start`.

**Quickest demo:** `.\lab.ps1 demo-alert` puts a real alert e-mail in the inbox in a few seconds.

**By hand:** sign in to the portal (Adaptive) as a participant in Chrome, then again in Edge or a private
window -> open https://mail.unilab.test -> click the link -> *No, it wasn't me* -> sign in again in that
window: refused.

## Passwords

`keycloak\.env` is created on the first start with random passwords. Keep it private.

| Account | Username | Password line in `.env` |
|---|---|---|
| Dashboard administrator | `secadmin` | `DASHBOARD_ADMIN_PASSWORD` (must be changed at first sign-in); forgot it? `.\lab.ps1 admin-reset` |
| Keycloak admin console | `admin` | `KC_ADMIN_PASSWORD` |
| Test participants `p01`…`p45`, students and staff (e.g. `amina.wanjiru`) | | not in `.env`: the lab test password `Lab-Test-Pass-2026` (default in `keycloak/setup_realms.py`) |

## Adding users

- **University directory:** groups (Students, Staff, IT Department, Research Study), roles and 14 fictional students and staff - see [KEYCLOAK_GUIDE.md](KEYCLOAK_GUIDE.md).
- **Prepared accounts:** `p01`–`p45` exist in both systems. More: `python keycloak\setup_realms.py --users 60`.
- **Self-registration:** *Create account* on the portal; users choose their own username and password.
  On the Adaptive system, risky sign-ups (VPN / hosting network, many accounts from one IP) wait
  for approval on the dashboard's **Registrations** tab; see [RISK_MODEL.md](RISK_MODEL.md#new-accounts-self-registration).
  This is off in study mode. A held account can also be released in Keycloak: *Users* → user →
  remove the required action *Wait for registration approval*.
- **By hand:** Keycloak admin console → realm `static` or `adaptive` → *Users* → *Add user* → *Credentials*.

Every new user sets up an authenticator app (Google or Microsoft Authenticator) at the
first sign-in.

## User study

```
.\lab.ps1 reset -Yes   # before the study: delete all test data
.\lab.ps1 study        # participants see only "System A" (adaptive) and "System B" (static)
.\lab.ps1 normal       # after the study: real names again
```

Study mode hides the real names, the risk card and the dashboard link, as the thesis
protocol requires (Section 3.3.2). Instruments: `usability/instruments.md`.

## Good to know

- **Automatic sign-out after 10 minutes away.** On the portal, a signed-in user who leaves it
  (another tab, another window or app in front, or the browser closed) for 10 minutes is
  signed out of the portal *and* of Keycloak, so coming back needs a new sign-in. The portal
  then says "You were signed out after 10 minutes away". While the user stays on the page,
  nothing happens. Change the time with `AWAY_TIMEOUT_MIN` in `keycloak\docker-compose.yml`
  (0 = off), then `.\lab.ps1 start`. During study sessions, keep the portal in front between tasks.

- Recreating the Keycloak container (after a rebuild) resets its accounts;
  `.\lab.ps1 start` sets them up again, but participants must set up their
  authenticator again. Dashboard history is kept.
- All browsers on the lab PC look like the same "unknown" network to the risk engine.
  A first sign-in scores 52.5 (one-time code); later ones from the same browser about 5
  (password only).
- High risk can be produced for demos by faking the source address with the
  `X-Forwarded-For` header (the lab trusts it): a hosting IP plus three wrong passwords
  scores 77.5.
- Passkeys can replace the one-time code at high risk:
  `python keycloak\setup_realms.py --strong-mfa passkey`. They are off because passkey
  registration failed in some browsers; the `adaptive-lab` login theme
  (`keycloak/themes/`) contains a fix for the embedded-browser error.

- **Your own location.** Sign-ins from a browser on this PC reach the risk engine from the Docker
  address `172.18.0.1`, never your public IP, so the lab cannot look up where you are. The city for
  that network is set in `risk_engine/geo_local.csv` (Kampala by default). Change the row, then run
  `docker compose up -d --build --no-deps risk-engine` in `keycloak/` (the `--no-deps` keeps Keycloak
  and its realms running).

## Troubleshooting

| Problem | Fix |
|---|---|
| Pages do not open | Docker Desktop is not running → `.\lab.ps1 start` |
| "Docker Desktop is unable to start" | WSL 2 missing: admin PowerShell → `wsl --install --no-distribution`, restart |
| "create keycloak/.env with make_env.py" | run `.\lab.ps1 start` (creates it) |
| A user cannot sign in after a rebuild | normal: accounts were reset; set up the authenticator again |
| Scripts are blocked | `powershell -ExecutionPolicy Bypass -File .\lab.ps1 start` |

## Parts of `keycloak/`

| File | Role |
|---|---|
| `docker-compose.yml` | the three services and their settings |
| `risk-authenticator/` | Java plug-in: risk check, MEDIUM/HIGH conditions, event listener |
| `setup_realms.py` | creates both systems, users, sign-in flows, dashboard admin |
| `make_env.py` | generates the secrets in `.env` |
| `demo-app/app.py` | the University Portal |
| `themes/adaptive-lab/` | Keycloak login theme |
