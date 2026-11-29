# RiskGate Dashboard (security dashboard)

https://dashboard.unilab.test – a SIEM-style view of every adaptive sign-in.
Code: `risk_engine/server.py`, `risk_engine/dashboard.html`.

## Signing in

1. Click **Sign in with RiskGate**.
2. Username `secadmin`, password from `keycloak\.env` (`DASHBOARD_ADMIN_PASSWORD`).
3. First time only: choose a new password and scan the QR code with an authenticator app.
4. Every time: password + the 6-digit code.

**Forgot the password, or the long `.env` password will not paste?** Choose a new one yourself
(typed, never shown; also clears failed attempts):
`powershell -ExecutionPolicy Bypass -File .\lab.ps1 admin-reset` - add `-NewOtp` for a new QR code.

## What is on it

**Top bar** (dark): RiskGate logo and name, a **status light** (green "Risk engine online · updated …", red if the connection drops), date and time, the notification **bell**, light / dark switch, your initials and name, and **Sign out** in the top-right corner.
**Second bar:** the tabs below, the time range (last hour to 30 days) and the **Live** switch (refresh every 5 seconds).

| Tab | Shows |
|---|---|
| **Overview** | counts per decision, sign-ins over time, score distribution, which factors add the most risk, alerts, riskiest users / IPs / devices, and a **New accounts** panel (latest sign-ups with network, score and status; click one to investigate) |
| **Logs** | every assessment with score, level, decision, outcome and reasons; search and filter; click for the factor breakdown. Sign-ins stopped at the password step (*Wrong password*, *Unknown user*) are listed too, marked *not scored*, because they never reach the risk assessment; they still count as failures in the next assessment |
| **Investigate** | one user, IP or device: score over time, related users / IPs / devices / places, full history. For a self-registered user, a banner shows when and from where the account was registered and how it was decided |
| **Bell (top right)** | notifications: a red pop-up and a count whenever a **malicious or Tor IP**, a **blocklisted device / IP / user** or another clear attack is blocked, when a user answers *No, it wasn't me* to a new-device alert, when one IP address has **many failed sign-ins** (5 in 15 minutes, or 3 different usernames), and when a **new account waits for approval** or is refused. Repeats within 10 minutes are merged ("3 times"). Click one to investigate it. *Desktop alerts* also shows them as Windows notifications |
| **Registrations** | new self-registered accounts (Adaptive system); shows all of them, filter to *Waiting for approval*, *Approved* or *Refused*. Low-risk sign-ups are approved automatically. Risky ones (hosting / VPN network, many sign-ups from one IP or browser) **wait here**: the yellow count on the tab shows how many. Check the IP, location and reasons, then **Approve** (the account can sign in at once) or **Refuse** (the account is blocklisted; tick the boxes to also block its IP or browser). Clear attacks (malicious / Tor IP) are refused automatically and can still be approved here if they were a mistake. Every decision goes in the activity log |
| **Blocklist** | block or unblock a device, IP or user – their next sign-in is refused; **activity log** of who signed in to the dashboard and who blocked / unblocked what, when and why |
| **Policy** | the scoring rules, read-only, with worked examples |

Only the **Adaptive** system appears here; Static MFA never asks the risk engine. The first session right after
*Create account* appears in the user's authentication log but has no risk score (Keycloak signs a new user in
directly); later sign-ins are scored.

## How it is protected

| Protection | Meaning |
|---|---|
| Adaptive MFA sign-in | every administrator sign-in is risk-scored and blocked on clear signs of attack |
| One-time code always | administrators need the code even when the risk is low; a portal session never skips it |
| Administrator role | only accounts with the Keycloak role `risk-admin` get in |
| This PC only | the dashboard answers on `127.0.0.1`, not from the network |
| Short sessions | at most 1 hour (30 minutes idle) |
| No embedding | other websites cannot frame it (stops trick clicks on *Block*) |
| Brute-force lock | Keycloak locks accounts after repeated wrong passwords |
| No default passwords | all secrets are random, in `keycloak\.env` |
| Audit trail | every dashboard sign-in, block and unblock is recorded with the administrator's name (kept permanently) |
| Data retention | login history older than 90 days is deleted automatically (`RETENTION_DAYS` in `keycloak\.env`; 0 = keep all) |

**More administrators:** Keycloak admin console → realm `adaptive` → *Users* → user →
*Role mapping* → assign `risk-admin`. Remove the role to revoke access.

The `.env` values `DASHBOARD_USER` / `DASHBOARD_PASSWORD` are a service account for the
data connection (portal risk card, scripts) and cannot open the dashboard in a browser.

Administrators' own sign-ins appear in the logs; leave out `risk-admin` users when
analysing study data.
