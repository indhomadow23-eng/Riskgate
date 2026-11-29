# Risk model

Code: `risk_engine/engine.py` (scoring), `risk_engine/config.py` and `risk_engine/config.json`
(all numbers). Thesis: Sections 3.2.2 and 4.2.2.

## How a sign-in is scored

Each risk factor compares the sign-in with **the user's own past sign-ins**, fires with a
strength from 0 to 1, and adds up to its maximum points. The maximums add up to 100.

| Risk factor | Max points | Scoring |
|---|---|---|
| New device | 25 | known device cookie 0; any unseen device 1 |
| Unusual location | 25 | known city 0; new city 0.4 (10 pts); new country 0.8 (20 pts); impossible travel 1 (25 pts); new user 0.5 |
| Multiple failed attempts | 25 | 3 failures on the account, or 5 accounts failed from the same IP, in 15 minutes = full points |
| Unfamiliar IP address | 15 | network never used by this user = full; otherwise its reputation (hosting 0.6, Tor 0.9, malicious 1) |
| Unusual login time | 10 | outside ±1 hour of the user's usual hours (after 5 sign-ins) |

**R = Σ points × strength**, from 0 to 100.

## What happens at each score

| Score | Level | Decision |
|---|---|---|
| 0–29 | LOW | password only |
| 30–59 | MEDIUM | password + one-time code |
| 60–84 | HIGH | **strong MFA**: a typed one-time code (never a push prompt), only for users who set up their authenticator beforehand |
| 85–100 | CRITICAL | **blocked** |
| 60–84 + sign of attack | CRITICAL | **blocked** – malicious or Tor IP, or impossible travel |
| – | CRITICAL | a device, IP or user on the dashboard blocklist always scores 100 and is blocked |

A single anomaly (at most 25 points) never triggers a second factor. That is why the
model is easy on users (8.8% of legitimate sign-ins challenged) and why a
*context-mimicking* attacker – stolen password, victim's own network and usual hours,
new device – gets in (Section 4.3.6, the security–usability trade-off).

## Examples

| Sign-in | Calculation | Score | Decision |
|---|---|---|---|
| Usual laptop, home, usual hour | – | 0 | password only |
| New laptop, everything else usual | 25 | 25 | password only |
| New phone on mobile data | 25 + 15 | 40 | one-time code |
| VPN abroad on a known laptop | 15 + 20 | 35 | one-time code |
| New phone, new network, new country | 25 + 15 + 20 | 60 | strong MFA |
| Tor, new country, new device | 15 + 20 + 25 | 60 | blocked (Tor) |
| Bot: malicious IP, impossible travel, new device, failures | 15 + 25 + 25 + 25 | 90 | blocked |

The dashboard's **Policy** tab shows the same rules and examples, calculated from the
live settings.

## New accounts (self-registration)

A new account has no history, so the sign-in model can't judge it. When someone uses
*Create account* on the **Adaptive** system, the registration gets its own small score
(code: `risk_engine/registration.py`), also out of 100 points:

| Factor | Points | Full points when |
|---|---|---|
| IP reputation | 50 | malicious network (hosting / VPN = 60 %, unknown = 30 %, home / mobile = 0) |
| Sign-ups from the same IP | 30 | 3 other accounts registered from that IP in the last hour |
| Sign-ups from the same browser | 10 | 2 other accounts registered from that device cookie in 24 hours |
| Failed sign-ins from the IP | 10 | 5 accounts failed from that IP in the last 15 minutes |

| Score | What happens |
|---|---|
| 0–29 | **approved automatically**: the account works at once |
| 30–84 | **waits for approval**: the user sees "waiting for approval"; an administrator approves or refuses it on the dashboard's **Registrations** tab |
| 85–100, a malicious / Tor IP, or a blocklisted IP / device | **refused** straight away, and the account goes on the blocklist |

| Sign-up | Score | Result |
|---|---|---|
| Home or mobile network | 0 | approved |
| Hosting provider / VPN | 30 | waits |
| 4th account from the same IP within an hour | 30 | waits |
| Malicious or Tor network | – | refused |

If the risk engine can't be reached, the account waits (fail safe). Switch: in
`keycloak\setup_realms.py`, `--registration-approval risk|off`. It defaults to `risk`, but is
`off` in study mode (`.\lab.ps1 study`) so participants never have to wait. The Static
system never uses it.

## Changing the model

Edit `risk_engine/config.json`, then run `.\evaluate.ps1` so the thesis results match,
and `.\lab.ps1 start` so the lab uses the new values.

The earlier design (0–1 scale, thresholds 0.20 / 0.65, deny at high risk) is the first
design iteration in the thesis; its results are kept in `results_previous_model/`.
