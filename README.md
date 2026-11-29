# RiskGate: Adaptive Risk-Based MFA for Single Sign-On

Research prototype for the master's thesis *Design and Evaluation of an Adaptive Risk-Based MFA
Framework for Single Sign-On: Security and Usability Compared with Static MFA*
(MSc Cybersecurity and Forensics, 2026).

Instead of asking for a second factor at every sign-in (static MFA), **RiskGate** scores each sign-in
from 0 to 100 from five risk factors and asks for more only when the sign-in looks risky. It runs as a
plug-in for the open-source [Keycloak](https://www.keycloak.org/) identity provider, so every
application behind single sign-on (OpenID Connect or SAML 2.0) is protected.

| Score | Risk | What happens |
|---|---|---|
| 0–29 | LOW | password only |
| 30–59 | MEDIUM | password + one-time code |
| 60–84 | HIGH | strong MFA: a one-time code from an authenticator set up beforehand (never a push prompt) |
| 85–100 | CRITICAL | **blocked**; a HIGH sign-in from a malicious or Tor network, or with impossible travel, is also blocked |

Risk factors (points): new device 25 · unusual location, incl. impossible travel 25 · failed attempts 25 ·
unfamiliar network 15 · unusual time 10. Details: [docs/RISK_MODEL.md](docs/RISK_MODEL.md).

## Results in brief

Identical traffic (3,000 legitimate sign-ins and 3,000 attacks in five scenarios, three runs) replayed
against static MFA and RiskGate:

| | Static MFA | RiskGate |
|---|---|---|
| Legitimate sign-ins asked for a second factor | 100% | **8.8%** |
| Core attacks that got in | 0.5% | **0.2%** (significant over ten runs: 0.1% vs 0.7%, p < 0.001) |
| MFA-fatigue episodes where the victim was tricked | 20.0% | **3.3%** |
| Context-mimicking attackers (victim's network, city and hours) who got in | 0.0% | 98.2% (the known trade-off) |

Two live tests through the real Keycloak deployment refused every attack outside the context-mimicking
scenario; the second used accounts based in Kampala, Mbarara and Mbale (Uganda) and attackers in
Nigeria, India, Israel, the Netherlands and Romania. A "Was this you?" e-mail after every sign-in from
a new device lets the account owner block an attacker's device with one click.
Full numbers: [results/security_report.md](results/security_report.md),
[results/live_attack_report.md](results/live_attack_report.md),
[results/uganda_live_report.md](results/uganda_live_report.md).

## Architecture

```
 User ──▶ University Portal ──▶ Keycloak (SSO) ──▶ Risk engine ──▶ Dashboard
          demo OIDC app        + RiskGate plug-in  scores 0–100     monitor, investigate, block
          static / adaptive    (Java)              (Python)         approve new accounts
```

| Part | Folder | Language |
|---|---|---|
| Risk engine, HTTP service, dashboard, new-device alerts, risk-based approval of new accounts | [`risk_engine/`](risk_engine) | Python (standard library only) |
| Keycloak plug-in: risk step, risk-level conditions, registration check, event listener | [`keycloak/risk-authenticator/`](keycloak/risk-authenticator) | Java 17, Keycloak 26 |
| Laboratory: Docker Compose with Keycloak, risk engine, portal, HTTPS proxy, test mailbox | [`keycloak/`](keycloak) | Docker, Python |
| Simulation of users and attacks, live tests through Keycloak | [`simulation/`](simulation) | Python |
| Statistical analysis and figures | [`analysis/`](analysis) | Python (pandas, SciPy, Matplotlib) |
| Results: raw attempt logs, reports, figures | [`results/`](results), [`results_previous_model/`](results_previous_model) | CSV, Markdown, PNG |
| Unit and service tests | [`tests/`](tests) | Python `unittest` |
| Instruments prepared for a future user study | [`usability/`](usability) | Markdown, CSV |
| Thesis diagrams | [`thesis/make_figures.py`](thesis/make_figures.py), [`thesis/figures/`](thesis/figures) | Python |

## Getting started

Requirements: Windows 10/11 with PowerShell, [Docker Desktop](https://www.docker.com/products/docker-desktop/)
(for the lab) and Python 3.10 or newer. On other systems, the Python commands below work as they are;
the lab can be started with `docker compose` in `keycloak/` (see [docs/LAB_GUIDE.md](docs/LAB_GUIDE.md)).

```powershell
git clone <this repository>
cd adaptive-mfa
python -m pip install -r requirements.txt
```

### Reproduce the security evaluation (no Docker needed)

```powershell
.\evaluate.ps1          # simulation (about 2 minutes), reports, figures and unit tests
.\evaluate.ps1 -Check   # confirm that results\attempts.csv is reproduced byte for byte
```

or, on any system:

```bash
python -m simulation.run_experiment --seeds 1 2 3
python -m analysis.security_analysis
python -m analysis.signal_analysis
python -m unittest discover -s tests -t .
```

### Run the laboratory

```powershell
.\lab.ps1 hosts          # first time only, as administrator: named addresses such as portal.unilab.test
.\lab.ps1 trust          # first time only: trust the lab's local HTTPS certificate
.\lab.ps1 start          # create secrets, build and start everything, set up the realms
.\lab.ps1 open           # portal, Keycloak, dashboard and test mailbox in the browser
```

Other commands: `status`, `stop`, `study` (neutral labels for a user study), `normal`, `reset -Yes`.
Secrets are generated into `keycloak/.env` on first start; this file is excluded from Git.

With the lab running, the live tests sign in through the real Keycloak pages:

```powershell
python -m simulation.live_attack    # accounts based in Nairobi (thesis Section 4.3.10)
python -m simulation.uganda_live    # accounts in Kampala, Mbarara, Mbale; attackers abroad (Section 4.3.12)
```

## Documentation

| Guide | Read it to… |
|---|---|
| [docs/RISK_MODEL.md](docs/RISK_MODEL.md) | understand or change the scoring model |
| [docs/EVALUATION.md](docs/EVALUATION.md) | reproduce every result of the thesis |
| [docs/LAB_GUIDE.md](docs/LAB_GUIDE.md) | run the lab, add users, troubleshoot |
| [docs/KEYCLOAK_GUIDE.md](docs/KEYCLOAK_GUIDE.md) | Keycloak basics: realms, users, groups, roles |
| [docs/DASHBOARD.md](docs/DASHBOARD.md) | use the security dashboard and see how it is protected |
| [docs/overview.html](docs/overview.html) | a one-page visual tour (open in a browser) |

## Limitations

- Users, attacks and the GeoIP / reputation table are synthetic; all addresses come from ranges reserved for
  testing (`risk_engine/geo_table.csv`, `risk_engine/geo_local.csv`). Production use needs a real GeoIP
  database and threat-intelligence feed.
- Push notifications are modelled in the simulation but not built in Keycloak; the lab uses one-time codes.
- Usability was measured objectively (prompts, wrongful blocks, estimated time). A user study of perceived
  usability was prepared (`usability/`) but not carried out.
- The lab runs Keycloak in development mode with an in-memory database: rebuilding the Keycloak container
  deletes its realms and users. It is a research prototype, not hardened for production.

## Licence

[MIT](LICENSE). If you use this work, please cite the thesis.
