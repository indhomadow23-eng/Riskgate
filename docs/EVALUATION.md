# Evaluation

## Security evaluation (thesis Section 4.3) – done

The same 20,235 simulated sign-ins (3,000 legitimate, 3,000 attacks in five scenarios,
600 context-mimicking attacks, three runs) are replayed against **static MFA**, the
**final adaptive model** and a **lenient-device variant**.

```
.\evaluate.ps1          # re-run everything (about 2 minutes) + tests
.\evaluate.ps1 -Check   # only confirm it reproduces results\ exactly
```

| Output | Contents | Thesis |
|---|---|---|
| `results/attempts.csv` | every sign-in, every condition, scores and decisions | raw data |
| `results/security_report.md` | Tables A–G: attack success, detection, friction, McNemar, MFA fatigue, runs, threshold sweep (four conditions) | Section 4.3, Tables 4.3–4.9, 4.12 |
| `results/signal_report.md` | how well each risk factor separates attacks from users | Tables C.1, C.4 |
| `results/figures/*.png` | the four result charts | Figures 4.7–4.10 |
| `results_previous_model/` | the earlier 0–1 design | Tables 4.8, C.2 |

**Headline results** (final model vs static MFA):

| | Static MFA | Adaptive |
|---|---|---|
| Legitimate sign-ins asked for a second factor | 100% | **8.8%** |
| Core attacks that got in | 0.5% | 0.2% (difference not significant) |
| MFA-fatigue episodes where the victim was tricked | 20.0% | **3.3%** |
| Context-mimicking attackers who got in | 0.0% | **98.2%** (the trade-off) |

**Middle ground** (same model, but any new device needs a code): 15.9% challenged, 0.0% core attacks
(significantly fewer than static MFA, p = 0.001), 0.0% context mimicking, 1.7% MFA fatigue. Recommended
configuration where nearby attackers are a realistic threat; turn it on with `"step_up_new_device": true`
in `risk_engine/config.json`.

Code: `simulation/` (synthetic users and traffic), `analysis/security_analysis.py`,
`analysis/signal_analysis.py`. The run is deterministic (seeds 1, 2, 3).

## Extra checks (thesis Sections 4.3.9–4.3.12) – done

| Check | Command | Output | Result |
|---|---|---|---|
| **Robustness: 10 runs** | `python -m simulation.run_experiment --seeds 1 2 3 4 5 6 7 8 9 10 --out results/robustness` then `python analysis/security_analysis.py --in results/robustness/attempts.csv --out results/robustness` | `results/robustness/` | same picture in every run; adaptive vs static on core attacks now **significant** (7 vs 55, p = 2.4e-10) |
| **Live attack test** | lab running, then `python -m simulation.live_attack` | `results/live_attack_report.md`, `results/live_attack.csv` | real sign-ins through Keycloak: every attack refused, controls allowed, context mimicking gets in (the known gap) |
| **VPN refinement** | `python -m simulation.refinements` | `results/refinement_report.md` | removes the one wrongly blocked user (1 → 0), no attack outcome changes; option `"travel_soft_after_vpn": true` |
| **Uganda live test** | lab running, then `python -m simulation.uganda_live` | `results/uganda_live_report.md`, `results/uganda_live.csv` | accounts based in Kampala, Mbarara, Mbale; 13 of 13 legitimate sign-ins allowed, 18 of 18 attacks refused (Lagos, Mumbai, Tel Aviv, Amsterdam, Bucharest, Tor, attackers in Uganda); sign-ups approved, held or refused as designed |

The live tests create their own throw-away accounts in the `adaptive` realm (random password, never shown),
set up their authenticator, build a normal history from a home network and then attack them from
simulated networks (`X-Forwarded-For`). The established accounts are deleted afterwards; their sign-ins stay
visible on the dashboard. The Uganda test also creates five accounts through the self-registration page and
keeps them, so that the dashboard's Registrations page shows approved, pending and refused sign-ups.

## Usability

Usability was measured objectively from the same traffic (thesis Section 4.4): second-factor prompts for
legitimate users, wrongful blocks, prompts during MFA-fatigue attacks and estimated authentication time. All
of these come from `results/security_report.md`.

A within-subjects user study of perceived usability (SUS, login time, perceived security) was prepared but
not carried out; it is proposed as future work. Its instruments are in `usability/`, and the analysis script
is ready:

1. Prepare: `.\lab.ps1 reset -Yes`, then `.\lab.ps1 study`.
2. Run the sessions with `usability/instruments.md`.
3. Copy `usability/responses_template.csv` → `usability/responses.csv` and
   `usability/tasks_template.csv` → `usability/tasks.csv`, and enter the data
   (both files are excluded from Git because they hold participant data).
4. `python -m analysis.usability_analysis` → `results/usability_report.md` (SUS,
   Cronbach's α, paired tests, order effects) and `results/figures/fig_sus_paired.png`.

To test the pipeline without real data (fake numbers; `demo_data/` is excluded from Git, never report these numbers):

```
python -m analysis.make_demo_usability_data --out demo_data
python -m analysis.usability_analysis --responses demo_data/DEMO_responses.csv --tasks demo_data/DEMO_tasks.csv --out demo_data
```

## Known limitations

- Simulated users and attacks; synthetic GeoIP and reputation table (`risk_engine/geo_table.csv`).
- Push prompts are modelled in the simulation but not built in Keycloak; the lab uses one-time codes.
- The demo portal uses OpenID Connect; SAML works the same way at the identity provider.
