"""Before/after evaluation of the VPN refinement (travel_soft_after_vpn).

Problem seen in the main experiment: a legitimate user whose previous sign-in went through a
VPN exit abroad came back home, cleared cookies and was BLOCKED for "impossible travel" -
the earlier location was only the VPN exit, not where the user really was.

Refinement: when the previous successful sign-in came from a hosting / VPN network, impossible
travel is still scored but is no longer a clear sign of attack, so the login gets strong MFA
(a one-time code) instead of a block. This script runs the same traffic with and without it,
for the final model and for the middle ground, so the main thesis numbers stay unchanged.

Usage:  python -m simulation.refinements --seeds 1 2 3 4 5 6 7 8 9 10 --out results
"""
from __future__ import annotations

import argparse
import math
from pathlib import Path

from risk_engine import GeoResolver, load_config
from risk_engine.engine import AdaptivePolicy
from simulation.run_experiment import GEO_CSV, ROOT, run_condition
from simulation.traffic import generate
from simulation.world import write_geo_table

CORE = {"credential_stuffing", "password_spraying", "stolen_credentials", "impossible_travel", "mfa_fatigue"}
PAIRS = [("adaptive", {}, "Final model"),
         ("adaptive_newdevice", {"step_up_new_device": True}, "Middle ground (new device needs code)")]


def wilson(k, n, z=1.959964):
    if n == 0:
        return float("nan"), float("nan")
    p, d = k / n, 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def ci(k, n):
    lo, hi = wilson(k, n)
    return f"{100 * k / n:.2f}% [{100 * lo:.2f}, {100 * hi:.2f}]" if n else "n/a"


def mcnemar_p(b, c):
    """Exact two-sided McNemar p-value from the discordant counts b and c."""
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    return min(1.0, 2 * sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n)


def metrics(rows):
    m = {"legit": 0, "legit_challenged": 0, "legit_denied": 0, "core": 0, "core_granted": 0,
         "mimic": 0, "mimic_granted": 0, "denied_ids": set(), "granted_ids": set()}
    episodes = {}
    for r in rows:
        key = (r["run"], r["attempt_id"])
        if r["label"] == "legit":
            if not r["password_ok"]:
                continue
            m["legit"] += 1
            m["legit_challenged"] += r["action"] != "allow"
            if r["action"] == "deny":
                m["legit_denied"] += 1
                m["denied_ids"].add(key)
        elif r["scenario"] == "mfa_fatigue":
            ep = (r["run"], r["episode"])
            episodes[ep] = episodes.get(ep, False) or r["outcome"] == "granted"
        elif r["scenario"] in CORE:
            m["core"] += 1
            if r["outcome"] == "granted":
                m["core_granted"] += 1
                m["granted_ids"].add(key)
        elif r["scenario"] == "context_mimicking":
            m["mimic"] += 1
            m["mimic_granted"] += r["outcome"] == "granted"
    m["core"] += len(episodes)
    m["core_granted"] += sum(episodes.values())
    m["granted_ids"] |= {("ep",) + k for k, v in episodes.items() if v}
    return m


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", type=int, nargs="+", default=list(range(1, 11)))
    ap.add_argument("--approve-p", type=float, default=0.03)
    ap.add_argument("--config", default=str(ROOT / "risk_engine" / "config.json"))
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    write_geo_table(GEO_CSV)
    geo = GeoResolver.from_csv(GEO_CSV)

    res = {}
    for name, over, _ in PAIRS:
        for soft in (False, True):
            cfg = load_config(a.config, **over, travel_soft_after_vpn=soft)
            rows = []
            for run, seed in enumerate(a.seeds, start=1):
                _, base, events = generate(seed)
                rows += run_condition(name, AdaptivePolicy, cfg, geo, base, events, a.approve_p, run)
            res[(name, soft)] = metrics(rows)
            print(f"{name:20s} vpn_refinement={soft!s:5s} done")

    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    L = ["# VPN refinement: before / after", "",
         f"Runs: {len(a.seeds)} (seeds {', '.join(map(str, a.seeds))}). Same traffic in every column. "
         "Brackets are Wilson 95% confidence intervals; p-values are exact McNemar tests on the "
         "paired attempts (before vs after).", "",
         "| Policy | VPN refinement | Legitimate logins | Challenged | Wrongly blocked | Core attacks granted | Context mimicking granted |",
         "|---|---|---|---|---|---|---|"]
    for name, _, label in PAIRS:
        for soft in (False, True):
            m = res[(name, soft)]
            L.append(f"| {label} | {'on' if soft else 'off'} | {m['legit']} | {ci(m['legit_challenged'], m['legit'])} | "
                     f"{m['legit_denied']} ({ci(m['legit_denied'], m['legit'])}) | {ci(m['core_granted'], m['core'])} | "
                     f"{ci(m['mimic_granted'], m['mimic'])} |")
    L += ["", "| Policy | Outcome | Only before | Only after | p-value |", "|---|---|---|---|---|"]
    for name, _, label in PAIRS:
        b, af = res[(name, False)], res[(name, True)]
        for what, key in [("Legitimate login blocked", "denied_ids"), ("Core attack granted", "granted_ids")]:
            only_b, only_a = len(b[key] - af[key]), len(af[key] - b[key])
            L.append(f"| {label} | {what} | {only_b} | {only_a} | {mcnemar_p(only_b, only_a):.3g} |")
    L += ["", "Reading: the refinement turns the block on a user returning from a VPN into a one-time "
          "code request. Attack outcomes are compared pair by pair; a change of zero means no attack "
          "in the simulated traffic gained access because of it. It stays off in the final model "
          "(config: travel_soft_after_vpn) and is offered as a deployment option."]
    (out / "refinement_report.md").write_text("\n".join(L) + "\n", encoding="utf-8")
    print("\n".join(L))


if __name__ == "__main__":
    main()
