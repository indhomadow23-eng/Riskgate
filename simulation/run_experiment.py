"""Security evaluation: replay identical traffic against each authentication policy.

Conditions
  static           password + second factor on every login (baseline)
  adaptive         risk-based policy, final configuration (config.json; 0-100 points)
  adaptive_lenient lenient device rule: an unseen device id with a known
                   browser/OS scores only 0.5 (device_partial = 0.5)
  adaptive_newdevice middle-ground policy: as final, but any unseen device needs at
                   least a one-time code even at LOW risk (step_up_new_device)

The attacker never holds the victim's second factor, so an attack succeeds
only if it is allowed with the password alone or, in the MFA-fatigue scenario,
if the victim approves a push prompt (probability --approve-p per prompt,
decided by a pre-drawn random number so all conditions see the same draws).
A strong-MFA (passkey) challenge is not a push prompt and always stops the attacker.

Usage:  python -m simulation.run_experiment --seeds 1 2 3 --out results
"""
from __future__ import annotations

import argparse
import csv
import json
from pathlib import Path

from risk_engine import EventStore, GeoResolver, RiskEngine, load_config
from risk_engine.engine import ALLOW, DENY, STRONG_MFA, AdaptivePolicy, LoginContext, StaticPolicy
from simulation.traffic import generate
from simulation.world import write_geo_table

ROOT = Path(__file__).resolve().parents[1]
GEO_CSV = ROOT / "risk_engine" / "geo_table.csv"

FIELDS = ["run", "condition", "attempt_id", "ts", "username", "label", "scenario", "episode",
          "ip", "password_ok", "score", "level", "action", "mfa_prompted", "outcome",
          "s_ip_reputation", "s_geolocation", "s_device", "s_time_of_access", "s_failed_logins",
          "reasons"]


def conditions(config_path):
    final = load_config(config_path)
    lenient = load_config(config_path, device_partial=0.5)   # lenient device rule
    newdev = load_config(config_path, step_up_new_device=True)   # middle ground: new device -> code
    return {"static": (StaticPolicy, final), "adaptive": (AdaptivePolicy, final),
            "adaptive_lenient": (AdaptivePolicy, lenient), "adaptive_newdevice": (AdaptivePolicy, newdev)}


def run_condition(name, policy_cls, cfg, geo, base_events, events, approve_p, run):
    with EventStore(":memory:") as store:
        return _simulate(RiskEngine(cfg, store, geo), name, policy_cls, base_events, events, approve_p, run)


def _simulate(engine, name, policy_cls, base_events, events, approve_p, run):
    for b in base_events:
        engine.record(LoginContext(b.username, b.ip, b.device_id, b.browser, b.os), "success", b.ts)
    policy = policy_cls(engine)
    rows = []
    compromised_episodes = set()
    for e in events:
        ctx = LoginContext(e.username, e.ip, e.device_id, e.browser, e.os)
        row = dict(run=run, condition=name, attempt_id=e.attempt_id, ts=round(e.ts, 1),
                   username=e.username, label=e.label, scenario=e.scenario, episode=e.episode,
                   ip=e.ip, password_ok=int(e.password_ok), score="", level="", action="",
                   mfa_prompted=0, outcome="", reasons="")
        if e.episode in compromised_episodes:
            # The attacker is already in; an MFA-fatigue episode ends at first success.
            row["outcome"] = "skipped_after_compromise"
            rows.append(row)
            continue
        if not e.password_ok:
            engine.record(ctx, "fail_password", e.ts)
            row["outcome"] = "rejected_password"
            rows.append(row)
            continue
        a = policy.decide(ctx, e.ts)
        row.update(score=round(a.score, 4), level=a.level, action=a.action,
                   reasons="; ".join(a.reasons),
                   **{f"s_{k}": round(v, 4) for k, v in a.signals.items()})
        if a.action == ALLOW:
            outcome, rec = "granted", "success"
        elif a.action == DENY:
            outcome, rec = "denied", "denied"
        elif a.action == STRONG_MFA:
            # Passkey: phishing-resistant and not a push prompt, so the attacker can neither
            # complete it nor get a fatigued victim to approve it; legitimate users can.
            if e.label == "legit":
                outcome, rec = "granted", "success"
            else:
                outcome, rec = "failed_strong_mfa", "fail_mfa"
        else:
            row["mfa_prompted"] = 1
            if e.label == "legit":
                outcome, rec = "granted", "success"
            elif e.scenario == "mfa_fatigue" and e.approve_u < approve_p:
                outcome, rec = "granted", "success"     # victim approved a push by mistake
            else:
                outcome, rec = "failed_mfa", "fail_mfa"
        engine.record(ctx, rec, e.ts)
        row["outcome"] = outcome
        if outcome == "granted" and e.scenario == "mfa_fatigue":
            compromised_episodes.add(e.episode)
        rows.append(row)
    return rows


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--seeds", type=int, nargs="+", default=[1, 2, 3])
    p.add_argument("--approve-p", type=float, default=0.03,
                   help="probability that a victim approves one unexpected push prompt")
    p.add_argument("--config", default=str(ROOT / "risk_engine" / "config.json"))
    p.add_argument("--out", default=str(ROOT / "results"))
    a = p.parse_args()

    write_geo_table(GEO_CSV)
    geo = GeoResolver.from_csv(GEO_CSV)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    conds = conditions(a.config)

    all_rows = []
    for run, seed in enumerate(a.seeds, start=1):
        _, base, events = generate(seed)
        for name, (pol, cfg) in conds.items():
            rows = run_condition(name, pol, cfg, geo, base, events, a.approve_p, run)
            all_rows.extend(rows)
            print(f"run {run} (seed {seed}) {name:16s} {len(rows)} attempts")

    with open(out / "attempts.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(all_rows)
    meta = {"seeds": a.seeds, "approve_p": a.approve_p,
            "configs": {k: v[1].to_dict() for k, v in conds.items()}}
    (out / "experiment_config.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"wrote {out / 'attempts.csv'} ({len(all_rows)} rows)")


if __name__ == "__main__":
    main()
