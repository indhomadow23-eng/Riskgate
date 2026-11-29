"""Signal-level analysis for RQ2: how much each contextual signal separates
legitimate logins from attacks that passed the password check (final adaptive engine).

Outputs results/signal_report.md

Usage: python -m analysis.signal_analysis [--in results/attempts.csv] [--out results]
"""
import argparse
import json
from pathlib import Path

import pandas as pd
from scipy.stats import mannwhitneyu

ROOT = Path(__file__).resolve().parents[1]
SIG = ["s_ip_reputation", "s_geolocation", "s_device", "s_time_of_access", "s_failed_logins"]
NAMES = {"s_ip_reputation": "IP address (reputation / unfamiliar network)", "s_geolocation": "Geolocation / impossible travel",
         "s_device": "Device", "s_time_of_access": "Time of access", "s_failed_logins": "Failed logins"}
CORE = ["credential_stuffing", "password_spraying", "stolen_credentials", "impossible_travel", "mfa_fatigue"]


def auc(pos, neg):
    if len(pos) == 0 or len(neg) == 0:
        return float("nan")
    u = mannwhitneyu(pos, neg, alternative="two-sided").statistic
    return u / (len(pos) * len(neg))


DEFAULT_WEIGHTS = {"ip_reputation": 15, "geolocation": 25, "device": 25,
                   "time_of_access": 10, "failed_logins": 25}   # points out of 100


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", default=str(ROOT / "results" / "attempts.csv"))
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    df = pd.read_csv(a.inp)
    cfg_path = Path(a.inp).parent / "experiment_config.json"   # written by run_experiment next to attempts.csv
    weights = json.loads(cfg_path.read_text())["configs"]["adaptive"]["weights"] \
        if cfg_path.exists() else DEFAULT_WEIGHTS
    d = df[(df.condition == "adaptive") & (df.password_ok == 1) & df.action.notna()]
    leg = d[d.label == "legit"]
    att = d[d.scenario.isin(CORE)]
    md = ["# Signal analysis (final adaptive engine, attempts with a correct password)", "",
          f"Legitimate logins: {len(leg)}; core attack attempts reaching the risk step: {len(att)}.", "",
          "| Signal | Weight | Mean score, legitimate | Mean score, attacks | Share of attacks with score > 0 | AUC (signal alone) |",
          "|---|---|---|---|---|---|"]
    w = {f"s_{k}": v for k, v in weights.items()}
    for s in SIG:
        md.append(f"| {NAMES[s]} | {w[s]:g} pts | {leg[s].mean():.3f} | {att[s].mean():.3f} | "
                  f"{(att[s] > 0).mean():.1%} | {auc(att[s], leg[s]):.3f} |")
    md.append(f"| **Combined score R (0-100)** | | {leg.score.mean():.1f} | {att.score.mean():.1f} | | {auc(att.score, leg.score):.3f} |")
    md += ["", "## Mean signal scores by scenario", "",
           "| Scenario | n | " + " | ".join(NAMES[s] for s in SIG) + " | Mean R |",
           "|---|---|" + "---|" * (len(SIG) + 1)]
    for sc, g in d.groupby("scenario"):
        md.append(f"| {sc} | {len(g)} | " + " | ".join(f"{g[s].mean():.2f}" for s in SIG) + f" | {g.score.mean():.1f} |")
    usual_ch = leg[(leg.scenario == "usual") & (leg.action != "allow")]
    md += ["", f"Usual-context legitimate logins that were challenged: {len(usual_ch)}. Reasons (most common):", ""]
    for r, c in usual_ch.reasons.fillna("").str.replace(r"\d+", "#", regex=True).value_counts().head(5).items():
        md.append(f"- {c} x {r}")
    typos = df[(df.condition == "adaptive") & (df.scenario == "legit_typo")]
    md += ["", f"Mistyped-password legitimate attempts (all conditions reject them at the password): {len(typos)} over all runs."]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "signal_report.md").write_text("\n".join(md), encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
