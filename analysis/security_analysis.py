"""Security analysis (Section 3.5.2) of results/attempts.csv.

Produces results/security_report.md, results/security_tables.json and
figures in results/figures/. Measures:
  * attack acceptance rate (FAR) per scenario, with Wilson 95% CIs;
  * detection rate of the adaptive engine (step-up, strong MFA or deny among
    attacks that passed the password check);
  * legitimate challenge rate and false denial rate (FRR);
  * McNemar exact tests on paired outcomes (same attempt, two conditions);
  * MFA-fatigue: push prompts per episode, episodes compromised, and the
    sensitivity analysis P(approve >= 1 of k) = 1 - (1 - p)^k;
  * threshold trade-off sweep for the adaptive engine.

Usage: python -m analysis.security_analysis [--in results/attempts.csv]
"""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy.stats import binomtest

ROOT = Path(__file__).resolve().parents[1]
CORE = ["credential_stuffing", "password_spraying", "stolen_credentials", "impossible_travel", "mfa_fatigue"]
SUPP = ["context_mimicking"]
LEGIT = ["usual", "cleared_cookies", "new_device", "domestic_travel", "international_travel", "vpn"]
CONDS = ["static", "adaptive", "adaptive_lenient", "adaptive_newdevice"]
CHALLENGE = ["step_up", "strong_mfa", "deny"]   # anything but password-only
LABEL = {"static": "Static MFA", "adaptive": "Adaptive MFA (final)", "adaptive_lenient": "Adaptive MFA (lenient device rule)",
         "adaptive_newdevice": "Adaptive MFA (new device needs code)"}
NICE = {s: s.replace("_", " ").capitalize() for s in CORE + SUPP + LEGIT}
NICE.update({"vpn": "VPN", "mfa_fatigue": "MFA fatigue"})
# Reference categorical palette, fixed order (slot 1, 2, 3) + hatching for print/CVD.
COLOR = {"static": "#2a78d6", "adaptive": "#eb6834", "adaptive_lenient": "#1baf7a", "adaptive_newdevice": "#eda100"}
HATCH = {"static": "", "adaptive": "//", "adaptive_lenient": "..", "adaptive_newdevice": "xx"}
INK, INK2, GRID = "#0b0b0b", "#52514e", "#e4e3df"


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def mcnemar(a: pd.Series, b: pd.Series) -> dict:
    """Exact McNemar test on paired booleans a (condition A) and b (condition B)."""
    n01 = int(((~a) & b).sum())   # A no, B yes
    n10 = int((a & ~b).sum())     # A yes, B no
    n = n01 + n10
    p = 1.0 if n == 0 else binomtest(min(n01, n10), n, 0.5).pvalue
    return {"a_only": n10, "b_only": n01, "p_value": p}


def pct(x):
    return "n/a" if x != x else f"{100 * x:.1f}%"


def fmt_ci(k, n):
    lo, hi = wilson(k, n)
    return f"{pct(k / n if n else float('nan'))} [{pct(lo)}, {pct(hi)}]"


def style(ax):
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(INK2)
    ax.tick_params(colors=INK2, labelsize=9)
    ax.yaxis.grid(True, color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in", dest="inp", default=str(ROOT / "results" / "attempts.csv"))
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    df = pd.read_csv(a.inp)
    out = Path(a.out)
    figs = out / "figures"
    figs.mkdir(parents=True, exist_ok=True)
    conds = [c for c in CONDS if c in df.condition.unique()]
    df["granted"] = df.outcome.eq("granted")
    df["challenged"] = df.action.isin(CHALLENGE)
    runs = sorted(df.run.unique())
    T = {}
    md = ["# Security evaluation results", "",
          f"Runs: {len(runs)}. Counts are pooled over runs. Brackets are Wilson 95% confidence intervals.", ""]

    # ---- attack units ------------------------------------------------------
    # One unit = one independent attempt by an attacker to gain access. For the
    # MFA-fatigue scenario the unit is the whole episode (10 prompted logins):
    # it succeeds if the victim approves any prompt.
    att = df[df.label == "attack"]
    single = att[att.scenario != "mfa_fatigue"][["condition", "run", "scenario", "attempt_id", "granted"]].copy()
    single["unit"] = single.attempt_id.astype(str)
    fat_u = (att[att.scenario == "mfa_fatigue"].groupby(["condition", "run", "episode"]).granted.any()
             .reset_index().assign(scenario="mfa_fatigue"))
    fat_u["unit"] = "ep" + fat_u.episode.astype(str)
    units = pd.concat([single.drop(columns="attempt_id"), fat_u.drop(columns="episode")], ignore_index=True)

    md += ["## Table A. Attack success rate (FAR) by scenario", "",
           "Unit of analysis: one attack attempt; for MFA fatigue, one 10-prompt episode.", "",
           "| Scenario | Units (all runs) | " + " | ".join(LABEL[c] for c in conds) + " |",
           "|---|---|" + "---|" * len(conds)]
    T["far"] = {}
    for sc in CORE + ["__core__"] + SUPP:
        sub = units[units.scenario.isin(CORE)] if sc == "__core__" else units[units.scenario == sc]
        if sub.empty:
            continue
        cells, rec = [], {}
        for c in conds:
            sc_ = sub[sub.condition == c]
            k, n = int(sc_.granted.sum()), len(sc_)
            cells.append(fmt_ci(k, n))
            rec[c] = {"granted": k, "n": n, "rate": k / n, "ci": wilson(k, n)}
        name = "**All five core scenarios**" if sc == "__core__" else NICE[sc] + (" (supplementary)" if sc in SUPP else "")
        md.append(f"| {name} | {len(sub[sub.condition == conds[0]])} | " + " | ".join(cells) + " |")
        T["far"][sc] = rec
    md.append("")

    # ---- detection rate --------------------------------------------------
    md += ["## Table B. Adaptive engine decisions on attacks that passed the password check", "",
           "| Scenario | Condition | Reached risk step | Allowed | Step-up (OTP) | Strong MFA | Denied | Detection rate |",
           "|---|---|---|---|---|---|---|---|"]
    T["detection"] = {}
    for c in [c for c in conds if c != "static"]:
        for sc in CORE + SUPP:
            s = att[(att.condition == c) & (att.scenario == sc) & (att.password_ok == 1) & att.action.notna()]
            if s.empty:
                continue
            n = len(s)
            al, su, sm, de = ((s.action == a).sum() for a in ("allow", "step_up", "strong_mfa", "deny"))
            md.append(f"| {NICE[sc]} | {LABEL[c]} | {n} | {al} | {su} | {sm} | {de} | {fmt_ci(int(su + sm + de), n)} |")
            T["detection"].setdefault(c, {})[sc] = {"n": n, "allow": int(al), "step_up": int(su), "strong_mfa": int(sm),
                                                   "deny": int(de), "rate": (su + sm + de) / n}
    md.append("")

    # ---- legitimate friction ---------------------------------------------
    leg = df[(df.label == "legit") & (df.password_ok == 1)]
    md += ["## Table C. Legitimate logins: challenge rate and false denial rate (FRR)", "",
           "| Context | Logins | " + " | ".join(f"{LABEL[c]} challenged" for c in conds) + " | "
           + " | ".join(f"{LABEL[c]} denied" for c in conds) + " |",
           "|---|---|" + "---|" * (2 * len(conds))]
    T["legit"] = {}
    for sc in LEGIT + ["__all__"]:
        sub = leg if sc == "__all__" else leg[leg.scenario == sc]
        n = len(sub[sub.condition == conds[0]])
        ch, de, rec = [], [], {}
        for c in conds:
            s = sub[sub.condition == c]
            kc, kd = int(s.action.isin(CHALLENGE).sum()), int((s.action == "deny").sum())
            ch.append(fmt_ci(kc, len(s)))
            de.append(fmt_ci(kd, len(s)))
            rec[c] = {"n": len(s), "challenged": kc, "denied": kd}
        name = "**All legitimate logins**" if sc == "__all__" else NICE[sc]
        md.append(f"| {name} | {n} | " + " | ".join(ch) + " | " + " | ".join(de) + " |")
        T["legit"][sc] = rec
    md.append("")

    # ---- McNemar ----------------------------------------------------------
    md += ["## Table D. Paired comparisons with static MFA (exact McNemar test)", "",
           "| Comparison | Outcome | Only static | Only adaptive | p-value |", "|---|---|---|---|---|"]
    T["mcnemar"] = {}
    for c in [c for c in conds if c != "static"]:
        for nm, src, mask, col, key in [
                ("Core attack units", units, units.scenario.isin(CORE), "granted", ["run", "scenario", "unit"]),
                ("Context-mimicking attacks", df, df.scenario.isin(SUPP), "granted", ["run", "attempt_id"]),
                ("Legitimate logins", df, (df.label == "legit") & (df.password_ok == 1), "challenged", ["run", "attempt_id"])]:
            s = src[mask]
            m = s[s.condition == "static"].set_index(key)[col].to_frame("a").join(
                s[s.condition == c].set_index(key)[col].to_frame("b"), how="inner")
            if m.empty:
                continue
            r = mcnemar(m.a.astype(bool), m.b.astype(bool))
            md.append(f"| Static vs {LABEL[c]} | {nm}: {col} | {r['a_only']} | {r['b_only']} | {r['p_value']:.3g} |")
            T["mcnemar"][f"{c}|{nm}"] = r
    md.append("")

    # ---- MFA fatigue -----------------------------------------------------
    fat = df[df.scenario == "mfa_fatigue"]
    ep = fat.groupby(["condition", "run", "episode"]).agg(prompts=("mfa_prompted", "sum"),
                                                          compromised=("granted", "any")).reset_index()
    md += ["## Table E. MFA fatigue: push prompts reaching the victim per attack episode (10 attempts each)", "",
           "| Condition | Episodes | Mean prompts | Median | Max | Episodes compromised |", "|---|---|---|---|---|---|"]
    T["fatigue"] = {}
    for c in conds:
        e = ep[ep.condition == c]
        k = int(e.compromised.sum())
        md.append(f"| {LABEL[c]} | {len(e)} | {e.prompts.mean():.2f} | {e.prompts.median():.0f} | {e.prompts.max()} | {k} ({fmt_ci(k, len(e))}) |")
        T["fatigue"][c] = {"episodes": len(e), "mean_prompts": e.prompts.mean(), "median": float(e.prompts.median()),
                           "max": int(e.prompts.max()), "compromised": k}
    ps = [0.01, 0.03, 0.05, 0.10, 0.20]
    md += ["", "Probability that a victim approves at least one prompt in an episode, P = 1 - (1 - p)^k, at the mean k:", "",
           "| Condition | k | " + " | ".join(f"p = {p:.2f}" for p in ps) + " |", "|---|---|" + "---|" * len(ps)]
    for c in conds:
        k = T["fatigue"][c]["mean_prompts"]
        md.append(f"| {LABEL[c]} | {k:.2f} | " + " | ".join(pct(1 - (1 - p) ** k) for p in ps) + " |")
    md.append("")

    # ---- consistency across runs -----------------------------------------
    md += ["## Table F. Consistency across runs", "",
           "| Run | Condition | Core-attack FAR | Legitimate challenge rate | Legitimate denial rate |", "|---|---|---|---|---|"]
    for r in runs:
        for c in conds:
            s = df[(df.run == r) & (df.condition == c)]
            ca = s[s.scenario.isin(CORE)]
            lg = s[(s.label == "legit") & (s.password_ok == 1)]
            md.append(f"| {r} | {LABEL[c]} | {pct(ca.granted.mean())} | {pct(lg.challenged.mean())} | {pct((lg.action == 'deny').mean())} |")
    md.append("")

    # ---- threshold sweep (adaptive, final) -------------------------------
    ad = df[(df.condition == "adaptive") & (df.password_ok == 1)].copy()
    lows = np.round(np.arange(5, 65.01, 2.5), 2)   # points on the 0-100 scale
    sweep = []
    for tl in lows:
        at = ad[ad.scenario.isin(CORE) & (ad.scenario != "mfa_fatigue")]
        lg = ad[ad.label == "legit"]
        sweep.append({"t_low": float(tl), "attack_allowed": float((at.score < tl).mean()),
                      "legit_challenged": float((lg.score >= tl).mean())})
    T["sweep"] = sweep
    md += ["## Table G. Threshold sweep for the lower threshold (final adaptive engine; approximate,",
           "re-using recorded scores rather than re-running the stateful simulation)", "",
           "| T_low | Attacks allowed on password alone | Legitimate logins challenged |", "|---|---|---|"]
    for s in sweep:
        if s["t_low"] % 5 == 0:
            md.append(f"| {s['t_low']:.0f} | {pct(s['attack_allowed'])} | {pct(s['legit_challenged'])} |")
    md.append("")

    # ---- figures ---------------------------------------------------------
    plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "text.color": INK,
                         "axes.labelcolor": INK2, "figure.facecolor": "white", "axes.facecolor": "white"})

    # Fig 1: legitimate challenge rate by context
    fig, ax = plt.subplots(figsize=(8, 3.8))
    x = np.arange(len(LEGIT))
    w = 0.8 / len(conds)
    for i, c in enumerate(conds):
        vals = [T["legit"][s][c]["challenged"] / T["legit"][s][c]["n"] * 100 for s in LEGIT]
        ax.bar(x + (i - (len(conds) - 1) / 2) * w, vals, w - 0.03, color=COLOR[c], hatch=HATCH[c],
               edgecolor="white", linewidth=0, label=LABEL[c])
    ax.set_xticks(x, [NICE[s].replace(" ", "\n") for s in LEGIT], rotation=0, fontsize=8.5)
    ax.set_ylabel("Logins asked for a second factor (%)")
    ax.set_ylim(0, 105)
    style(ax)
    ax.legend(frameon=False, fontsize=8.5, ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.13))
    fig.tight_layout()
    fig.savefig(figs / "fig_legit_challenge_rate.png", dpi=200)
    plt.close(fig)

    # Fig 2: risk score distribution, legit vs attack (final adaptive)
    fig, ax = plt.subplots(figsize=(7, 3.6))
    bins = np.arange(0, 100.01, 2.5)
    ax.hist(ad[ad.label == "legit"].score, bins=bins, color=COLOR["static"], alpha=0.85, label="Legitimate logins")
    ax.hist(ad[ad.label == "attack"].score, bins=bins, color=COLOR["adaptive"], alpha=0.75, hatch="//",
            edgecolor="white", linewidth=0, label="Attack attempts (valid password)")
    cfg_path = Path(a.inp).parent / "experiment_config.json"   # written by run_experiment next to attempts.csv
    cfg = json.loads(cfg_path.read_text())["configs"]["adaptive"] \
        if cfg_path.exists() else {"low_threshold": 30, "high_threshold": 60}
    for t, nm in [(cfg["low_threshold"], "T_low"), (cfg["high_threshold"], "T_high")]:
        ax.axvline(t, color=INK2, linestyle="--", linewidth=1)
        ax.text(t + 1, ax.get_ylim()[1] * 0.92, f"{nm} = {t:g}", color=INK2, fontsize=8.5)
    ax.set_yscale("log")
    ax.set_xlabel("Risk score R (0–100 points)")
    ax.set_ylabel("Attempts (log scale)")
    style(ax)
    ax.legend(frameon=False, fontsize=8.5, loc="upper left", bbox_to_anchor=(0.30, 0.86))   # empty band between thresholds
    fig.tight_layout()
    fig.savefig(figs / "fig_risk_score_distribution.png", dpi=200)
    plt.close(fig)

    # Fig 3: threshold trade-off
    fig, ax = plt.subplots(figsize=(6.5, 3.6))
    xs = [s["t_low"] for s in sweep]
    ax.plot(xs, [s["legit_challenged"] * 100 for s in sweep], color=COLOR["static"], linewidth=2, marker="o",
            markersize=4, label="Legitimate logins challenged")
    ax.plot(xs, [s["attack_allowed"] * 100 for s in sweep], color=COLOR["adaptive"], linewidth=2, marker="s",
            markersize=4, label="Attacks allowed on password alone")
    ax.axvline(cfg["low_threshold"], color=INK2, linestyle="--", linewidth=1)
    ax.text(cfg["low_threshold"] + 0.8, 92, "chosen", color=INK2, fontsize=8.5)
    ax.set_xlabel("Lower threshold T_low (points)")
    ax.set_ylabel("Percent")
    ax.set_ylim(0, 100)
    style(ax)
    ax.legend(frameon=False, fontsize=8.5, loc="center right")
    fig.tight_layout()
    fig.savefig(figs / "fig_threshold_tradeoff.png", dpi=200)
    plt.close(fig)

    # Fig 4: prompts per fatigue episode
    fig, ax = plt.subplots(figsize=(6, 3.4))
    for i, c in enumerate(conds):
        m = T["fatigue"][c]["mean_prompts"]
        ax.bar(i, m, 0.55, color=COLOR[c], hatch=HATCH[c], edgecolor="white", linewidth=0)
        ax.text(i, m + 0.2, f"{m:.1f}", ha="center", color=INK, fontsize=9)
    ax.set_xticks(range(len(conds)), [LABEL[c] for c in conds], fontsize=9)
    ax.set_ylabel("Mean push prompts per episode")
    ax.set_ylim(0, 11)
    style(ax)
    fig.tight_layout()
    fig.savefig(figs / "fig_fatigue_prompts.png", dpi=200)
    plt.close(fig)

    (out / "security_report.md").write_text("\n".join(md), encoding="utf-8")
    (out / "security_tables.json").write_text(json.dumps(T, indent=2, default=float), encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
