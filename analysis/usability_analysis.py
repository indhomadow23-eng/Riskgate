"""Usability analysis (Section 3.5.3) of the user-study data.

Inputs (fill from the study; templates are in usability/):
  responses.csv  one row per participant x condition (SUS, SEC, EOU items, order)
  tasks.csv      one row per login task (time, MFA prompts, outcome)

Outputs: <out>/usability_report.md and <out>/figures/fig_sus_paired.png

Tests (alpha = 0.05):
  H2  SUS adaptive > static            paired t-test (Wilcoxon if Shapiro-Wilk p < .05), one-sided
  H3  prompts and login time lower     Wilcoxon signed-rank, one-sided
  H4  perceived security not lower     Wilcoxon signed-rank, one-sided (adaptive < static)
  Order effects: Mann-Whitney U on the paired differences by order group.
  Reliability: Cronbach's alpha for SEC and EOU scales (>= 0.70 acceptable).

Usage: python -m analysis.usability_analysis --responses usability/responses.csv --tasks usability/tasks.csv
"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

ROOT = Path(__file__).resolve().parents[1]
SUS = [f"sus{i}" for i in range(1, 11)]
SEC = [f"sec{i}" for i in range(1, 5)]
EOU = [f"eou{i}" for i in range(1, 5)]
A, S = "adaptive", "static"
COLOR = {S: "#2a78d6", A: "#eb6834"}
INK2, GRID = "#52514e", "#e4e3df"


def sus_score(row) -> float:
    """Brooke (1996): odd items x-1, even items 5-x, sum x 2.5."""
    odd = sum(row[f"sus{i}"] - 1 for i in (1, 3, 5, 7, 9))
    even = sum(5 - row[f"sus{i}"] for i in (2, 4, 6, 8, 10))
    return 2.5 * (odd + even)


def sus_grade(x: float) -> str:
    # Bangor et al. (2008) adjective bands (approximate)
    if x >= 85: return "excellent"
    if x >= 73: return "good"
    if x >= 52: return "OK / acceptable"
    if x >= 39: return "poor"
    return "worst imaginable"


def cronbach_alpha(items: pd.DataFrame) -> float:
    k = items.shape[1]
    var_sum = items.var(axis=0, ddof=1).sum()
    total_var = items.sum(axis=1).var(ddof=1)
    return float(k / (k - 1) * (1 - var_sum / total_var)) if total_var > 0 else float("nan")


def paired_test(x_adapt, x_static, alternative: str, prefer_t: bool):
    """alternative refers to (adaptive - static): 'greater' or 'less'."""
    d = np.asarray(x_adapt, float) - np.asarray(x_static, float)
    n = len(d)
    sw_p = stats.shapiro(d).pvalue if n >= 3 and np.ptp(d) > 0 else 0.0
    if prefer_t and sw_p >= 0.05:
        t = stats.ttest_rel(x_adapt, x_static, alternative=alternative)
        dz = d.mean() / d.std(ddof=1) if d.std(ddof=1) > 0 else float("nan")
        return {"test": "paired t", "stat": t.statistic, "df": n - 1, "p": t.pvalue,
                "effect": dz, "effect_name": "Cohen's d_z", "shapiro_p": sw_p, "n": n, "mean_diff": d.mean()}
    w = stats.wilcoxon(x_adapt, x_static, alternative=alternative, zero_method="wilcox", method="approx")
    z = stats.norm.isf(w.pvalue) if alternative != "two-sided" else stats.norm.isf(w.pvalue / 2)
    return {"test": "Wilcoxon signed-rank", "stat": w.statistic, "df": None, "p": w.pvalue,
            "effect": abs(z) / np.sqrt(n), "effect_name": "r", "shapiro_p": sw_p, "n": n,
            "mean_diff": d.mean()}


def desc(x) -> str:
    x = pd.Series(x)
    return f"{x.mean():.2f} | {x.median():.2f} | {x.std(ddof=1):.2f} | {x.min():.1f}–{x.max():.1f}"


def fmt_test(r) -> str:
    stat = f"t({r['df']}) = {r['stat']:.2f}" if r["df"] is not None else f"W = {r['stat']:.1f}"
    p = "< .001" if r["p"] < 0.001 else f"= {r['p']:.3f}"
    return f"{r['test']}: {stat}, p {p}, {r['effect_name']} = {r['effect']:.2f} (Shapiro–Wilk p = {r['shapiro_p']:.3f})"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--responses", default=str(ROOT / "usability" / "responses.csv"))
    ap.add_argument("--tasks", default=str(ROOT / "usability" / "tasks.csv"))
    ap.add_argument("--out", default=str(ROOT / "results"))
    a = ap.parse_args()
    out = Path(a.out)
    (out / "figures").mkdir(parents=True, exist_ok=True)

    r = pd.read_csv(a.responses)
    t = pd.read_csv(a.tasks)
    r["sus"] = r.apply(sus_score, axis=1)
    r["sec"] = r[SEC].mean(axis=1)
    r["eou"] = r[EOU].mean(axis=1)
    sess = t.groupby(["participant", "condition"]).agg(
        login_time_s=("login_time_s", "sum"), prompts=("mfa_prompts", "sum"),
        success_rate=("outcome", lambda s: (s == "success").mean())).reset_index()
    data = r.merge(sess, on=["participant", "condition"], how="left")

    complete = data.groupby("participant").condition.nunique()
    keep = complete[complete == 2].index
    excluded = sorted(set(data.participant) - set(keep))
    data = data[data.participant.isin(keep)]
    wide = data.pivot(index="participant", columns="condition")
    order = data.drop_duplicates("participant").set_index("participant")["order"]
    n = len(keep)

    md = ["# Usability evaluation results", "",
          f"Participants with both conditions: **{n}**. Excluded (incomplete): {len(excluded)} {excluded if excluded else ''}", ""]
    if "role" in data:
        md += ["Sample by role: " + ", ".join(f"{k}: {v}" for k, v in
                                              data.drop_duplicates("participant").role.value_counts().items()), ""]

    md += ["## Reliability (Cronbach's alpha)", "", "| Scale | Static | Adaptive |", "|---|---|---|"]
    for nm, cols in [("SUS (10 items, recoded)", None), ("Perceived security (4)", SEC), ("Ease of use (4)", EOU)]:
        vals = []
        for c in (S, A):
            d = data[data.condition == c]
            if cols is None:
                rec = d[SUS].copy()
                for i in (1, 3, 5, 7, 9):
                    rec[f"sus{i}"] = rec[f"sus{i}"] - 1
                for i in (2, 4, 6, 8, 10):
                    rec[f"sus{i}"] = 5 - rec[f"sus{i}"]
                vals.append(cronbach_alpha(rec))
            else:
                vals.append(cronbach_alpha(d[cols]))
        md.append(f"| {nm} | {vals[0]:.2f} | {vals[1]:.2f} |")
    md.append("")

    md += ["## Descriptive statistics", "", "| Measure | Condition | Mean | Median | SD | Range |", "|---|---|---|---|---|---|"]
    for m, nm in [("sus", "SUS score"), ("login_time_s", "Total login time per session (s)"),
                  ("prompts", "MFA prompts per session"), ("success_rate", "Login success rate"),
                  ("sec", "Perceived security (1–5)"), ("eou", "Perceived ease of use (1–5)")]:
        for c in (S, A):
            md.append(f"| {nm} | {c} | {desc(wide[m][c])} |")
    md.append("")
    md += [f"SUS interpretation (Bangor et al., 2008): static mean {wide['sus'][S].mean():.1f} "
           f"({sus_grade(wide['sus'][S].mean())}); adaptive mean {wide['sus'][A].mean():.1f} "
           f"({sus_grade(wide['sus'][A].mean())}).", ""]

    by_task = t[t.participant.isin(keep)].groupby(["task", "condition"]).agg(
        time=("login_time_s", "mean"), prompts=("mfa_prompts", "mean")).unstack()
    md += ["## Mean login time and prompts by task", "", "| Task | Time static (s) | Time adaptive (s) | Prompts static | Prompts adaptive |",
           "|---|---|---|---|---|"]
    for task in by_task.index:
        md.append(f"| {task} | {by_task['time'][S][task]:.1f} | {by_task['time'][A][task]:.1f} | "
                  f"{by_task['prompts'][S][task]:.2f} | {by_task['prompts'][A][task]:.2f} |")
    md.append("")

    md += ["## Hypothesis tests", ""]
    h2 = paired_test(wide["sus"][A], wide["sus"][S], "greater", prefer_t=True)
    h3p = paired_test(wide["prompts"][A], wide["prompts"][S], "less", prefer_t=False)
    h3t = paired_test(wide["login_time_s"][A], wide["login_time_s"][S], "less", prefer_t=False)
    h4 = paired_test(wide["sec"][A], wide["sec"][S], "less", prefer_t=False)
    eou = paired_test(wide["eou"][A], wide["eou"][S], "greater", prefer_t=False)
    md += [f"- **H2** (SUS higher for adaptive): mean difference {h2['mean_diff']:+.1f}. {fmt_test(h2)}. "
           f"→ {'supported' if h2['p'] < 0.05 and h2['mean_diff'] > 0 else 'not supported'}.",
           f"- **H3a** (fewer prompts): mean difference {h3p['mean_diff']:+.2f}. {fmt_test(h3p)}.",
           f"- **H3b** (shorter login time): mean difference {h3t['mean_diff']:+.1f} s. {fmt_test(h3t)}. "
           f"→ H3 {'supported' if (h3p['p'] < 0.05 and h3t['p'] < 0.05) else 'not supported'}.",
           f"- **H4** (perceived security not lower): mean difference {h4['mean_diff']:+.2f}. One-sided test of "
           f"adaptive < static: {fmt_test(h4)}. → {'supported (no significant decrease)' if h4['p'] >= 0.05 else 'not supported'}.",
           f"- Ease of use (exploratory): mean difference {eou['mean_diff']:+.2f}. {fmt_test(eou)}.", ""]

    succ = data.pivot(index="participant", columns="condition", values="success_rate")
    md += [f"Login success rate: static {succ[S].mean():.1%}, adaptive {succ[A].mean():.1%}.", ""]

    # order effects
    md += ["## Order effects (counterbalancing check)", "", "| Measure | AS group mean diff | SA group mean diff | Mann–Whitney U | p |", "|---|---|---|---|---|"]
    for m in ("sus", "login_time_s", "prompts", "sec"):
        diff = wide[m][A] - wide[m][S]
        g1, g2 = diff[order == "AS"], diff[order == "SA"]
        if len(g1) and len(g2):
            u = stats.mannwhitneyu(g1, g2, alternative="two-sided")
            md.append(f"| {m} | {g1.mean():+.2f} | {g2.mean():+.2f} | {u.statistic:.1f} | {u.pvalue:.3f} |")
    md.append("")

    # figure: paired SUS
    fig, ax = plt.subplots(figsize=(4.8, 4))
    for p in wide.index:
        ax.plot([0, 1], [wide["sus"][S][p], wide["sus"][A][p]], color=GRID, linewidth=1, zorder=1)
    for i, c in enumerate((S, A)):
        ax.scatter(np.full(n, i), wide["sus"][c], s=28, color=COLOR[c], edgecolor="white", linewidth=1, zorder=2)
        ax.plot([i - 0.18, i + 0.18], [wide["sus"][c].mean()] * 2, color="#0b0b0b", linewidth=2, zorder=3)
        ax.text(i + 0.22, wide["sus"][c].mean(), f"mean {wide['sus'][c].mean():.1f}", va="center", fontsize=8.5, color=INK2)
    ax.set_xticks([0, 1], ["Static MFA", "Adaptive MFA"])
    ax.set_xlim(-0.4, 1.7)
    ax.set_ylim(0, 100)
    ax.set_ylabel("SUS score")
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    ax.yaxis.grid(True, color=GRID)
    ax.set_axisbelow(True)
    fig.tight_layout()
    fig.savefig(out / "figures" / "fig_sus_paired.png", dpi=200)
    plt.close(fig)

    (out / "usability_report.md").write_text("\n".join(md), encoding="utf-8")
    print("\n".join(md))


if __name__ == "__main__":
    main()
