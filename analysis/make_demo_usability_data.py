"""!!! TEST DATA ONLY — NOT RESULTS !!!

Generates random, made-up user-study files so the usability analysis pipeline
can be tested before real participants are recruited. Never report numbers
produced from these files in the thesis.

Usage: python -m analysis.make_demo_usability_data --out demo_data
       python -m analysis.usability_analysis --responses demo_data/DEMO_responses.csv \
           --tasks demo_data/DEMO_tasks.csv --out demo_data
"""
import argparse
import random
from pathlib import Path

import pandas as pd

TASKS = [("T1", 3), ("T3", 1), ("T4", 1)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="demo_data")
    ap.add_argument("--n", type=int, default=40)
    a = ap.parse_args()
    rng = random.Random(0)
    resp, tasks = [], []
    for i in range(1, a.n + 1):
        pid, order = f"P{i:02d}", "AS" if i % 2 else "SA"
        role = rng.choice(["student", "student", "staff"])
        for cond in ("adaptive", "static"):
            bias = 0.4 if cond == "adaptive" else 0.0
            row = {"participant": pid, "order": order, "condition": cond, "role": role}
            for k in range(1, 11):
                pos = k % 2 == 1
                v = rng.gauss(3.8 + bias if pos else 2.2 - bias, 0.8)
                row[f"sus{k}"] = int(min(5, max(1, round(v))))
            for k in range(1, 5):
                row[f"sec{k}"] = int(min(5, max(1, round(rng.gauss(3.9, 0.8)))))
                row[f"eou{k}"] = int(min(5, max(1, round(rng.gauss(3.6 + bias, 0.8)))))
            row["comment"] = ""
            resp.append(row)
            for task, reps in TASKS:
                for rep in range(1, reps + 1):
                    prompted = 1 if cond == "static" or task != "T1" else 0
                    tasks.append({"participant": pid, "condition": cond, "task": task, "repetition": rep,
                                  "login_time_s": round(rng.gauss(9, 2) + prompted * rng.gauss(12, 3), 1),
                                  "mfa_prompts": prompted, "outcome": "success"})
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    pd.DataFrame(resp).to_csv(out / "DEMO_responses.csv", index=False)
    pd.DataFrame(tasks).to_csv(out / "DEMO_tasks.csv", index=False)
    print(f"wrote FAKE test data to {out}")
    print("Analyse it (keep --out away from results/ so fake numbers never mix with real ones):")
    print(f'  python -m analysis.usability_analysis --responses "{out / "DEMO_responses.csv"}" '
          f'--tasks "{out / "DEMO_tasks.csv"}" --out "{out}"')


if __name__ == "__main__":
    main()
