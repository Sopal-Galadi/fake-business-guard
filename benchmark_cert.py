"""Benchmark on the public CERT insider-threat logs (synthetic, CMU).

Maps "user opens a file" to "staff looks up a record" and compares, on identical
user-days, three detectors at the SAME false-alarm budget:

  1. rate limit      - flag a day with too many accesses (the plain approach)
  2. anomaly forest  - IsolationForest on the daily counts (off-the-shelf, unsupervised)
  3. guard habits    - the guard's ideas: after-hours work, records the person never
                       handled before, bursts, and a new computer (unsupervised rules)

Usage: python benchmark_cert.py <folder containing file.csv, logon.csv, insiders.csv>
       [--max-rows N]   (for a quick test on a slice)
Writes cert_benchmark.json.
"""
import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

FALSE_ALARM = 0.01   # flag at most 1% of normal user-days, for every detector


def find(root, name):
    hits = sorted(Path(root).rglob(name))
    hits = [h for h in hits if ".ipynb_checkpoints" not in str(h)]
    return hits[0] if hits else None


def daily_features(file_csv, max_rows=None):
    """One row per (user, day): accesses, after-hours, never-seen-before records,
    biggest burst in 10 minutes, new computers."""
    seen = defaultdict(set)       # user -> files opened before
    pcs = defaultdict(set)        # user -> computers used before
    rows = {}
    reader = pd.read_csv(file_csv, usecols=["date", "user", "pc", "filename"],
                         chunksize=500_000, nrows=max_rows)
    for chunk in reader:
        chunk["t"] = pd.to_datetime(chunk["date"], format="%m/%d/%Y %H:%M:%S")
        chunk = chunk.sort_values("t")
        for user, pc, name, t in zip(chunk["user"], chunk["pc"], chunk["filename"], chunk["t"]):
            day = t.normalize()
            r = rows.setdefault((user, day), {"n": 0, "after": 0, "new": 0, "pcnew": 0,
                                              "times": []})
            r["n"] += 1
            r["after"] += not (8 <= t.hour < 18)
            if name not in seen[user]:
                r["new"] += 1
                seen[user].add(name)
            if pc not in pcs[user]:
                r["pcnew"] += 1
                pcs[user].add(pc)
            r["times"].append(t.value // 10**9)
    out = []
    for (user, day), r in rows.items():
        times = np.array(sorted(r["times"]))
        burst = 1
        if len(times) > 1:
            j = 0
            burst = 0
            for i in range(len(times)):
                while times[i] - times[j] > 600:
                    j += 1
                burst = max(burst, i - j + 1)
        out.append({"user": user, "day": day, "n": r["n"], "after": r["after"],
                    "new": r["new"], "burst": burst, "pcnew": r["pcnew"]})
    return pd.DataFrame(out)


def label_days(df, insiders_csv):
    ins = pd.read_csv(insiders_csv)
    ins.columns = [c.lower() for c in ins.columns]
    # r4.2 answer key: dataset, scenario, details, user, start, end
    df["bad"] = False
    for _, r in ins.iterrows():
        try:
            start = pd.to_datetime(r["start"]).normalize()
            end = pd.to_datetime(r["end"]).normalize()
        except Exception:
            continue
        df.loc[(df["user"] == r["user"]) & (df["day"] >= start) & (df["day"] <= end), "bad"] = True
    return df


def warmup(df, days=30):
    """The first days are only for learning habits, as the guard does."""
    first = df["day"].min()
    return df[df["day"] >= first + pd.Timedelta(days=days)].copy()


def evaluate(df, name, score):
    """Threshold at the false-alarm budget over normal days, report recall."""
    normal = score[~df["bad"].values]
    cut = np.quantile(normal, 1 - FALSE_ALARM)
    flagged = score > cut
    bad = df["bad"].values
    day_recall = float(flagged[bad].mean()) if bad.any() else float("nan")
    users = df.assign(flag=flagged)[df["bad"]].groupby("user")["flag"].any()
    return {"detector": name,
            "false_alarm_budget": FALSE_ALARM,
            "normal_days_flagged": float(flagged[~bad].mean()),
            "bad_days_caught": day_recall,
            "bad_users_caught": f"{int(users.sum())} of {len(users)}"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("folder")
    ap.add_argument("--max-rows", type=int, default=None)
    ap.add_argument("--out", default="cert_benchmark.json")
    args = ap.parse_args()
    file_csv = find(args.folder, "file.csv")
    insiders = find(args.folder, "insiders.csv")
    if not file_csv or not insiders:
        sys.exit(f"need file.csv and insiders.csv under {args.folder} "
                 f"(found file={file_csv}, insiders={insiders})")
    print("reading", file_csv)
    df = daily_features(file_csv, args.max_rows)
    df = label_days(df, insiders)
    df = warmup(df).reset_index(drop=True)
    print(f"{len(df)} user-days, {int(df['bad'].sum())} labelled malicious")

    results = []
    results.append(evaluate(df, "plain rate limit (accesses per day)", df["n"].values.astype(float)))

    X = df[["n", "after", "new", "burst", "pcnew"]].values.astype(float)
    forest = IsolationForest(n_estimators=200, random_state=0).fit(X)
    results.append(evaluate(df, "off-the-shelf anomaly detector (IsolationForest)",
                            -forest.score_samples(X)))

    guard = 1.0 * df["after"] + 0.25 * df["new"] + 0.1 * df["burst"] + 2.0 * df["pcnew"]
    results.append(evaluate(df, "guard habit rules", guard.values.astype(float)))

    for r in results:
        print(f"{r['detector']:<52} bad days caught {r['bad_days_caught']:.0%}  "
              f"normal days flagged {r['normal_days_flagged']:.1%}  users {r['bad_users_caught']}")
    Path(args.out).write_text(json.dumps({"user_days": len(df), "bad_days": int(df["bad"].sum()),
                                          "results": results}, indent=1))


if __name__ == "__main__":
    main()
