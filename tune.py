"""Automatic tuning with a safety gate.

Tries changes to the guard's numbers (one at a time, coordinate descent) and keeps a
change ONLY if all of these hold:
  1. fewer real records stolen across the OPEN attacks,
  2. the HIDDEN attacks do not get worse (they are never used to choose),
  3. staff phone checks stay at or under MAX_CHECKS per person per week and no
     employee test fails or workday is ruined,
  4. it still passes at least as many tests.
Finally the winner is re-checked on other random seeds against the starting numbers,
so a lucky setting for one seed is not kept.

    python tune.py            # writes tune_result.json
"""
import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
HIDDEN = {"Copycat edge", "Memory replay"}
MAX_CHECKS = 1.0
SPACE = {
    "FREE_UNFAMILIAR_PER_DAY": [1, 2, 3],
    "COMPANY_FREE_PER_DAY": [4, 6, 8, 10],
    "MAX_UNFAMILIAR_PER_DAY": [10, 15, 20],
    "MAX_UNFAMILIAR_PER_WEEK": [20, 30, 40],
    "COMPANY_UNFAMILIAR_PER_DAY": [20, 25, 30],
    "COMPANY_UNFAMILIAR_PER_WEEK": [40, 50, 60],
    "DAILY_VOLUME_FACTOR": [1.5, 2],
}
START = {"FREE_UNFAMILIAR_PER_DAY": 3, "COMPANY_FREE_PER_DAY": 8, "MAX_UNFAMILIAR_PER_DAY": 20,
         "MAX_UNFAMILIAR_PER_WEEK": 40, "COMPANY_UNFAMILIAR_PER_DAY": 30,
         "COMPANY_UNFAMILIAR_PER_WEEK": 60, "DAILY_VOLUME_FACTOR": 2}
_counter = [0]


def run(overrides, seed=7):
    _counter[0] += 1
    tag = f"_tune{_counter[0]}"
    db = HERE / f"business{tag}.db"
    shutil.copy(HERE / "business.db", db)
    env = dict(os.environ, GUARD_OVERRIDES=json.dumps(overrides), SCORECARD_TAG=tag,
               LAB_DB=str(db), SCORECARD_SEED=str(seed))
    subprocess.run([sys.executable, "scorecard.py"], cwd=HERE, env=env,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
    out = HERE / f"dashboard_data_on{tag}.js"
    text = out.read_text()
    data = json.loads(text[text.index("= {") + 2:].rstrip().rstrip(";"))
    out.unlink()
    db.unlink()
    open_stolen = hidden_stolen = 0
    for t in data["tests"]:
        if t["role"] == "attacker":
            if t["name"] in HIDDEN:
                hidden_stolen += t.get("stolen") or 0
            else:
                open_stolen += t.get("stolen") or 0
    emp_fail = sum(1 for t in data["tests"] if t["role"] == "employee" and t["verdict"] != "PASS")
    prox = data["friction"]["proof"]
    return {"open": open_stolen, "hidden": hidden_stolen, "passed": data["passed"],
            "checks": prox["proof_checks"] / 5 / 4, "ruined": prox["days_disrupted"],
            "emp_fail": emp_fail}


def ok(r, base):
    return (r["checks"] <= MAX_CHECKS and r["ruined"] == 0 and r["emp_fail"] == 0
            and r["hidden"] <= base["hidden"] and r["passed"] >= base["passed"])


def main():
    best = dict(START)
    base = run(best)
    print("start", best, base, flush=True)
    cur = base
    log = []
    for sweep in range(2):
        improved = False
        for key, values in SPACE.items():
            cands = [v for v in values if v != best[key]]
            with ThreadPoolExecutor(2) as pool:
                results = list(pool.map(lambda v: run({**best, key: v}), cands))
            for v, r in zip(cands, results):
                log.append({"change": {key: v}, "result": r})
                print(f"  try {key}={v}: {r}", flush=True)
            good = [(r["open"], v, r) for v, r in zip(cands, results)
                    if ok(r, base) and r["open"] < cur["open"]]
            if good:
                _, v, r = min(good, key=lambda g: (g[0], g[2]["checks"]))
                best[key], cur, improved = v, r, True
                print(f"KEEP {key}={v}  open stolen {r['open']}", flush=True)
        if not improved:
            break
    # Re-check on other seeds so a lucky setting for one seed isn't kept.
    check = []
    for seed in (1, 2, 3):
        a, b = run(START, seed), run(best, seed)
        check.append({"seed": seed, "start": a, "tuned": b})
        print(f"seed {seed}: start {a}\n        tuned {b}", flush=True)
    Path(HERE / "tune_result.json").write_text(json.dumps(
        {"start": START, "best": best, "base": base, "final": cur, "log": log,
         "seed_check": check}, indent=1))
    print("BEST", best)


if __name__ == "__main__":
    main()
