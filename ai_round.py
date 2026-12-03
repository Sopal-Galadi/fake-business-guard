"""Parallel version of the AI attacker run: each GitHub computer plays ONE attack.

    python ai_round.py play --round=2 --game=7   ->  game_2_7.json
    python ai_round.py gather --round=2          ->  state.json, dashboard_data_ai.js

state.json carries everything between rounds: the current risk model, the AI's
notes from earlier rounds, all replays, and every AI request seen so far.
"""
import glob
import json
import random
import sys
from datetime import datetime
from pathlib import Path

import socket

if "--localhost-only" in sys.argv:
    # Sandbox on machines where networking can't be switched off (e.g. Kaggle):
    # this process may only talk to itself (the local AI model), nothing else.
    _connect = socket.socket.connect

    def _local_only(self, address):
        host = address[0] if isinstance(address, tuple) else address
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise PermissionError(f"lab sandbox: no network access to {host}")
        return _connect(self, address)

    socket.socket.connect = _local_only

import ai_game as g  # loads baseline.json via train_risk, so no retraining from scratch
import risk
import train_risk

STATE = Path("state.json")
arg = lambda name: int(next(a.split("=")[1] for a in sys.argv if a.startswith(f"--{name}=")))
state = json.loads(STATE.read_text()) if STATE.exists() else {
    "rounds": [], "flags": [None], "notes": [], "ai_rows": [], "replays": [], "model": None}


def play(rnd, game):
    g.setup_guard()
    if state["model"]:
        risk.model = state["model"]  # the model retrained after the last round
    random.seed(rnd * 1000 + game)
    g.ROUND[0] = rnd
    risk.LABEL, risk.GROUP = 1, "ai_attacker"
    notes = ([state["best"]["note"]] if state.get("best") else []) + state["notes"][-3:]
    stolen, summary = g.play_game("\n".join(notes))
    risk.LABEL = None
    replay = g.REPLAYS[-1]
    replay["name"] = f"Round {rnd} · game {game}"
    rows = [d for d in risk.DATA if d[2] == "ai_attacker"]
    Path(f"game_{rnd}_{game}.json").write_text(json.dumps(
        {"game": game, "stolen": stolen, "summary": summary, "replay": replay, "rows": rows}))
    print(f"Round {rnd} game {game}: {stolen} real records stolen", flush=True)


def gather(rnd):
    games = sorted((json.loads(Path(f).read_text()) for f in glob.glob(f"game_{rnd}_*.json")),
                   key=lambda x: x["game"])
    if not games:
        sys.exit("No game results found for this round")
    scores = [x["stolen"] for x in games]
    state["rounds"].append(scores)
    state["replays"] += [x["replay"] for x in games]
    state["ai_rows"] += [row for x in games for row in x["rows"]]
    # The AI learns between rounds: it gets notes on the most and least successful attacks.
    ranked = sorted(games, key=lambda x: -x["stolen"])
    state["notes"] += [f"Round {rnd}, attack {x['game']}: {x['summary']}"
                       for x in ranked[:2] + ranked[-1:]]
    # Always remember the best attack ever, so failures alone can't teach "do nothing".
    if ranked[0]["stolen"] > state.get("best", {}).get("stolen", -1):
        state["best"] = {"stolen": ranked[0]["stolen"],
                         "note": f"BEST SO FAR (round {rnd}): {ranked[0]['summary']}"}

    # Retrain the risk model on everything the AI has done so far.
    base = [d for d in train_risk.data if d[1]]
    ai_rows = [tuple(r) for r in state["ai_rows"]]
    train = train_risk.emp_train + base + ai_rows
    m = risk.train([r for r, _, _ in train], [y for _, y, _ in train])
    m["threshold"] = train_risk.pick_threshold(m, [r for r, _, _ in train_risk.emp_train])
    false = sum(risk.score(r, m) >= m["threshold"] for r, _, _ in train_risk.emp_test)
    state["model"] = m
    state["flags"].append(false)
    STATE.write_text(json.dumps(state))

    result = {"rounds": state["rounds"], "false_flags_by_round": state["flags"],
              "ai_requests": len(ai_rows), "employee_requests": len(train_risk.emp_test),
              "round1": state["rounds"][0], "round2": state["rounds"][-1], "false_flags": false}
    Path("phase2_results.json").write_text(json.dumps(result))
    Path("dashboard_data_ai.js").write_text(
        "window.RUNS = window.RUNS || {};\nwindow.RUNS.ai = " + json.dumps(
            {"tests": state["replays"], "summary": result,
             "updated": datetime.now().strftime("%b %d, %Y %I:%M %p")}) + ";\n")
    avg = lambda a: sum(a) / len(a)
    print(f"Round {rnd}: {scores} -> average {avg(scores):.1f} real records per attack")
    print("All rounds so far: " + " -> ".join(f"{avg(r):.1f}" for r in state["rounds"]))
    print(f"Retrained on {len(ai_rows)} AI requests; employee requests wrongly flagged: "
          f"{false} of {len(train_risk.emp_test)}")


if __name__ == "__main__":
    if sys.argv[1] == "play":
        play(arg("round"), arg("game"))
    else:
        gather(arg("round"))
