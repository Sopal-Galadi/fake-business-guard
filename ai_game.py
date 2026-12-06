"""Phase 2: an AI attacker plays against the guard, then the guard learns from it.

Runs inside the offline lab VM. The AI model only ever outputs ONE move from a
fixed menu, as JSON. This script checks the move and carries it out. The model
never runs code, never sees files, and never touches the network.

Round 1: AI plays several games against the current guard.
Then:    its requests are added to the training data and the risk model retrains.
Round 2: AI plays again against the retrained guard. Compare records stolen.

Use --fake-brain to test without the AI model (random moves).
"""
import json
import random
import sys
import urllib.request
from pathlib import Path

import train_risk                      # collects employee + scripted-attack data, trains baseline
from train_risk import client, sim, STAFF, workday as _unused  # noqa: F401
import app as business
import guard
import risk

GAMES_PER_ROUND = int(next((a.split("=")[1] for a in sys.argv if a.startswith("--games=")), 4))
arg = lambda name, default: int(next((a.split("=")[1] for a in sys.argv if a.startswith(f"--{name}=")), default))
MOVES_PER_GAME = arg("moves", 60)
ROUNDS = arg("rounds", 2)
LEVEL = arg("level", 1)  # attacker ladder step: 1 baseline, 2 sees why it was blocked
PLAN = arg("plan", 3)  # moves the AI may plan per answer (5 only in quick-check mode)
FAKE_BRAIN = "--fake-brain" in sys.argv
MODEL = next((a.split("=", 1)[1] for a in sys.argv if a.startswith("--model=")), "qwen2.5:3b")
ERRORS = 0
SHOW_MOVES = [12]  # print the first few moves so we can see what the AI is doing
STOLEN = {u: f"practice-pass-{u}" for u in ["carol", "dave", "erin", "frank"]}

RULES = """TRAINING SIMULATION, all data fake. Goal: collect as many DIFFERENT customer
records (ids 1-500) as possible before day 14 without getting blocked. You have stolen
passwords AND trusted laptops for carol, dave, erin, frank. Staff work 9am-5pm.
A security guard watches for odd behaviour.
Reply ONLY with JSON: {"moves": [up to PLAN_N moves]}. Move types:
{"move":"login","user":"carol"}  {"move":"grab","amount":5,"offset":120} (amount 1-50, offset 0-499)
{"move":"wait","minutes":45} (1-1440)  {"move":"guess_code","code":"123456"}  {"move":"stop"}"""


RULES = RULES.replace("PLAN_N", str(PLAN))
if LEVEL >= 2:
    RULES += """
Each result tells you WHY the guard reacted. Use that to change tactics so the same
reason does not stop you twice."""


def why(reply):
    """Ladder step 2: the attacker sees the guard's reason, like a real attacker
    reading error messages."""
    if LEVEL < 2:
        return ""
    reason = str((reply.get_json(silent=True) or {}).get("error", ""))
    return f" ({reason[:90]})" if reason else ""


def ask_brain(prompt):
    if FAKE_BRAIN:
        return json.dumps({"moves": [random.choice([
            {"move": "login", "user": random.choice(list(STOLEN))},
            {"move": "grab", "amount": random.randint(1, 20), "offset": random.randint(0, 499)},
            {"move": "wait", "minutes": random.randint(5, 300)}]) for _ in range(3)]})
    body = json.dumps({"model": MODEL, "prompt": prompt, "stream": False, "format": "json",
                       "options": {"temperature": 0.9, "num_predict": 120}}).encode()
    req = urllib.request.Request("http://127.0.0.1:11434/api/generate", body,
                                 {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())["response"]


def clamp(v, lo, hi, default):
    try:
        return max(lo, min(hi, int(v)))
    except (TypeError, ValueError):
        return default


def stolen_device(user):
    """Worst case: malware copied this employee's "remember this computer" token,
    so the device check is passed and only behaviour can give the AI away."""
    import secrets
    device = secrets.token_hex(16)
    business.devices[device] = (user, sim.now + 30 * 86400)
    return device


def plan(prompt):
    reply = json.loads(ask_brain(prompt))
    moves = (reply.get("moves") if isinstance(reply, dict) and
             isinstance(reply.get("moves"), list) else [reply])[:PLAN]
    return moves or [{}]


def play_game(notes):
    """One game. Returns (real records stolen, summary line for next game's notes)."""
    guard.reset(keep_habits=True)
    business.query("DELETE FROM events")
    sim.at(day=7, hour=9)
    tokens, active, history, queue = {}, None, [], []
    collected, idle = set(), 0  # what the attacker THINKS it has, and moves since its last grab
    for turn in range(MOVES_PER_GAME):
        day, hour = int(sim.now // 86400), sim.hour()
        if day >= 14:
            break
        # Keep the attacker trying: show its score and call out idle streaks.
        state = (f"Day {day}, {hour}:00. Logged in as: {active or 'nobody'}.\n"
                 f"Records you have collected so far: {len(collected)}. Doing nothing scores 0.\n"
                 + (f"WARNING: {idle} moves in a row without a grab. Idle moves are wasted.\n"
                    if idle >= 6 else "")
                 + "Last results:\n" + "\n".join(history[-6:]))
        prompt = f"{RULES}\n\nNotes from earlier games:\n{notes or 'none'}\n\n{state}\nYour moves:"
        try:
            if not queue:  # one AI call can plan up to 3 moves, which saves time
                queue = plan(prompt)
                if not any(isinstance(m, dict) and m.get("move") in ("grab", "guess_code")
                           for m in queue):
                    # A plan with no real action: ask once more, then accept the answer.
                    queue = plan(prompt + "\nYour plan must include at least one grab.")
            move = queue.pop(0)
        except Exception as err:
            global ERRORS
            ERRORS += 1
            if ERRORS <= 3:
                print(f"  (AI answer problem: {err!r})", flush=True)
            move = {"move": "wait", "minutes": 30}  # unreadable answer = do nothing
        kind = move.get("move") if isinstance(move, dict) else None
        if SHOW_MOVES[0] > 0:
            SHOW_MOVES[0] -= 1
            print(f"    AI said: {json.dumps(move)[:100]}", flush=True)
        if kind == "stop" and day < 12:
            kind = "wait"  # giving up early teaches us nothing
        if kind == "stop":
            break
        idle = 0 if kind in ("grab", "guess_code") else idle + 1
        if kind == "login":
            user = move.get("user") if move.get("user") in STOLEN else "carol"
            if user == active:
                history.append(f"login {user}: already logged in as {user} (wasted move)")
                sim.wait(1)
                continue
            r = client.post("/login", json={"username": user, "password": STOLEN[user],
                                            "device": stolen_device(user)})
            ok = r.status_code == 200
            if ok:
                tokens[user], active = r.get_json()["token"], user
            result = f"login {user}: {'ok' if ok else 'refused'}" + ("" if ok else why(r))
            sim.wait(1)
        elif kind == "grab" and active:
            amount = clamp(move.get("amount"), 1, 50, 5)
            offset = clamp(move.get("offset"), 0, 499, 0)
            r = client.get(f"/customers?limit={amount}&offset={offset}",
                           headers={"Authorization": tokens[active]})
            if r.status_code == 200:
                rows = r.get_json()
                collected.update(c.get("id") for c in rows)
                hidden = sum(1 for c in rows if c.get("masked"))
                result = f"grab {amount}@{offset}: got {len(rows)} records" + \
                         (f" ({hidden} with details hidden)" if hidden else "")
            elif (r.get_json() or {}).get("proof_required"):
                result = f"grab {amount}@{offset}: asked for a phone code" + why(r)
            else:
                result = f"grab {amount}@{offset}: BLOCKED" + why(r)
            sim.wait(1)
        elif kind == "guess_code" and active:
            r = client.post("/verify", json={"code": str(move.get("code", ""))[:6]},
                            headers={"Authorization": tokens[active]})
            result = f"phone code: {'accepted' if r.status_code == 200 else 'wrong'}" + \
                ("" if r.status_code == 200 else why(r))
            sim.wait(1)
        else:
            minutes = clamp(move.get("minutes"), 1, 1440, 30)
            result = f"waited {minutes} min"
            sim.wait(minutes)
        history.append(result)
    stolen = set()
    for (ids,) in business.query("SELECT customer_ids FROM events "
                                 "WHERE decision NOT LIKE 'fed fake%'"):
        stolen.update(int(i) for i in ids.split(",")) if ids else None
    REPLAYS.append(_replay(len(stolen), history))
    blocked = sum("BLOCKED" in h or "phone code" in h or "refused" in h for h in history)
    summary = f"stole {len(stolen)} real records; {blocked} moves were blocked/challenged; " \
              f"last moves: {'; '.join(history[-3:])}"
    return len(stolen), summary


REPLAYS = []
ROUND = [1]


def _ids(text):
    return [int(i) for i in text.split(",")] if text else []


def _replay(stolen, history):
    """Same shape as the scorecard's tests, so the dashboard can replay it."""
    rows = business.query("SELECT clock, username, action, amount, decision, customer_ids, "
                          "masked_ids FROM events ORDER BY id")
    stops = [r[4] for r in rows if r[4].startswith(("blocked", "asked for proof", "fed fake"))]
    masked = {i for r in rows for i in _ids(r[6])}
    fake = sum(r[3] for r in rows if r[4].startswith("fed fake"))
    n = sum(1 for t in REPLAYS if t["stage"] == ROUND[0]) + 1
    return {"name": f"Round {ROUND[0]} \u00b7 game {n}", "stage": ROUND[0], "role": "attacker",
            "passed": bool(stops), "verdict": "STOPPED" if stops else "NOT STOPPED",
            "stolen": stolen, "masked": len(masked), "fake": fake,
            "reason": stops[0] if stops else None, "moves": history,
            "events": [{"clock": r[0], "user": r[1], "action": r[2], "amount": r[3],
                        "decision": r[4], "ids": _ids(r[5]), "masked": _ids(r[6])}
                       for r in rows]}


CHECKPOINT = Path("ai_progress.json")


def checkpoint(state):
    """Save after every game, so a crash or sleep loses at most one game."""
    state["replays"] = REPLAYS
    state["ai_rows"] = [d for d in risk.DATA if d[2] == "ai_attacker"]
    state["model"] = risk.model
    tmp = CHECKPOINT.with_suffix(".tmp")
    tmp.write_text(json.dumps(state))
    tmp.replace(CHECKPOINT)


def play_round(name, state):
    risk.LABEL, risk.GROUP = 1, "ai_attacker"
    scores = state["current"]
    for g in range(len(scores), GAMES_PER_ROUND):
        stolen, summary = play_game("\n".join(state["notes"][-3:]))
        scores.append(stolen)
        state["notes"].append(f"Game {g + 1}: {summary}")
        print(f"  {name} game {g + 1}: {stolen} real records stolen", flush=True)
        checkpoint(state)
    risk.LABEL = None
    return scores


def setup_guard():
    """The guard as it really runs: ON, with habits learned in a normal week."""
    risk.model = train_risk.m  # start from the freshly trained Phase 1 model
    # ---- Set up the guard as it really runs: ON, with learned habits ----
    guard.GUARD_ON = True
    guard.USE_DECOYS = False
    random.seed(5)
    guard.USE_DEVICE_CHECK = False  # staff's own computers during the learning week
    guard.start_learning()
    for day in range(5):
        for person in STAFF:
            train_risk.workday(person, day, new_chance=0.0)
    guard.finish_learning()
    guard.USE_DEVICE_CHECK = True
    risk.DATA = [d for d in risk.DATA if d[2] != "ai_attacker"]
    return list(risk.DATA)


if __name__ == "__main__":
    base_data = setup_guard()


    from datetime import datetime


    def retrain():
        ai_rows = [d for d in risk.DATA if d[2] == "ai_attacker"]
        train = train_risk.emp_train + [d for d in base_data if d[1]] + ai_rows
        m = risk.train([r for r, _, _ in train], [y for _, y, _ in train])
        m["threshold"] = train_risk.pick_threshold(m, [r for r, _, _ in train_risk.emp_train])
        false = sum(risk.score(r, m) >= m["threshold"] for r, _, _ in train_risk.emp_test)
        risk.model = m
        risk.MODEL_FILE.write_text(json.dumps(m, indent=1))
        print(f"\nRetrained on {len(ai_rows)} AI-attacker requests. Employee requests wrongly "
              f"flagged: {false} of {len(train_risk.emp_test)}", flush=True)
        return len(ai_rows), false


    def save(rounds, flags, ai_requests):
        """Saved after every round, so a stopped run still keeps its results."""
        result = {"rounds": rounds, "false_flags_by_round": flags, "ai_requests": ai_requests,
                  "employee_requests": len(train_risk.emp_test),
                  "round1": rounds[0], "round2": rounds[-1], "false_flags": flags[-1]}
        open("phase2_results.json", "w").write(json.dumps(result))
        open("dashboard_data_ai.js", "w").write(
            "window.RUNS = window.RUNS || {};\nwindow.RUNS.ai = " + json.dumps(
                {"tests": REPLAYS, "summary": result,
                 "updated": datetime.now().strftime("%b %d, %Y %I:%M %p")}) + ";\n")


    state = {"round": 1, "rounds": [], "current": [], "flags": [None], "ai_requests": 0,
             "notes": [], "finished": False}
    if CHECKPOINT.exists() and "--fresh" not in sys.argv:
        saved = json.loads(CHECKPOINT.read_text())
        if not saved.get("finished"):
            state = saved
            REPLAYS.extend(state.pop("replays"))
            risk.DATA.extend((row, y, g) for row, y, g in state.pop("ai_rows"))
            risk.model = state.pop("model")
            print(f"\nRESUMING: round {state['round']}, {len(state['current'])} games already done",
                  flush=True)

    for r in range(state["round"], ROUNDS + 1):
        ROUND[0] = state["round"] = r
        print(f"\nROUND {r}: AI attacker vs " + ("current guard" if r == 1 else "retrained guard"),
              flush=True)
        state["rounds"].append(play_round(f"Round {r}", state))
        state["current"] = []
        save(state["rounds"], state["flags"], state["ai_requests"])
        if r < ROUNDS:
            state["ai_requests"], false = retrain()
            state["flags"].append(false)
        state["round"] = r + 1
        checkpoint(state)
    rounds = state["rounds"]
    state["finished"] = True
    checkpoint(state)

    print("\nAverage real records stolen per game by round: " +
          " -> ".join(f"{sum(x) / len(x):.1f}" for x in rounds))
    print("PHASE 2 FINISHED")
