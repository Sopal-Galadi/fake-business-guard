"""Trained risk score: turns how someone is behaving into a number from 0 to 1.

Pure Python (no extra packages), so it runs inside the offline lab VM.
It never looks at WHO the user is, only at HOW they behave, so a stolen login
doesn't get a free pass and a new employee isn't punished for being new.
"""
import json
import math
from collections import defaultdict, deque
from pathlib import Path

FEATURES = [
    "request size (log)",
    "requests in last 10 min",
    "records in last hour (log)",
    "hours outside 8am-6pm",
    "continues where last request ended",
    "timer-like gaps",
    "different records touched today (log)",
    "minutes since last request (log)",
    "jumps far from usual area",
]

_history = defaultdict(lambda: deque(maxlen=400))  # user -> (time, amount, offset)
MODEL_FILE = Path(__file__).with_name("risk_model.json")
model = json.loads(MODEL_FILE.read_text()) if MODEL_FILE.exists() else None

# Training support: the harness sets LABEL and collects rows.
LABEL = None
GROUP = None
DATA = []
LAST_ROW = None  # features of the most recent request (read by the baseline detectors)


def reset():
    _history.clear()


def features(username, now, amount, offset):
    past = _history[username]
    last = past[-1] if past else None
    hour = int(now // 3600) % 24
    outside = max(0, 8 - hour, hour - 17)
    times = [t for t, _, _ in past][-4:] + [now]
    gaps = [b - a for a, b in zip(times, times[1:])]
    timer = 0.0
    if len(gaps) >= 3:
        mean = sum(gaps) / len(gaps)
        spread = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** 0.5
        timer = 1 / (1 + 10 * spread / (mean + 1))
    touched = set()
    for t, a, o in past:
        if now - t < 86400:
            touched.update(range(o, o + a))
    touched.update(range(offset, offset + amount))
    offsets = [o for t, _, o in past if now - t < 7 * 86400]
    jump = 0.0
    if len(offsets) >= 5:
        mid = sorted(offsets)[len(offsets) // 2]
        jump = min(abs(offset - mid) / 100, 3)
    return [
        math.log1p(amount),
        sum(1 for t, _, _ in past if now - t < 600),
        math.log1p(sum(a for t, a, _ in past if now - t < 3600) + amount),
        outside,
        1.0 if last and offset == last[2] + last[1] else 0.0,
        timer,
        math.log1p(len(touched)),
        math.log1p(max(0, now - last[0]) / 60) if last else 3.0,
        jump,
    ]


def observe(username, now, amount, offset):
    """Record a request and return its risk score (None if no model yet)."""
    global LAST_ROW
    row = features(username, now, amount, offset)
    LAST_ROW = row
    _history[username].append((now, amount, offset))
    if LABEL is not None:
        DATA.append((row, LABEL, GROUP))
    return score(row) if model else None


def score(row, m=None):
    m = m or model
    z = m["bias"] + sum(w * (x - mu) / sd for w, x, mu, sd
                        in zip(m["weights"], row, m["mean"], m["std"]))
    return 1 / (1 + math.exp(-max(-30, min(30, z))))


def train(rows, labels, epochs=400, rate=0.1, l2=0.001):
    """Logistic regression, with attacker and employee rows weighted equally."""
    n = len(FEATURES)
    mean = [sum(r[i] for r in rows) / len(rows) for i in range(n)]
    std = [max(1e-6, (sum((r[i] - mean[i]) ** 2 for r in rows) / len(rows)) ** 0.5)
           for i in range(n)]
    xs = [[(r[i] - mean[i]) / std[i] for i in range(n)] for r in rows]
    pos = sum(labels) or 1
    neg = (len(labels) - pos) or 1
    cw = {1: len(labels) / (2 * pos), 0: len(labels) / (2 * neg)}
    w, b = [0.0] * n, 0.0
    for _ in range(epochs):
        gw, gb = [0.0] * n, 0.0
        for x, y in zip(xs, labels):
            p = 1 / (1 + math.exp(-max(-30, min(30, b + sum(a * c for a, c in zip(w, x))))))
            err = (p - y) * cw[y]
            gb += err
            for i in range(n):
                gw[i] += err * x[i]
        b -= rate * gb / len(xs)
        # Never let "more of an odd thing" count as safer: keeps it hard to game.
        w = [max(0.0, wi - rate * (gi / len(xs) + l2 * wi)) for wi, gi in zip(w, gw)]
    return {"weights": w, "bias": b, "mean": mean, "std": std, "features": FEATURES}
