"""Phase 1: train the risk model, and test it honestly.

1. Run real work and every attack with the guard OFF, recording each request's
   behaviour features and whether it came from an employee or an attacker.
2. Leave-one-attack-out test: for each attack, train WITHOUT it, then see if the
   model still catches it. That's the real question: does it catch attacks it
   has never seen?
3. Train the final model on everything and save risk_model.json.
"""
import json
import random
import sys

sys.argv.append("off")  # guard off while collecting, so attacks play out fully
import app as business
import attacker
import attacker_stage2
import guard
import risk

client = business.app.test_client()
STAFF = ["alice", "carol", "dave", "erin", "frank"]


class SimClock:
    now = 0.0
    def __call__(self): return self.now
    def at(self, day, hour, minute=0): self.now = day * 86400 + hour * 3600 + minute * 60
    def wait(self, minutes): self.now += minutes * 60
    def hour(self): return int(self.now // 3600) % 24


sim = SimClock()
guard.clock = sim


def workday(user, day, finish=17, new_chance=0.05, busy=1.0, start=9):
    sim.at(day, start, random.randint(0, 20))
    token = client.post("/login", json={"username": user,
                                        "password": f"practice-pass-{user}"}).get_json()["token"]
    while sim.hour() < finish:
        amount = random.randint(3, 8)
        if random.random() < new_chance:
            offset, amount = random.randint(80, 495), 1
        else:
            offset = random.randint(0, 80 - amount)
        client.get(f"/customers?limit={amount}&offset={offset}",
                   headers={"Authorization": token})
        sim.wait(random.uniform(20, 40) / busy)


def collect(seed):
    random.seed(seed)
    guard.reset()
    risk.LABEL, risk.GROUP = 0, "employees"
    for day in range(10):
        for user in STAFF:
            late = random.random() < 0.15
            workday(user, day, finish=random.randint(19, 22) if late else 17,
                    new_chance=random.choice([0.0, 0.05, 0.2]),
                    busy=random.choice([1.0, 1.0, 1.5]),
                    start=random.choice([9, 9, 9, 7]))
    attacks = [(a, False) for a in attacker.ATTACKS] + [(a, True) for a in attacker_stage2.ATTACKS]
    for attack, stage2 in attacks:
        guard.reset()
        risk.LABEL, risk.GROUP = 1, attack.__name__
        sim.at(10, 10)
        attack(client, sim) if stage2 else attack(client)
    risk.LABEL = None


def pick_threshold(m, employee_rows, allowed=0.003):
    """Highest-catching threshold that flags at most 0.3% of real employee requests."""
    scores = sorted((risk.score(r, m) for r in employee_rows), reverse=True)
    return scores[int(len(scores) * allowed)] + 1e-6


def evaluate(m, rows):
    flagged = [risk.score(r, m) >= m["threshold"] for r, _, _ in rows]
    return flagged


BASELINE = __import__("pathlib").Path("baseline.json")
if BASELINE.exists():
    # Reuse the data and model trained once by the setup job (saves ~2 minutes each).
    saved = json.loads(BASELINE.read_text())
    risk.DATA[:] = [tuple(d) for d in saved["data"]]
    m = saved["model"]
    data = risk.DATA
    emp = [d for d in data if d[1] == 0]
    emp_train, emp_test = emp[: len(emp) * 2 // 3], emp[len(emp) * 2 // 3:]
    print(f"Loaded baseline: {len(data)} requests, model threshold {m['threshold']:.2f}")
else:
    for seed in (1, 2, 3):
        collect(seed)
    data = risk.DATA
    print(f"Collected {len(data)} requests "
          f"({sum(1 for _, y, _ in data if y)} from attackers).\n")

    # Employees: seeds 1-2 for training, seed 3's days held out (rows are in order).
    emp = [d for d in data if d[1] == 0]
    emp_train, emp_test = emp[: len(emp) * 2 // 3], emp[len(emp) * 2 // 3:]
    groups = sorted({g for _, y, g in data if y})

    print("LEAVE-ONE-ATTACK-OUT (model never saw this attack in training)")
    print("-" * 78)
    caught_all = []
    for held in groups:
        train = emp_train + [d for d in data if d[1] and d[2] != held]
        m = risk.train([r for r, _, _ in train], [y for _, y, _ in train])
        m["threshold"] = pick_threshold(m, [r for r, _, _ in emp_train])
        test = [d for d in data if d[2] == held]
        flags = evaluate(m, test)
        first = flags.index(True) if True in flags else None
        caught_all.append(first is not None)
        print(f"{held:<20} flagged {sum(flags):>4} of {len(flags):<4} requests   "
              f"first flag at request #{first + 1 if first is not None else '-'}")

    final_train = emp_train + [d for d in data if d[1]]
    m = risk.train([r for r, _, _ in final_train], [y for _, y, _ in final_train])
    m["threshold"] = pick_threshold(m, [r for r, _, _ in emp_train])
    false = sum(evaluate(m, emp_test))
    print("-" * 78)
    print(f"Unseen attacks caught: {sum(caught_all)} of {len(groups)}")
    print(f"Real employee requests wrongly flagged (held-out days): {false} of {len(emp_test)}"
          f" ({100 * false / len(emp_test):.2f}%)")
    print("\nWhat the model learned (bigger = more suspicious):")
    for name, w in sorted(zip(risk.FEATURES, m["weights"]), key=lambda p: -abs(p[1])):
        print(f"  {w:+.2f}  {name}")
    risk.MODEL_FILE.write_text(json.dumps(m, indent=1))
    print(f"\nSaved {risk.MODEL_FILE.name} (threshold {m['threshold']:.2f})")
    if "--save-baseline" in sys.argv:
        BASELINE.write_text(json.dumps({"data": data, "model": m}))
        print("Saved baseline.json")
