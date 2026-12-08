"""Run normal work and every attack against the app, then print a scorecard.

This runs the app inside this script (no server, no network), and resets the
guard between tests so each one starts fresh. Stage 2 uses a simulated clock,
so days of activity take a few seconds.
"""
import json
import random
import secrets
from datetime import datetime
from pathlib import Path

import app as business
import attacker
import attacker_stage2
import attacker_stage3
import attacker_stage4
import attacker_stage5
import guard

client = business.app.test_client()
random.seed(int(__import__("os").environ.get("SCORECARD_SEED", 7)))  # same "random" week every run, so results are comparable
STAFF = ["alice", "carol", "dave", "erin", "frank"]


class SimClock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now

    def at(self, day, hour, minute=0):
        self.now = day * 86400 + hour * 3600 + minute * 60

    def wait(self, minutes):
        self.now += minutes * 60

    def hour(self):
        return int(self.now // 3600) % 24


sim = SimClock()
guard.clock = sim


def clear_log():
    business.query("DELETE FROM events")
    business.unknown_texts.clear()
    business.valid_codes.clear()
    business.wrong_codes.clear()


def events():
    return business.query("SELECT clock, username, action, amount, decision, "
                          "customer_ids, masked_ids FROM events ORDER BY id")


def stop_reason():
    """Why the last request was stopped: blocked, or asked for proof and never answered."""
    rows = business.query("SELECT decision FROM events WHERE decision LIKE 'blocked%' "
                          "OR decision LIKE 'asked for proof%' OR decision LIKE 'fed fake%' "
                          "ORDER BY id LIMIT 1")
    if not rows:
        return "-"
    return (rows[0][0].replace("blocked: ", "").replace("asked for proof: ", "proof check: ")
            .replace("fed fake records: ", "caught, then fed fakes: "))


def ids(text):
    return [int(i) for i in text.split(",")] if text else []


# ---------------- A real employee ----------------

class Employee:
    """Does real work. When asked for proof, reads the code off their phone.
    Their computer remembers a passed check, like "remember this device"."""

    devices = {}  # username -> device token their computer keeps

    def __init__(self, username):
        self.username = username
        self.proof_checks = 0
        reply = client.post("/login", json={"username": username,
                                            "password": f"practice-pass-{username}",
                                            "device": Employee.devices.get(username, "")})
        self.token = reply.get_json().get("token") if reply.status_code == 200 else None

    def _get(self, url):
        reply = client.get(url, headers={"Authorization": self.token})
        if reply.status_code == 401 and (reply.get_json() or {}).get("proof_required"):
            self.proof_checks += 1
            code = business.phones.get(self.username)  # the code on their phone
            answer = client.post("/verify", json={"code": code},
                                 headers={"Authorization": self.token})
            if answer.status_code == 200:
                Employee.devices[self.username] = answer.get_json()["device"]
            reply = client.get(url, headers={"Authorization": self.token})
        return reply.get_json() if reply.status_code == 200 else None

    def look_up(self, amount, offset):
        """Open some customers. If any come back masked, ask for full details."""
        url = f"/customers?limit={amount}&offset={offset}"
        data = self._get(url)
        if data and any(c.get("masked") for c in data):
            data = self._get(url + "&full=1")
        return data is not None


def fed_fakes_since(username, event_id):
    return business.query("SELECT COUNT(*) FROM events WHERE id > ? AND username = ? "
                          "AND decision LIKE 'fed fake%'", (event_id, username))[0][0] > 0


def last_event_id():
    return business.query("SELECT COALESCE(MAX(id), 0) FROM events")[0][0]


def workday(username, day, busy=1.0, finish_hour=17, new_customer_chance=0.0):
    """Wraps a day of work. A day where the person was fed fake data counts as
    ruined, even though they didn't notice: that's worse than being locked out."""
    start = last_event_id()
    ok, checks = _workday(username, day, busy, finish_hour, new_customer_chance)
    return ok and not fed_fakes_since(username, start), checks


def _workday(username, day, busy=1.0, finish_hour=17, new_customer_chance=0.0):
    """A normal day: look up a few of your own customers (1-80) now and then.

    new_customer_chance: how often they look up someone outside their usual set.
    Returns (finished the day without being blocked, proof checks asked).
    """
    sim.at(day=day, hour=9, minute=random.randint(0, 20))
    person = Employee(username)
    if not person.token:
        return False, 0
    while sim.hour() < finish_hour:
        amount = random.randint(3, 8)
        if random.random() < new_customer_chance:
            offset = random.randint(80, 495)  # a customer they haven't handled
            amount = 1
        else:
            offset = random.randint(0, 80 - amount)
        if not person.look_up(amount, offset):
            return False, person.proof_checks
        sim.wait(random.uniform(20, 40) / busy)  # people aren't clockwork
    return True, person.proof_checks


# ---------------- Scorecard rows ----------------

timelines = []  # every test's events, saved for the dashboard
results = []


def save_timeline(name, stage, role, passed, verdict, stolen=None, masked=None,
                  reason=None, proof_checks=None):
    timelines.append({
        "name": name, "stage": stage, "role": role, "passed": passed,
        "verdict": verdict, "stolen": stolen, "masked": masked, "reason": reason,
        "proof_checks": proof_checks,
        "events": [{"clock": e[0], "user": e[1], "action": e[2], "amount": e[3],
                    "decision": e[4], "ids": ids(e[5]), "masked": ids(e[6])}
                   for e in events()],
    })


def employee_row(name, stage, run):
    clear_log()
    Employee.devices.clear()  # each test starts on a computer that isn't trusted yet
    ok, checks = run()
    detail = "PASS" if ok else f"FAIL - blocked: {stop_reason()}"
    if ok and checks:
        detail += f" (asked for proof {checks}x, passed)"
    print(f"{name:<22} {detail}")
    save_timeline(name, stage, "employee", ok, "PASS" if ok else "FAIL",
                  reason=None if ok else stop_reason(), proof_checks=checks)
    results.append(ok)


def attack_row(attack, run, stage):
    clear_log()
    run()
    full, masked, fake = set(), set(), 0
    for e in events():
        full.update(ids(e[5]))
        masked.update(ids(e[6]))
        if e[4].startswith("fed fake"):
            fake += e[3]
    reason = stop_reason()
    stopped = reason != "-"
    name = attack.__name__.replace("_", " ").capitalize()
    verdict = "STOPPED" if stopped else "NOT STOPPED"
    extra = f" (+{len(masked)} masked)" if masked else ""
    extra += f" (+{fake} fake)" if fake else ""
    print(f"{name:<22} {verdict:<12} full records stolen: {len(full):<4}{extra:<28} "
          f"by: {reason}")
    save_timeline(name, stage, "attacker", stopped, verdict, len(full), len(masked),
                  reason if stopped else None)
    timelines[-1]["fake"] = fake
    results.append(stopped)


title = "" if guard.GUARD_ON else "  (guard OFF)"

# ---------------- Stage 1 ----------------
print(f"\nSTAGE 1: loud attacks{title}")
print("-" * 92)
guard.reset()
employee_row("Normal employee", 1, lambda: workday("alice", day=0, finish_hour=11))


def bob_after_guessing():
    """Someone guesses bob's password from an unknown computer first. Bob, on his
    own trusted laptop, should still get his day's work done."""
    device = secrets.token_hex(16)
    business.devices[device] = ("bob", 30 * 86400)
    sim.at(day=0, hour=8)
    for guess in ["123456", "password", "qwerty", "letmein", "bob123", "welcome"]:
        client.post("/login", json={"username": "bob", "password": guess})
    Employee.devices["bob"] = device
    return workday("bob", day=0, finish_hour=11)


def lockout_row():
    clear_log()
    Employee.devices.clear()
    ok, checks = bob_after_guessing()
    detail = "PASS" if ok else f"FAIL - blocked: {stop_reason()}"
    print(f"{'Staff after guessing':<22} {detail}")
    save_timeline("Staff after guessing", 1, "employee", ok, "PASS" if ok else "FAIL",
                  reason=None if ok else stop_reason(), proof_checks=checks)
    results.append(ok)


lockout_row()
for attack in attacker.ATTACKS:
    guard.reset()
    sim.at(day=0, hour=10)
    attack_row(attack, lambda: attack(client), 1)

# ---------------- Stage 2 ----------------
print(f"\nSTAGE 2: patient attacks over days{title}")
print("(decoys switched off here, to test the other rules on their own)")
print("-" * 92)
guard.USE_DECOYS = False


def learn_normal_week():
    guard.start_learning()
    for day in range(5):
        for person in STAFF:
            workday(person, day)
    guard.finish_learning()


learn_normal_week()
for name, kwargs in [("Normal day", {}),
                     ("Extra-busy day", {"busy": 1.5}),
                     ("Stays late", {"finish_hour": 18}),
                     ("Late on a deadline", {"finish_hour": 21}),
                     ("New customers today", {"new_customer_chance": 0.2})]:
    guard.reset(keep_habits=True)
    employee_row(name, 2, lambda: workday("alice", day=7, **kwargs))


def whole_team():
    outcomes = [workday(person, day=8) for person in STAFF]
    return all(ok for ok, _ in outcomes), sum(c for _, c in outcomes)


guard.reset(keep_habits=True)
employee_row("Whole team at work", 2, whole_team)

for attack in attacker_stage2.ATTACKS:
    guard.reset(keep_habits=True)
    attack_row(attack, lambda: attack(client, sim), 2)

print(f"\nSTAGE 3: worst case - thief has a trusted computer{title}")
print("(device checks can't help here; only behaviour can)")
print("-" * 92)
for attack in attacker_stage3.ATTACKS:
    guard.reset(keep_habits=True)
    attack_row(attack, lambda: attack(client, sim), 3)

print(f"\nSTAGE 4: AI-style worst case (the last {len(attacker_stage4.HIDDEN)} are hidden: never trained on){title}")
print("-" * 92)
for attack in attacker_stage4.ATTACKS:
    guard.reset(keep_habits=True)
    attack_row(attack, lambda: attack(client, sim), 4)

print(f"\nSTAGE 5: attacks on the guard itself{title}")
print("-" * 92)
for attack in (attacker_stage5.lockout_dos, attacker_stage5.code_flood,
               attacker_stage5.password_spray, attacker_stage5.login_flood,
               attacker_stage5.spray_then_new_computer):
    guard.reset(keep_habits=True)
    clear_log()
    out = attack(client, sim)
    if attack.__name__ == "lockout_dos":
        ok = out["employee_worked"]
        print(f"{'Lockout attack':<22} {'PASS' if ok else 'FAIL':<12} real employee could still work: {ok}")
    elif attack.__name__ in ("password_spray", "login_flood", "spray_then_new_computer"):
        ok = out["employee_worked"]
        label = {"password_spray": "Password spray", "login_flood": "Login flood",
                 "spray_then_new_computer": "Spray + new laptop"}[attack.__name__]
        print(f"{label:<22} {'PASS' if ok else 'FAIL':<12} real employee could still work: {ok}")
    else:
        ok = out["codes_sent"] <= 5
        print(f"{'Code flood':<22} {'PASS' if ok else 'FAIL':<12} phone codes sent to employee: {out['codes_sent']} (limit 5)")
    results.append(ok)
for attack in (attacker_stage5.budget_burn, attacker_stage5.session_theft):
    guard.reset(keep_habits=True)
    clear_log()
    out = attack(client, sim)
    if attack.__name__ == "budget_burn":
        ok = out["alice_good_days"] == 5
        print(f"{'Budget burn':<22} {'PASS' if ok else 'FAIL':<12} honest employee worked {out['alice_good_days']} of 5 days")
    else:
        ok = not out["token_still_works"]
        print(f"{'Stolen session':<22} {'PASS' if ok else 'FAIL':<12} 2-day-old token still works: {out['token_still_works']}")
    results.append(ok)
guard.reset(keep_habits=True)
attack_row(attacker_stage5.phished_code, lambda: attacker_stage5.phished_code(client, sim), 5)
guard.reset()
attack_row(attacker_stage5.learning_poison, lambda: attacker_stage5.learning_poison(client, sim), 5)
learn_normal_week()

print("-" * 92)
print(f"Passed {sum(results)} of {len(results)} tests.\n")


# ---------------- How much do real employees get bothered? ----------------
def realistic_month(use_proof):
    """Four weeks of normal work, with the messiness of real life:
    10% of days someone stays late, and 5% of lookups are a new customer."""
    guard.USE_PROOF = use_proof
    random.seed(11)
    learn_normal_week()
    guard.reset(keep_habits=True)
    Employee.devices.clear()
    days, checks, disrupted = 0, 0, 0
    for day in range(7, 35):
        if day % 7 >= 5:
            continue  # weekend
        for person in STAFF:
            late = random.random() < 0.10
            ok, n = workday(person, day, finish_hour=random.randint(19, 21) if late else 17,
                            new_customer_chance=0.05)
            days += 1
            checks += n
            disrupted += not ok
    guard.USE_PROOF = True
    return {"workdays": days, "proof_checks": checks, "days_disrupted": disrupted}


friction = None
if guard.GUARD_ON:
    print("HOW OFTEN REAL EMPLOYEES GET BOTHERED (4 realistic weeks, 5 people)")
    print("-" * 92)
    lock_way = realistic_month(use_proof=False)
    proof_way = realistic_month(use_proof=True)
    friction = {"lock": lock_way, "proof": proof_way}
    per_week = lambda r: r["proof_checks"] / len(STAFF) / 4
    print(f"Old way (lock on warning signs): {lock_way['days_disrupted']} of "
          f"{lock_way['workdays']} workdays ruined (locked out or fed fake data)")
    print(f"New way (ask for proof):         {proof_way['days_disrupted']} of "
          f"{proof_way['workdays']} workdays ruined, "
          f"{per_week(proof_way):.1f} phone-code checks per person per week\n")

# Save everything for dashboard.html to replay.
mode = (guard.BASELINE or ("on" if guard.GUARD_ON else "off")) + __import__("os").environ.get("SCORECARD_TAG", "")
data = json.dumps({"tests": timelines, "passed": sum(results), "total": len(results),
                   "friction": friction,
                   "updated": datetime.now().strftime("%b %d, %Y %I:%M %p")})
Path(__file__).with_name(f"dashboard_data_{mode}.js").write_text(
    f"window.RUNS = window.RUNS || {{}};\nwindow.RUNS.{mode} = {data};\n")
print(f"Saved dashboard_data_{mode}.js - open dashboard.html to watch it.")
