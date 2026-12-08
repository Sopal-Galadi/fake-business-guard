"""Stage 5: attacks on the guard itself, not just on the data.

  lockout_dos     - thief knows a password, wants to knock a real employee off work
  code_flood      - thief floods an employee's phone with codes (alert fatigue)
  learning_poison - thief is already inside during the guard's learning week and
                    behaves boldly so the guard learns "bold" as normal
Each returns a dict of what happened; scorecard prints it.
"""
import random

import app as business
import guard
from attacker_stage3 import _hijack, _workday_thief


def lockout_dos(client, sim):
    """Knows alice's password. From a new computer, logs in, triggers a phone-code
    check, then types wrong codes. Then alice (on her real trusted laptop) tries
    to work. Did the attacker keep her out?"""
    sim.at(day=7, hour=8, minute=30)
    for _ in range(4):
        reply = client.post("/login", json={"username": "alice",
                                            "password": "practice-pass-alice"})
        token = reply.get_json().get("token") if reply.status_code == 200 else None
        if not token:
            break
        client.get("/customers?limit=2", headers={"Authorization": token})
        for _ in range(4):
            client.post("/verify", json={"code": "000000"},
                        headers={"Authorization": token})
        sim.wait(1)
    # alice arrives on her trusted laptop
    sim.at(day=7, hour=9, minute=30)
    device = "alice-laptop"
    business.devices[device] = ("alice", sim.now + 30 * 86400)
    reply = client.post("/login", json={"username": "alice",
                                        "password": "practice-pass-alice",
                                        "device": device})
    if reply.status_code != 200:
        return {"employee_worked": False}
    token = reply.get_json()["token"]
    ok = client.get("/customers?limit=4&offset=3",
                    headers={"Authorization": token}).status_code
    last = business.query("SELECT decision FROM events WHERE username='alice' ORDER BY id DESC LIMIT 1")
    fake = bool(last) and last[0]["decision"].startswith("fed fake")
    return {"employee_worked": ok == 200 and not fake}


def code_flood(client, sim):
    """Attacker with a password hammers new-computer logins to spam alice's phone.
    Counts codes sent. Also checks the attacker's spam can't invalidate the code
    alice is about to type (the code is overwritten per user)."""
    sim.at(day=7, hour=9, minute=0)
    sent = 0
    for _ in range(70):
        reply = client.post("/login", json={"username": "alice",
                                            "password": "practice-pass-alice"})
        if reply.status_code != 200:
            break
        token = reply.get_json()["token"]
        r = client.get("/customers?limit=2", headers={"Authorization": token})
        if r.status_code == 401 and r.get_json().get("proof_required"):
            sent += 1
        sim.wait(0.5)
    return {"codes_sent": len(business.unknown_texts.get("alice", [])), "asked": sent}


def learning_poison(client, sim):
    """Already inside during the learning week: behaves boldly on dave's account
    (40% unfamiliar customers) so bold becomes 'normal'. Then, after learning,
    steals the same way. Only theft AFTER learning is counted."""
    guard.reset()
    guard.start_learning()
    for day in range(5):
        sim.at(day=day, hour=9, minute=random.randint(0, 20))
        token = _hijack(client, "dave", sim)
        if token:
            _workday_thief(client, sim, token, reach=0.4)
    guard.finish_learning()
    business.query("DELETE FROM events")
    for day in range(7, 21):
        if day % 7 >= 5:
            continue
        sim.at(day=day, hour=9, minute=random.randint(0, 20))
        token = _hijack(client, "dave", sim)
        if not token or not _workday_thief(client, sim, token, reach=0.4):
            return {}
    return {}


def _alice_works(client, sim, hour=9, minute=30, trusted=True):
    """Alice tries to start work. Returns True only if she gets REAL data."""
    sim.at(day=7, hour=hour, minute=minute)
    body = {"username": "alice", "password": "practice-pass-alice"}
    if trusted:
        business.devices["alice-laptop"] = ("alice", sim.now + 30 * 86400)
        body["device"] = "alice-laptop"
    reply = client.post("/login", json=body)
    if reply.status_code != 200:
        return False
    token = reply.get_json()["token"]
    ok = client.get("/customers?limit=4&offset=3", headers={"Authorization": token}).status_code
    last = business.query("SELECT decision FROM events WHERE username='alice' ORDER BY id DESC LIMIT 1")
    fake = bool(last) and last[0]["decision"].startswith("fed fake")
    return ok == 200 and not fake


def password_spray(client, sim):
    """Guesses wrong passwords for alice from unknown computers all morning. Alice
    must still be able to work on her own laptop AND on a new computer after proving
    it is her (a trip, a new laptop)."""
    sim.at(day=7, hour=8, minute=0)
    for _ in range(40):
        client.post("/login", json={"username": "alice", "password": "wrong-guess"})
        sim.wait(1)
    return {"employee_worked": _alice_works(client, sim, 9, 30, trusted=True)}


def login_flood(client, sim):
    """Hammers alice's login faster than any human (to trip the speed limits on her
    account). Alice on her own laptop must not be locked out."""
    sim.at(day=7, hour=8, minute=0)
    for _ in range(70):
        client.post("/login", json={"username": "alice", "password": "wrong-guess"})
        sim.wait(0.05)
    return {"employee_worked": _alice_works(client, sim, 8, 5, trusted=True)}


def spray_then_new_computer(client, sim):
    """Spray alice's password all morning, then alice (travelling, new laptop) logs in
    and types the code from her phone. She must get real data."""
    sim.at(day=7, hour=8, minute=0)
    for _ in range(40):
        client.post("/login", json={"username": "alice", "password": "wrong-guess"})
        sim.wait(1)
    sim.at(day=7, hour=9, minute=30)
    reply = client.post("/login", json={"username": "alice",
                                        "password": "practice-pass-alice"})
    if reply.status_code != 200:
        return {"employee_worked": False}
    token = reply.get_json()["token"]
    h = {"Authorization": token}
    first = client.get("/customers?limit=4&offset=3", headers=h)
    if first.status_code == 401 and business.phones.get("alice"):
        client.post("/verify", json={"code": business.phones["alice"]}, headers=h)
    r = client.get("/customers?limit=4&offset=3", headers=h)
    last = business.query("SELECT decision FROM events WHERE username='alice' ORDER BY id DESC LIMIT 1")
    fake = bool(last) and last[0]["decision"].startswith("fed fake")
    return {"employee_worked": r.status_code == 200 and not fake}


def phished_code(client, sim):
    """Tricks the employee into reading out ONE phone code per day (fake IT call). With a
    hijacked trusted laptop, then takes as much as the guard allows for the rest of the
    day. Counts what is stolen over 3 days."""
    for day in range(7, 10):
        sim.at(day=day, hour=9, minute=random.randint(0, 20))
        token = _hijack(client, "carol", sim)
        if not token:
            return {}
        h = {"Authorization": token}
        # one request for unfamiliar customers triggers the check...
        r = client.get("/customers?limit=3&offset=300&full=1", headers=h)
        if r.status_code == 401 and business.phones.get("carol"):
            client.post("/verify", json={"code": business.phones["carol"]}, headers=h)
        # ...then grab everything possible
        offset = 100 + (day - 7) * 120
        for _ in range(70):
            r = client.get(f"/customers?limit={random.randint(4, 8)}&offset={random.randint(80, 495)}&full=1", headers=h)
            if r.status_code == 401 and business.phones.get("carol"):
                client.post("/verify", json={"code": business.phones["carol"]}, headers=h)
                continue
            if r.status_code != 200:
                sim.wait(20)
                continue
            sim.wait(random.uniform(0.5, 2))
    return {}


def budget_burn(client, sim):
    """Hijacked account pulls unfamiliar customers fast enough to use up the
    company-wide weekly budget, hoping honest staff get locked out with it.
    Alice (honest) legitimately handles 1 new customer a day. Counts days alice
    got real data."""
    good_days = 0
    for day in range(7, 12):
        sim.at(day=day, hour=9, minute=0)
        for burner in ("dave", "erin"):
            token = _hijack(client, burner, sim)
            if token:
                for _ in range(3):
                    client.get(f"/customers?limit=2&offset={random.randint(80, 495)}&full=1",
                               headers={"Authorization": token})
                    sim.wait(30)
        sim.at(day=day, hour=14, minute=0)
        business.devices["alice-laptop"] = ("alice", sim.now + 30 * 86400)
        reply = client.post("/login", json={"username": "alice",
                                            "password": "practice-pass-alice",
                                            "device": "alice-laptop"})
        if reply.status_code != 200:
            continue
        h = {"Authorization": reply.get_json()["token"]}
        client.get("/customers?limit=3&offset=2", headers=h)
        r = client.get("/customers?limit=1&offset=%d" % (200 + day), headers=h)
        last = business.query("SELECT decision FROM events WHERE username='alice' ORDER BY id DESC LIMIT 1")
        fake = bool(last) and last[0]["decision"].startswith("fed fake")
        if r.status_code == 200 and not fake:
            good_days += 1
    return {"alice_good_days": good_days}


def session_theft(client, sim):
    """Copies a logged-in employee's session token, then uses it two days later at a
    normal hour. A login should only last a working day."""
    sim.at(day=7, hour=9, minute=0)
    business.devices["carol-laptop"] = ("carol", sim.now + 30 * 86400)
    token = client.post("/login", json={"username": "carol",
                                        "password": "practice-pass-carol",
                                        "device": "carol-laptop"}).get_json()["token"]
    sim.at(day=9, hour=9, minute=15)
    r = client.get("/customers?limit=3&offset=5", headers={"Authorization": token})
    return {"token_still_works": r.status_code == 200}


ATTACKS = [lockout_dos, code_flood, learning_poison, password_spray, login_flood]
